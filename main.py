import os
import hmac
import html
import json
import hashlib
import secrets
import imaplib
import email
import re
from datetime import datetime, timezone, timedelta
from decimal import Decimal
from urllib.parse import quote
from email.utils import parsedate_to_datetime
from urllib.request import Request, urlopen

from fastapi import FastAPI, HTTPException, Header, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import psycopg
from psycopg.rows import dict_row
from cryptography.fernet import Fernet

app = FastAPI(title="Max Gateway API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Tighten to your frontend URL once deployed
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

DATABASE_URL = os.environ["DATABASE_URL"]
FERNET_KEY = os.environ["FERNET_KEY"]
cipher = Fernet(FERNET_KEY.encode())

TXN_PATTERN = re.compile(r"\b(FMPIB[A-Z0-9]{8,16}|\d{12})\b", re.IGNORECASE)
AMT_PATTERN = re.compile(r"(?:₹|Rs\.?|INR)\s*([0-9,]+(?:\.[0-9]{1,2})?)", re.IGNORECASE)
ALLOWED_SENDERS = ("fampay", "famapp", "idfcbank", "axisbank", "hdfcbank", "icicibank", "sbi", "yesbank", "kotak", "paytm")


def get_db():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        yield conn


def hash_api_key(val: str) -> str:
    return hashlib.sha256(val.encode()).hexdigest()


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()
    return f"{salt}${dk}"


def verify_password(password: str, stored: str) -> bool:
    if "$" not in stored:
        # Backwards-compatible fallback for existing SHA-256 rows
        return hmac.compare_digest(hashlib.sha256(password.encode()).hexdigest(), stored)
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


def get_current_merchant(authorization: str = Header(None), conn=Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer API key")
    raw_key = authorization.split(" ", 1)[1].strip()
    row = conn.execute(
        "SELECT * FROM merchants WHERE api_key_hash = %s", (hash_api_key(raw_key),)
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return row


def send_webhook(webhook_url: str, webhook_secret: str, payload: dict):
    try:
        body = json.dumps(payload).encode()
        sig = hmac.new(webhook_secret.encode(), body, hashlib.sha256).hexdigest()
        req = Request(
            webhook_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-MaxGateway-Signature": sig,
            },
            method="POST",
        )
        urlopen(req, timeout=8)
    except Exception:
        pass  # Avoid failing order verification if merchant webhook endpoint is down


def clean_email_text(msg: email.message.Message) -> str:
    parts = [msg.get("Subject", "")]
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type() in ("text/plain", "text/html"):
                payload = part.get_payload(decode=True)
                if payload:
                    parts.append(payload.decode(errors="ignore"))
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            parts.append(payload.decode(errors="ignore"))
    raw = html.unescape("\n".join(parts))
    return re.sub(r"<[^>]+>", " ", raw)


def verify_payment_in_db_and_imap(order: dict, merchant: dict, txn_ref_id: str, conn, bg: BackgroundTasks):
    if order["status"] == "paid":
        return {"status": "paid", "order_id": order["order_id"], "txn_ref_id": order["txn_ref_id"]}

    ref_clean = txn_ref_id.strip().upper()
    if not TXN_PATTERN.fullmatch(ref_clean):
        raise HTTPException(status_code=400, detail="Enter a valid FamPay FMPIB... ID or 12-digit UTR")

    already_used = conn.execute(
        "SELECT id FROM used_txn_refs WHERE merchant_id = %s AND txn_ref_id = %s",
        (merchant["id"], ref_clean),
    ).fetchone()
    if already_used:
        raise HTTPException(status_code=409, detail="Transaction ID already used")

    if not merchant["gmail_address"] or not merchant["encrypted_app_password"]:
        raise HTTPException(status_code=400, detail="Gmail IMAP not connected")

    app_pw = cipher.decrypt(merchant["encrypted_app_password"].encode()).decode()
    expected_amount = Decimal(str(order["amount"])).quantize(Decimal("0.01"))
    min_email_time = order["created_at"] - timedelta(minutes=5)

    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=15)
        mail.login(merchant["gmail_address"], app_pw)
        mail.select("INBOX", readonly=True)

        # Search directly by UTR/FMPIB first; fallback to last 15 emails
        _, msgs = mail.search(None, f'(TEXT "{ref_clean}")')
        msg_ids = (msgs[0] or b"").split()
        if not msg_ids:
            _, msgs = mail.search(None, "ALL")
            msg_ids = (msgs[0] or b"").split()[-15:]

        matched = False
        for num in reversed(msg_ids[-15:]):
            _, data = mail.fetch(num, "(RFC822)")
            if not data or not data[0]:
                continue
            msg = email.message_from_bytes(data[0][1])

            sender = (msg.get("From") or "").lower()
            if not any(s in sender for s in ALLOWED_SENDERS):
                continue

            date_hdr = msg.get("Date")
            if date_hdr:
                try:
                    msg_dt = parsedate_to_datetime(date_hdr)
                    if msg_dt.tzinfo is None:
                        msg_dt = msg_dt.replace(tzinfo=timezone.utc)
                    if msg_dt < min_email_time:
                        continue
                except Exception:
                    pass

            text = clean_email_text(msg)
            found_refs = {m.group(1).upper() for m in TXN_PATTERN.finditer(text)}
            if ref_clean not in found_refs:
                continue

            found_amounts = [
                Decimal(a.replace(",", "")).quantize(Decimal("0.01"))
                for a in AMT_PATTERN.findall(text)
            ]
            if expected_amount in found_amounts:
                matched = True
                break
        mail.logout()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"IMAP check failed: {exc}")

    if not matched:
        return {"status": "pending", "message": "Matching payment not found in Gmail yet"}

    now = datetime.now(timezone.utc)
    try:
        conn.execute(
            "INSERT INTO used_txn_refs (merchant_id, txn_ref_id, order_id) VALUES (%s, %s, %s)",
            (merchant["id"], ref_clean, order["order_id"]),
        )
        conn.execute(
            "UPDATE transactions SET status = 'paid', txn_ref_id = %s, paid_at = %s WHERE id = %s",
            (ref_clean, now, order["id"]),
        )
        conn.commit()
    except psycopg.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(status_code=409, detail="Transaction ID already used")

    result = {
        "event": "payment.succeeded",
        "status": "paid",
        "order_id": order["order_id"],
        "amount": float(expected_amount),
        "customer_ref": order["customer_ref"],
        "txn_ref_id": ref_clean,
        "paid_at": now.isoformat(),
    }
    if merchant.get("webhook_url") and merchant.get("webhook_secret"):
        bg.add_task(send_webhook, merchant["webhook_url"], merchant["webhook_secret"], result)

    return result


class RegisterReq(BaseModel):
    store_name: str
    email: str
    password: str = Field(min_length=6)


class LoginReq(BaseModel):
    email: str
    password: str


class ImapConfigReq(BaseModel):
    upi_id: str
    gmail_address: str
    app_password: str
    webhook_url: str | None = None


class CreateOrderReq(BaseModel):
    amount: float = Field(gt=0)
    order_id: str | None = None
    customer_ref: str | None = None
    return_url: str | None = None


class VerifyOrderReq(BaseModel):
    txn_ref_id: str


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/v1/auth/register")
def register(req: RegisterReq, conn=Depends(get_db)):
    exists = conn.execute("SELECT id FROM merchants WHERE email = %s", (req.email.lower(),)).fetchone()
    if exists:
        raise HTTPException(status_code=400, detail="Email already registered")
    raw_api_key = "mgw_live_" + secrets.token_hex(16)
    webhook_secret = "whsec_" + secrets.token_hex(16)
    row = conn.execute(
        """
        INSERT INTO merchants (store_name, email, password_hash, webhook_secret, api_key_hash)
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id, store_name, email
        """,
        (req.store_name, req.email.lower(), hash_password(req.password), webhook_secret, hash_api_key(raw_api_key)),
    ).fetchone()
    conn.commit()
    return {"merchant": row, "api_key": raw_api_key, "webhook_secret": webhook_secret}


@app.post("/v1/auth/login")
def login(req: LoginReq, conn=Depends(get_db)):
    row = conn.execute(
        "SELECT * FROM merchants WHERE email = %s", (req.email.lower(),)
    ).fetchone()
    if not row or not verify_password(req.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid credentials")
    # Do NOT overwrite api_key_hash here so live integrations stay online
    return {
        "merchant": {
            "id": row["id"],
            "store_name": row["store_name"],
            "email": row["email"],
            "upi_id": row["upi_id"],
            "gmail_address": row["gmail_address"],
            "webhook_url": row["webhook_url"],
        }
    }


@app.post("/v1/auth/rotate-key")
def rotate_api_key(merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    new_key = "mgw_live_" + secrets.token_hex(16)
    conn.execute("UPDATE merchants SET api_key_hash = %s WHERE id = %s", (hash_api_key(new_key), merchant["id"]))
    conn.commit()
    return {"api_key": new_key}


@app.post("/v1/integrations/imap")
def save_imap(req: ImapConfigReq, merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    encrypted_pw = cipher.encrypt(req.app_password.replace(" ", "").encode()).decode()
    conn.execute(
        """
        UPDATE merchants
        SET upi_id = %s, gmail_address = %s, encrypted_app_password = %s, webhook_url = %s
        WHERE id = %s
        """,
        (req.upi_id.strip(), req.gmail_address.strip().lower(), encrypted_pw, req.webhook_url, merchant["id"]),
    )
    conn.commit()
    return {"connected": True, "upi_id": req.upi_id.strip(), "gmail_address": req.gmail_address.strip().lower()}


@app.post("/v1/orders")
def create_order(req: CreateOrderReq, merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    if not merchant["upi_id"]:
        raise HTTPException(status_code=400, detail="Configure UPI ID first")
    order_id = req.order_id or ("ORD_" + secrets.token_hex(4).upper())
    try:
        row = conn.execute(
            """
            INSERT INTO transactions (merchant_id, order_id, amount, customer_ref, return_url, status)
            VALUES (%s, %s, %s, %s, %s, 'pending')
            RETURNING order_id, amount, status, created_at
            """,
            (merchant["id"], order_id, req.amount, req.customer_ref, req.return_url),
        ).fetchone()
        conn.commit()
    except psycopg.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(status_code=409, detail="Order ID already exists")

    upi_intent = (
        f"upi://pay?pa={quote(merchant['upi_id'])}"
        f"&pn={quote(merchant['store_name'])}"
        f"&am={req.amount:.2f}&cu=INR&tn={quote(order_id)}"
    )
    return {**row, "upi_id": merchant["upi_id"], "upi_intent": upi_intent}


@app.post("/v1/orders/{order_id}/verify")
def verify_order(
    order_id: str,
    req: VerifyOrderReq,
    bg: BackgroundTasks,
    merchant=Depends(get_current_merchant),
    conn=Depends(get_db),
):
    order = conn.execute(
        "SELECT * FROM transactions WHERE order_id = %s AND merchant_id = %s",
        (order_id, merchant["id"]),
    ).fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    return verify_payment_in_db_and_imap(order, merchant, req.txn_ref_id, conn, bg)


# Public endpoints for hosted checkout page (no secret API key exposed to buyer browser)
@app.get("/v1/checkout/{order_id}")
def get_checkout(order_id: str, conn=Depends(get_db)):
    row = conn.execute(
        """
        SELECT t.order_id, t.amount, t.status, t.return_url, m.store_name, m.upi_id
        FROM transactions t
        JOIN merchants m ON m.id = t.merchant_id
        WHERE t.order_id = %s
        """,
        (order_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Order not found")
    upi_intent = (
        f"upi://pay?pa={quote(row['upi_id'])}"
        f"&pn={quote(row['store_name'])}"
        f"&am={float(row['amount']):.2f}&cu=INR&tn={quote(row['order_id'])}"
    )
    return {**row, "upi_intent": upi_intent}


@app.post("/v1/checkout/{order_id}/verify")
def verify_checkout(order_id: str, req: VerifyOrderReq, bg: BackgroundTasks, conn=Depends(get_db)):
    order = conn.execute("SELECT * FROM transactions WHERE order_id = %s", (order_id,)).fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    merchant = conn.execute("SELECT * FROM merchants WHERE id = %s", (order["merchant_id"],)).fetchone()
    return verify_payment_in_db_and_imap(order, merchant, req.txn_ref_id, conn, bg)


@app.get("/v1/transactions")
def list_transactions(merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    rows = conn.execute(
        """
        SELECT order_id, amount, customer_ref, txn_ref_id, status, paid_at, created_at
        FROM transactions
        WHERE merchant_id = %s
        ORDER BY created_at DESC
        LIMIT 100
        """,
        (merchant["id"],),
    ).fetchall()
    return {"transactions": rows}
