import os
import hmac
import hashlib
import secrets
import imaplib
import email
import re
from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import psycopg
from psycopg.rows import dict_row
from cryptography.fernet import Fernet

app = FastAPI(title="Max Gateway API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Tighten to your frontend URL once deployed
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DATABASE_URL = os.environ["DATABASE_URL"]
FERNET_KEY = os.environ["FERNET_KEY"]  # Generate once with Fernet.generate_key().decode()
cipher = Fernet(FERNET_KEY.encode())

TXN_PATTERN = re.compile(r"\b(FMPIB[A-Z0-9]{8,16}|\d{12})\b", re.IGNORECASE)
AMT_PATTERN = re.compile(r"(?:₹|Rs\.?)\s*([0-9]+(?:\.[0-9]{1,2})?)")


def get_db():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        yield conn


def hash_secret(val: str) -> str:
    return hashlib.sha256(val.encode()).hexdigest()


def get_current_merchant(authorization: str = Header(None), conn=Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer API key")
    raw_key = authorization.split(" ", 1)[1].strip()
    key_hash = hash_secret(raw_key)
    row = conn.execute(
        "SELECT * FROM merchants WHERE api_key_hash = %s", (key_hash,)
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid API key")
    return row


class RegisterReq(BaseModel):
    store_name: str
    email: str
    password: str


class LoginReq(BaseModel):
    email: str
    password: str


class ImapConfigReq(BaseModel):
    upi_id: str
    gmail_address: str
    app_password: str
    webhook_url: str | None = None


class CreateOrderReq(BaseModel):
    amount: float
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
        (req.store_name, req.email.lower(), hash_secret(req.password), webhook_secret, hash_secret(raw_api_key)),
    ).fetchone()
    conn.commit()
    return {"merchant": row, "api_key": raw_api_key, "webhook_secret": webhook_secret}


@app.post("/v1/auth/login")
def login(req: LoginReq, conn=Depends(get_db)):
    row = conn.execute(
        "SELECT * FROM merchants WHERE email = %s AND password_hash = %s",
        (req.email.lower(), hash_secret(req.password)),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    # Issue a fresh rotated key or return status (store plain key on create/rotate)
    new_key = "mgw_live_" + secrets.token_hex(16)
    conn.execute("UPDATE merchants SET api_key_hash = %s WHERE id = %s", (hash_secret(new_key), row["id"]))
    conn.commit()
    return {
        "merchant": {
            "id": row["id"],
            "store_name": row["store_name"],
            "email": row["email"],
            "upi_id": row["upi_id"],
            "gmail_address": row["gmail_address"],
            "webhook_url": row["webhook_url"],
        },
        "api_key": new_key,
    }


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
    row = conn.execute(
        """
        INSERT INTO transactions (merchant_id, order_id, amount, customer_ref, return_url, status)
        VALUES (%s, %s, %s, %s, %s, 'pending')
        RETURNING order_id, amount, status, created_at
        """,
        (merchant["id"], order_id, req.amount, req.customer_ref, req.return_url),
    ).fetchone()
    conn.commit()
    upi_intent = f"upi://pay?pa={merchant['upi_id']}&pn={merchant['store_name']}&am={req.amount:.2f}&cu=INR&tn={order_id}"
    return {**row, "upi_id": merchant["upi_id"], "upi_intent": upi_intent}


@app.post("/v1/orders/{order_id}/verify")
def verify_order(order_id: str, req: VerifyOrderReq, merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    order = conn.execute(
        "SELECT * FROM transactions WHERE order_id = %s AND merchant_id = %s",
        (order_id, merchant["id"]),
    ).fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")
    if order["status"] == "paid":
        return {"status": "paid", "order_id": order_id, "txn_ref_id": order["txn_ref_id"]}

    ref_clean = req.txn_ref_id.strip().upper()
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

    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=15)
        mail.login(merchant["gmail_address"], app_pw)
        mail.select("INBOX")
        _, msgs = mail.search(None, "ALL")
        matched = False
        for num in reversed((msgs[0] or b"").split()[-15:]):
            _, data = mail.fetch(num, "(RFC822)")
            msg = email.message_from_bytes(data[0][1])
            body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() in ("text/plain", "text/html"):
                        body += part.get_payload(decode=True).decode(errors="ignore")
            else:
                body = msg.get_payload(decode=True).decode(errors="ignore")

            amt_match = AMT_PATTERN.search(body)
            found_refs = [m.group(1).upper() for m in TXN_PATTERN.finditer(body)]
            if amt_match and float(amt_match.group(1)) == float(order["amount"]) and ref_clean in found_refs:
                matched = True
                break
        mail.logout()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"IMAP check failed: {exc}")

    if not matched:
        return {"status": "pending", "message": "Matching payment not found in Gmail yet"}

    now = datetime.now(timezone.utc)
    conn.execute(
        "INSERT INTO used_txn_refs (merchant_id, txn_ref_id, order_id) VALUES (%s, %s, %s)",
        (merchant["id"], ref_clean, order_id),
    )
    conn.execute(
        "UPDATE transactions SET status = 'paid', txn_ref_id = %s, paid_at = %s WHERE id = %s",
        (ref_clean, now, order["id"]),
    )
    conn.commit()
    return {"status": "paid", "order_id": order_id, "txn_ref_id": ref_clean, "paid_at": now.isoformat()}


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
