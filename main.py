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
from urllib.request import Request as UrlRequest, urlopen

from fastapi import FastAPI, HTTPException, Header, Depends, BackgroundTasks, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import psycopg
from psycopg.rows import dict_row
from cryptography.fernet import Fernet

app = FastAPI(title="Max Gateway API")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

DATABASE_URL = os.environ["DATABASE_URL"]
FERNET_KEY = os.environ["FERNET_KEY"]
FRONTEND_URL = os.environ.get("FRONTEND_URL", "https://gateway.pages.dev").rstrip("/")
APPS_SCRIPT_URL = os.environ.get("APPS_SCRIPT_URL", "").strip()
cipher = Fernet(FERNET_KEY.encode())

IST = timezone(timedelta(hours=5, minutes=30))
ORDER_EXPIRY_MINUTES = 10

TXN_PATTERN = re.compile(r"\b(FMPIB[A-Z0-9]{6,18}|\d{12})\b", re.IGNORECASE)
AMT_PATTERN = re.compile(r"(?:₹|Rs\.?|INR)\s*([0-9,]+(?:\.[0-9]{1,2})?)", re.IGNORECASE)
ALLOWED_SENDERS = (
    "fampay",
    "famapp",
    "idfcbank",
    "axisbank",
    "hdfcbank",
    "icicibank",
    "sbi",
    "yesbank",
    "kotak",
    "paytm",
)


def get_db():
    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        yield conn


def ensure_otp_table(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS otp_codes (
            email TEXT PRIMARY KEY,
            otp_hash TEXT NOT NULL,
            expires_at TIMESTAMPTZ NOT NULL,
            created_at TIMESTAMPTZ DEFAULT NOW()
        );
        """
    )


def ensure_schema():
    """Safely add optional columns and OTP table in Neon."""
    try:
        with psycopg.connect(DATABASE_URL) as conn:
            conn.execute("ALTER TABLE merchants ADD COLUMN IF NOT EXISTS dashboard_token_hash TEXT;")
            conn.execute("ALTER TABLE merchants ADD COLUMN IF NOT EXISTS avatar_url TEXT;")
            conn.execute("ALTER TABLE transactions ADD COLUMN IF NOT EXISTS note TEXT;")
            conn.execute("ALTER TABLE merchants ADD COLUMN IF NOT EXISTS alert_login_ip BOOLEAN DEFAULT TRUE;")
            conn.execute("ALTER TABLE merchants ADD COLUMN IF NOT EXISTS alert_payment_verified BOOLEAN DEFAULT TRUE;")
            conn.execute("ALTER TABLE merchants ADD COLUMN IF NOT EXISTS alert_security_change BOOLEAN DEFAULT TRUE;")
            ensure_otp_table(conn)
            conn.commit()
    except Exception as exc:
        print(f"[schema_warning] {exc}")


ensure_schema()


def expire_stale_orders(conn):
    """Automatically mark unpaid pending orders older than 10 minutes as expired."""
    conn.execute(
        """
        UPDATE transactions
        SET status = 'expired'
        WHERE status = 'pending'
          AND created_at < NOW() - (%s * INTERVAL '1 minute')
        """,
        (ORDER_EXPIRY_MINUTES,),
    )
    conn.commit()


def hash_token(val: str) -> str:
    return hashlib.sha256(val.encode()).hexdigest()


def hash_password(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 200_000).hex()
    return f"{salt}${dk}"


def verify_password(password: str, stored: str) -> bool:
    if "$" not in stored:
        return hmac.compare_digest(hashlib.sha256(password.encode()).hexdigest(), stored)
    salt, _ = stored.split("$", 1)
    return hmac.compare_digest(hash_password(password, salt), stored)


def format_mid(merchant_id: int) -> str:
    return f"MGW{100000 + int(merchant_id)}"


def now_ist_str() -> str:
    return datetime.now(IST).strftime("%d %b %Y, %I:%M %p IST")


def get_client_meta(request: Request) -> tuple[str, str]:
    forwarded = request.headers.get("x-forwarded-for", "")
    ip = forwarded.split(",")[0].strip() if forwarded else (request.client.host if request.client else "Unknown")
    device = (request.headers.get("user-agent") or "Unknown Device")[:140]
    return ip, device


def serialize_merchant(row: dict, api_key: str | None = None) -> dict:
    data = {
        "id": row["id"],
        "merchant_id": format_mid(row["id"]),
        "store_name": row["store_name"],
        "email": row["email"],
        "upi_id": row["upi_id"] or "",
        "avatar_url": row.get("avatar_url") or "",
        "gmail_address": row["gmail_address"] or "",
        "gmail_email": row["gmail_address"] or "",
        "gmail_connected": bool(row["gmail_address"] and row["encrypted_app_password"]),
        "apps_script_connected": bool(APPS_SCRIPT_URL),
        "alert_login_ip": True if row.get("alert_login_ip") is None else bool(row["alert_login_ip"]),
        "alert_payment_verified": True if row.get("alert_payment_verified") is None else bool(row["alert_payment_verified"]),
        "alert_security_change": True if row.get("alert_security_change") is None else bool(row["alert_security_change"]),
        "webhook_url": row["webhook_url"] or "",
        "webhook_secret": row["webhook_secret"] or "",
    }
    if api_key:
        data["api_key"] = api_key
    return data


def get_current_merchant(authorization: str = Header(None), conn=Depends(get_db)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer token")
    raw_token = authorization.split(" ", 1)[1].strip()
    if not raw_token:
        raise HTTPException(status_code=401, detail="Empty Bearer token")
    token_hash = hash_token(raw_token)
    row = conn.execute(
        "SELECT * FROM merchants WHERE api_key_hash = %s OR dashboard_token_hash = %s",
        (token_hash, token_hash),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    return row


# =========================================================================
# GOOGLE APPS SCRIPT EMAIL & OTP RELAY
# =========================================================================
def send_apps_script_alert(alert_type: str, to_email: str, extra: dict | None = None) -> bool:
    if not APPS_SCRIPT_URL or not to_email:
        return False

    payload = {
        "type": alert_type,
        "action": alert_type,
        "to": to_email,
        "email": to_email,
        "ist_time": now_ist_str(),
        "requested_at": now_ist_str(),
        **(extra or {}),
    }
    body = json.dumps(payload).encode()
    req = UrlRequest(
        APPS_SCRIPT_URL,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urlopen(req, timeout=14) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict) and parsed.get("success") is False:
                raise RuntimeError(parsed.get("error", "Apps Script relay error"))
        except json.JSONDecodeError:
            pass
        return 200 <= resp.status < 400


def send_apps_script_alert_safe(alert_type: str, to_email: str, extra: dict | None = None):
    try:
        send_apps_script_alert(alert_type, to_email, extra)
    except Exception:
        pass


def send_webhook(webhook_url: str, webhook_secret: str, payload: dict) -> dict:
    body = json.dumps(payload).encode()
    sig = hmac.new((webhook_secret or "").encode(), body, hashlib.sha256).hexdigest()
    req = UrlRequest(
        webhook_url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "X-MaxGateway-Signature": sig,
        },
        method="POST",
    )
    with urlopen(req, timeout=8) as resp:
        return {"delivered": True, "http_status": resp.status}


def send_webhook_safe(webhook_url: str, webhook_secret: str, payload: dict):
    try:
        send_webhook(webhook_url, webhook_secret, payload)
    except Exception:
        pass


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
    raw = re.sub(r"<style[\s\S]*?</style>", " ", raw, flags=re.IGNORECASE)
    return re.sub(r"<[^>]+>", " ", raw)


# =========================================================================
# REQUEST MODELS
# =========================================================================
class RegisterReq(BaseModel):
    store_name: str | None = None
    business_name: str | None = None
    name: str | None = None
    email: str
    password: str = Field(min_length=4)


class LoginReq(BaseModel):
    email: str | None = None
    username: str | None = None
    password: str


class SendOtpReq(BaseModel):
    email: str


class VerifyOtpReq(BaseModel):
    email: str
    otp: str | int


class ImapConfigReq(BaseModel):
    upi_id: str | None = None
    vpa: str | None = None
    gmail_address: str | None = None
    gmail_email: str | None = None
    email: str | None = None
    app_password: str | None = None
    gmail_app_password: str | None = None
    webhook_url: str | None = None


class EmailAlertsReq(BaseModel):
    alert_login_ip: bool | None = None
    alert_payment_verified: bool | None = None
    alert_security_change: bool | None = None
    login_ip: bool | None = None
    payment_verified: bool | None = None
    security_change: bool | None = None


class WebhookConfigReq(BaseModel):
    webhook_url: str | None = None
    url: str | None = None
    test: bool = False


class ProfileUpdateReq(BaseModel):
    store_name: str | None = None
    email: str | None = None
    upi_id: str | None = None
    avatar_url: str | None = None
    current_password: str | None = None
    new_password: str | None = None
    alert_login_ip: bool | None = None
    alert_payment_verified: bool | None = None
    alert_security_change: bool | None = None


class CreateOrderReq(BaseModel):
    amount: float = Field(gt=0)
    order_id: str | None = None
    customer_ref: str | None = None
    customer_name: str | None = None
    description: str | None = None
    note: str | None = None
    return_url: str | None = None


class VerifyOrderReq(BaseModel):
    order_id: str | None = None
    txn_ref_id: str | None = None
    utr: str | None = None
    reference_id: str | None = None
    transaction_id: str | None = None


# =========================================================================
# HEALTH & ROOT
# =========================================================================
@app.get("/")
@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "Max Gateway API",
        "apps_script_connected": bool(APPS_SCRIPT_URL),
    }


# =========================================================================
# AUTHENTICATION & SERVER-SIDE OTP (NEON PERSISTED)
# =========================================================================
@app.post("/v1/auth/register")
def register(req: RegisterReq, conn=Depends(get_db)):
    clean_email = req.email.strip().lower()
    store_name = (req.store_name or req.business_name or req.name or "Merchant Store").strip()
    if not clean_email or "@" not in clean_email:
        raise HTTPException(status_code=400, detail="Enter a valid email address")

    exists = conn.execute("SELECT id FROM merchants WHERE email = %s", (clean_email,)).fetchone()
    if exists:
        raise HTTPException(status_code=400, detail="Email already registered. Please sign in.")

    raw_api_key = "mgw_live_" + secrets.token_hex(16)
    dash_token = "dash_" + secrets.token_hex(16)
    webhook_secret = "whsec_" + secrets.token_hex(16)

    row = conn.execute(
        """
        INSERT INTO merchants (store_name, email, password_hash, webhook_secret, api_key_hash, dashboard_token_hash)
        VALUES (%s, %s, %s, %s, %s, %s)
        RETURNING *
        """,
        (
            store_name,
            clean_email,
            hash_password(req.password),
            webhook_secret,
            hash_token(raw_api_key),
            hash_token(dash_token),
        ),
    ).fetchone()
    conn.commit()

    merchant_data = serialize_merchant(row, api_key=raw_api_key)
    return {
        "merchant": merchant_data,
        "user": merchant_data,
        "access_token": dash_token,
        "api_key": raw_api_key,
        "webhook_secret": webhook_secret,
    }


@app.post("/v1/auth/login")
def login(req: LoginReq, request: Request, bg: BackgroundTasks, conn=Depends(get_db)):
    clean_email = (req.email or req.username or "").strip().lower()
    row = conn.execute("SELECT * FROM merchants WHERE email = %s", (clean_email,)).fetchone()
    if not row or not verify_password(req.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    dash_token = "dash_" + secrets.token_hex(16)
    conn.execute(
        "UPDATE merchants SET dashboard_token_hash = %s WHERE id = %s",
        (hash_token(dash_token), row["id"]),
    )
    conn.commit()

    login_alert_on = True if row.get("alert_login_ip") is None else bool(row["alert_login_ip"])
    if login_alert_on:
        ip, device = get_client_meta(request)
        bg.add_task(
            send_apps_script_alert_safe,
            "login_ip",
            row["email"],
            {"store_name": row["store_name"], "ip": ip, "device": device},
        )

    merchant_data = serialize_merchant(row)
    return {
        "merchant": merchant_data,
        "user": merchant_data,
        "access_token": dash_token,
        "webhook_secret": row["webhook_secret"],
    }


@app.post("/v1/auth/send-otp")
def send_login_otp(req: SendOtpReq, request: Request, conn=Depends(get_db)):
    clean_email = req.email.strip().lower()
    row = conn.execute("SELECT id, email, store_name FROM merchants WHERE email = %s", (clean_email,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="No merchant account found for this email")
    if not APPS_SCRIPT_URL:
        raise HTTPException(status_code=503, detail="Mail relay not configured on server")

    ensure_otp_table(conn)
    now_utc = datetime.now(timezone.utc)

    # Prevent duplicate button-taps/retries within 60s from overwriting an active OTP in Neon
    existing = conn.execute("SELECT expires_at FROM otp_codes WHERE email = %s", (clean_email,)).fetchone()
    if existing and existing["expires_at"] > now_utc + timedelta(minutes=4):
        return {"sent": True, "message": "6-digit code already sent to your Gmail. Check your inbox."}

    otp_code = f"{secrets.randbelow(900000) + 100000}"
    expires_at = now_utc + timedelta(minutes=5)

    conn.execute(
        """
        INSERT INTO otp_codes (email, otp_hash, expires_at, created_at)
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (email) DO UPDATE
        SET otp_hash = EXCLUDED.otp_hash,
            expires_at = EXCLUDED.expires_at,
            created_at = EXCLUDED.created_at
        """,
        (clean_email, hash_token(otp_code), expires_at, now_utc),
    )
    conn.commit()

    ip, device = get_client_meta(request)
    try:
        send_apps_script_alert(
            "otp",
            clean_email,
            {
                "otp": otp_code,
                "code": otp_code,
                "store_name": row["store_name"],
                "valid_for": "5 Minutes",
                "ip": ip,
                "device": device,
            },
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to send OTP email: {exc}")

    return {"sent": True, "message": "6-digit verification code sent"}


@app.post("/v1/auth/verify-otp")
def verify_login_otp(req: VerifyOtpReq, request: Request, bg: BackgroundTasks, conn=Depends(get_db)):
    clean_email = req.email.strip().lower()
    clean_otp = re.sub(r"\D", "", str(req.otp or ""))
    if len(clean_otp) != 6:
        raise HTTPException(status_code=400, detail="Enter a valid 6-digit verification code")

    ensure_otp_table(conn)
    otp_record = conn.execute("SELECT * FROM otp_codes WHERE email = %s", (clean_email,)).fetchone()
    if not otp_record or datetime.now(timezone.utc) > otp_record["expires_at"]:
        raise HTTPException(status_code=400, detail="Verification code expired. Request a new code.")
    if not hmac.compare_digest(otp_record["otp_hash"], hash_token(clean_otp)):
        raise HTTPException(status_code=401, detail="Invalid 6-digit verification code")

    conn.execute("DELETE FROM otp_codes WHERE email = %s", (clean_email,))
    row = conn.execute("SELECT * FROM merchants WHERE email = %s", (clean_email,)).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Merchant not found")

    dash_token = "dash_" + secrets.token_hex(16)
    conn.execute(
        "UPDATE merchants SET dashboard_token_hash = %s WHERE id = %s",
        (hash_token(dash_token), row["id"]),
    )
    conn.commit()

    login_alert_on = True if row.get("alert_login_ip") is None else bool(row["alert_login_ip"])
    if login_alert_on:
        ip, device = get_client_meta(request)
        bg.add_task(
            send_apps_script_alert_safe,
            "login_ip",
            row["email"],
            {"store_name": row["store_name"], "ip": ip, "device": device},
        )

    merchant_data = serialize_merchant(row)
    return {
        "merchant": merchant_data,
        "user": merchant_data,
        "access_token": dash_token,
        "webhook_secret": row["webhook_secret"],
    }


@app.post("/v1/auth/rotate-key")
def rotate_api_key(merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    new_key = "mgw_live_" + secrets.token_hex(16)
    conn.execute(
        "UPDATE merchants SET api_key_hash = %s WHERE id = %s",
        (hash_token(new_key), merchant["id"]),
    )
    conn.commit()
    return {"api_key": new_key}


# =========================================================================
# MERCHANT PROFILE, PHOTO, EMAIL ALERTS, GMAIL IMAP & WEBHOOKS
# =========================================================================
@app.get("/v1/merchant/profile")
def get_profile(merchant=Depends(get_current_merchant)):
    data = serialize_merchant(merchant)
    return {"merchant": data, "user": data}


@app.post("/v1/merchant/profile")
@app.patch("/v1/merchant/profile")
def update_profile(
    req: ProfileUpdateReq,
    request: Request,
    bg: BackgroundTasks,
    merchant=Depends(get_current_merchant),
    conn=Depends(get_db),
):
    if req.new_password:
        if not req.current_password or not verify_password(req.current_password, merchant["password_hash"]):
            raise HTTPException(status_code=400, detail="Current password is incorrect")
        conn.execute(
            "UPDATE merchants SET password_hash = %s WHERE id = %s",
            (hash_password(req.new_password), merchant["id"]),
        )
        conn.commit()

        sec_alert_on = True if merchant.get("alert_security_change") is None else bool(merchant["alert_security_change"])
        if sec_alert_on:
            ip, device = get_client_meta(request)
            bg.add_task(
                send_apps_script_alert_safe,
                "security_change",
                merchant["email"],
                {
                    "store_name": merchant["store_name"],
                    "event_detail": "Account password updated",
                    "ip": ip,
                    "device": device,
                },
            )
        return {"updated": True, "message": "Password updated"}

    store_name = (req.store_name or merchant["store_name"]).strip()
    new_email = (req.email or merchant["email"]).strip().lower()
    upi_id = (req.upi_id if req.upi_id is not None else (merchant["upi_id"] or "")).strip()
    avatar_url = (req.avatar_url if req.avatar_url is not None else (merchant.get("avatar_url") or "")).strip()
    alert_login_ip = req.alert_login_ip if req.alert_login_ip is not None else (
        True if merchant.get("alert_login_ip") is None else bool(merchant["alert_login_ip"])
    )
    alert_payment_verified = req.alert_payment_verified if req.alert_payment_verified is not None else (
        True if merchant.get("alert_payment_verified") is None else bool(merchant["alert_payment_verified"])
    )
    alert_security_change = req.alert_security_change if req.alert_security_change is not None else (
        True if merchant.get("alert_security_change") is None else bool(merchant["alert_security_change"])
    )

    try:
        row = conn.execute(
            """
            UPDATE merchants
            SET store_name = %s,
                email = %s,
                upi_id = %s,
                avatar_url = %s,
                alert_login_ip = %s,
                alert_payment_verified = %s,
                alert_security_change = %s
            WHERE id = %s
            RETURNING *
            """,
            (
                store_name,
                new_email,
                upi_id,
                avatar_url or None,
                alert_login_ip,
                alert_payment_verified,
                alert_security_change,
                merchant["id"],
            ),
        ).fetchone()
        conn.commit()
    except psycopg.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(status_code=400, detail="Email already in use by another account")

    data = serialize_merchant(row)
    return {"merchant": data, "user": data}


@app.get("/v1/integrations/email-alerts")
def get_email_alerts(merchant=Depends(get_current_merchant)):
    return {
        "apps_script_connected": bool(APPS_SCRIPT_URL),
        "alert_login_ip": True if merchant.get("alert_login_ip") is None else bool(merchant["alert_login_ip"]),
        "alert_payment_verified": True if merchant.get("alert_payment_verified") is None else bool(merchant["alert_payment_verified"]),
        "alert_security_change": True if merchant.get("alert_security_change") is None else bool(merchant["alert_security_change"]),
    }


@app.post("/v1/integrations/email-alerts")
def save_email_alerts(req: EmailAlertsReq, merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    login_ip = req.alert_login_ip if req.alert_login_ip is not None else (
        req.login_ip if req.login_ip is not None else bool(merchant.get("alert_login_ip", True))
    )
    payment_verified = req.alert_payment_verified if req.alert_payment_verified is not None else (
        req.payment_verified if req.payment_verified is not None else bool(merchant.get("alert_payment_verified", True))
    )
    security_change = req.alert_security_change if req.alert_security_change is not None else (
        req.security_change if req.security_change is not None else bool(merchant.get("alert_security_change", True))
    )

    conn.execute(
        """
        UPDATE merchants
        SET alert_login_ip = %s,
            alert_payment_verified = %s,
            alert_security_change = %s
        WHERE id = %s
        """,
        (login_ip, payment_verified, security_change, merchant["id"]),
    )
    conn.commit()
    return {
        "saved": True,
        "apps_script_connected": bool(APPS_SCRIPT_URL),
        "alert_login_ip": login_ip,
        "alert_payment_verified": payment_verified,
        "alert_security_change": security_change,
    }


@app.post("/v1/integrations/imap")
def save_imap(req: ImapConfigReq, merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    upi_id = (req.upi_id or req.vpa or "").strip()
    gmail_addr = (req.gmail_address or req.gmail_email or req.email or "").strip().lower()
    raw_pw = (req.app_password or req.gmail_app_password or "").replace(" ", "").strip()

    if not upi_id or "@" not in upi_id:
        raise HTTPException(status_code=400, detail="Enter a valid UPI ID (e.g., store@fam)")
    if not gmail_addr or "@" not in gmail_addr:
        raise HTTPException(status_code=400, detail="Enter a valid Gmail address")
    if len(raw_pw) < 16:
        raise HTTPException(status_code=400, detail="Enter the 16-character Google App Password")

    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=12)
        mail.login(gmail_addr, raw_pw)
        mail.logout()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Gmail IMAP login failed: {exc}")

    encrypted_pw = cipher.encrypt(raw_pw.encode()).decode()
    webhook_url = req.webhook_url if req.webhook_url is not None else merchant["webhook_url"]

    conn.execute(
        """
        UPDATE merchants
        SET upi_id = %s, gmail_address = %s, encrypted_app_password = %s, webhook_url = %s
        WHERE id = %s
        """,
        (upi_id, gmail_addr, encrypted_pw, webhook_url, merchant["id"]),
    )
    conn.commit()
    return {
        "connected": True,
        "gmail_connected": True,
        "upi_id": upi_id,
        "gmail_address": gmail_addr,
    }


@app.post("/v1/integrations/webhook")
def save_or_test_webhook(req: WebhookConfigReq, merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    webhook_url = (req.webhook_url or req.url or "").strip()
    if req.test:
        target = webhook_url or (merchant["webhook_url"] or "").strip()
        if not target:
            raise HTTPException(status_code=400, detail="Save a webhook URL first")
        sample = {
            "event": "order.paid",
            "order_id": "ORD_TEST101",
            "amount": 10.00,
            "rail": "fampay_wallet",
            "reference_id": "FMPIB7163685435",
            "status": "confirmed",
        }
        try:
            res = send_webhook(target, merchant["webhook_secret"] or "", sample)
            return {**res, "payload": sample}
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Webhook delivery failed: {exc}")

    conn.execute(
        "UPDATE merchants SET webhook_url = %s WHERE id = %s",
        (webhook_url or None, merchant["id"]),
    )
    conn.commit()
    return {"saved": True, "webhook_url": webhook_url}


# =========================================================================
# ORDERS & VERIFICATION (WITH 10-MINUTE AUTO EXPIRY)
# =========================================================================
@app.post("/v1/orders")
def create_order(req: CreateOrderReq, merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    if not merchant["upi_id"]:
        raise HTTPException(status_code=400, detail="Configure your receiving UPI ID first in Gmail & UPI")

    expire_stale_orders(conn)

    order_id = req.order_id or ("ORD_" + secrets.token_hex(4).upper())
    customer_ref = req.customer_ref or req.customer_name
    note = req.note or req.description or "UPI payment"

    try:
        row = conn.execute(
            """
            INSERT INTO transactions (merchant_id, order_id, amount, customer_ref, return_url, note, status)
            VALUES (%s, %s, %s, %s, %s, %s, 'pending')
            RETURNING order_id, amount, note, status, created_at
            """,
            (merchant["id"], order_id, req.amount, customer_ref, req.return_url, note),
        ).fetchone()
        conn.commit()
    except psycopg.errors.UniqueViolation:
        conn.rollback()
        raise HTTPException(status_code=409, detail="Order ID already exists")

    expires_at = row["created_at"] + timedelta(minutes=ORDER_EXPIRY_MINUTES)
    upi_intent = (
        f"upi://pay?pa={quote(merchant['upi_id'])}"
        f"&pn={quote(merchant['store_name'])}"
        f"&am={req.amount:.2f}&cu=INR&tn={quote(order_id)}"
    )
    checkout_url = f"{FRONTEND_URL}/?order_id={quote(order_id)}"
    return {
        **row,
        "expires_at": expires_at.isoformat(),
        "upi_id": merchant["upi_id"],
        "store_name": merchant["store_name"],
        "avatar_url": merchant.get("avatar_url") or "",
        "upi_intent": upi_intent,
        "checkout_url": checkout_url,
    }


def _check_and_verify_order(
    order_id: str,
    raw_ref: str | None,
    bg: BackgroundTasks,
    conn,
):
    expire_stale_orders(conn)

    order = conn.execute("SELECT * FROM transactions WHERE order_id = %s", (order_id,)).fetchone()
    if not order:
        raise HTTPException(status_code=404, detail="Order not found")

    merchant = conn.execute("SELECT * FROM merchants WHERE id = %s", (order["merchant_id"],)).fetchone()
    if not merchant:
        raise HTTPException(status_code=404, detail="Merchant not found")

    upi_id = merchant["upi_id"] or ""
    avatar_url = merchant.get("avatar_url") or ""
    expires_at = order["created_at"] + timedelta(minutes=ORDER_EXPIRY_MINUTES)
    upi_intent = (
        f"upi://pay?pa={quote(upi_id)}"
        f"&pn={quote(merchant['store_name'])}"
        f"&am={float(order['amount']):.2f}&cu=INR&tn={quote(order_id)}"
    )

    if order["status"] == "paid":
        return {
            "status": "paid",
            "payment_status": "paid",
            "order_id": order_id,
            "amount": float(order["amount"]),
            "store_name": merchant["store_name"],
            "avatar_url": avatar_url,
            "upi_id": upi_id,
            "upi_intent": upi_intent,
            "txn_ref_id": order["txn_ref_id"],
            "utr": order["txn_ref_id"],
            "reference_id": order["txn_ref_id"],
        }

    # Enforce 10-minute expiration
    if order["status"] in ("expired", "failed") or datetime.now(timezone.utc) > expires_at:
        if order["status"] == "pending":
            conn.execute("UPDATE transactions SET status = 'expired' WHERE id = %s", (order["id"],))
            conn.commit()
        return {
            "status": "expired",
            "payment_status": "expired",
            "order_id": order_id,
            "amount": float(order["amount"]),
            "store_name": merchant["store_name"],
            "avatar_url": avatar_url,
            "upi_id": upi_id,
            "message": "Order expired after 10 minutes without payment",
        }

    if not raw_ref or not raw_ref.strip():
        return {
            "status": "pending",
            "payment_status": "pending",
            "order_id": order_id,
            "amount": float(order["amount"]),
            "store_name": merchant["store_name"],
            "avatar_url": avatar_url,
            "upi_id": upi_id,
            "upi_intent": upi_intent,
            "expires_at": expires_at.isoformat(),
        }

    ref_clean = raw_ref.strip().upper()
    if not TXN_PATTERN.fullmatch(ref_clean):
        raise HTTPException(status_code=400, detail="Enter a valid FamPay FMPIB... ID or 12-digit UTR")

    already_used = conn.execute(
        "SELECT id FROM used_txn_refs WHERE merchant_id = %s AND txn_ref_id = %s",
        (merchant["id"], ref_clean),
    ).fetchone()
    if already_used:
        raise HTTPException(status_code=409, detail="Transaction ID already used")

    if not merchant["gmail_address"] or not merchant["encrypted_app_password"]:
        raise HTTPException(status_code=400, detail="Merchant Gmail IMAP is not connected yet")

    app_pw = cipher.decrypt(merchant["encrypted_app_password"].encode()).decode()
    expected_amount = Decimal(str(order["amount"])).quantize(Decimal("0.01"))
    min_email_time = order["created_at"] - timedelta(minutes=5)

    mail = None
    matched = False
    try:
        mail = imaplib.IMAP4_SSL("imap.gmail.com", 993, timeout=15)
        mail.login(merchant["gmail_address"], app_pw)
        mail.select("INBOX", readonly=True)

        _, msgs = mail.search(None, f'(TEXT "{ref_clean}")')
        msg_ids = (msgs[0] or b"").split()
        if not msg_ids:
            _, msgs = mail.search(None, "ALL")
            msg_ids = (msgs[0] or b"").split()[-15:]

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
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"IMAP check failed: {exc}")
    finally:
        if mail:
            try:
                mail.logout()
            except Exception:
                pass

    if not matched:
        return {
            "status": "pending",
            "payment_status": "pending",
            "message": "Matching payment not found in Gmail yet",
        }

    now = datetime.now(timezone.utc)
    try:
        conn.execute(
            "INSERT INTO used_txn_refs (merchant_id, txn_ref_id, order_id) VALUES (%s, %s, %s)",
            (merchant["id"], ref_clean, order_id),
        )
        conn.execute(
            "UPDATE transactions SET status = 'paid', txn_ref_id = %s, paid_at = %s WHERE id = %s",
            (ref_clean, now, order["id"]),
        )
        conn.commit()
    except psycopg.errors.UniqueViolation:
        conn.rollback()
        recheck = conn.execute("SELECT * FROM transactions WHERE order_id = %s", (order_id,)).fetchone()
        if recheck and recheck["status"] == "paid":
            return {
                "status": "paid",
                "payment_status": "paid",
                "order_id": order_id,
                "amount": float(expected_amount),
                "txn_ref_id": recheck["txn_ref_id"],
                "utr": recheck["txn_ref_id"],
                "reference_id": recheck["txn_ref_id"],
            }
        raise HTTPException(status_code=409, detail="Transaction ID already used")

    rail = "fampay_wallet" if ref_clean.startswith("FMPIB") else "upi_npci"
    result = {
        "event": "order.paid",
        "status": "paid",
        "payment_status": "paid",
        "order_id": order_id,
        "amount": float(expected_amount),
        "rail": rail,
        "customer_ref": order["customer_ref"],
        "txn_ref_id": ref_clean,
        "utr": ref_clean,
        "reference_id": ref_clean,
        "paid_at": now.isoformat(),
    }
    if merchant.get("webhook_url") and merchant.get("webhook_secret"):
        bg.add_task(send_webhook_safe, merchant["webhook_url"], merchant["webhook_secret"], result)

    pay_alert_on = True if merchant.get("alert_payment_verified") is None else bool(merchant["alert_payment_verified"])
    if pay_alert_on:
        bg.add_task(
            send_apps_script_alert_safe,
            "payment_verified",
            merchant["email"],
            {
                "store_name": merchant["store_name"],
                "upi_id": merchant["upi_id"] or "",
                "mid": format_mid(merchant["id"]),
                "order_id": order_id,
                "amount": float(expected_amount),
                "rail": rail,
                "utr": ref_clean,
                "reference_id": ref_clean,
                "note": order.get("note") or "",
                "customer_ref": order["customer_ref"] or "",
            },
        )

    return result


@app.get("/v1/orders/{order_id}/verify")
def poll_order_status(order_id: str, bg: BackgroundTasks, conn=Depends(get_db)):
    return _check_and_verify_order(order_id, None, bg, conn)


@app.post("/v1/orders/{order_id}/verify")
def verify_order(order_id: str, req: VerifyOrderReq, bg: BackgroundTasks, conn=Depends(get_db)):
    raw_ref = req.txn_ref_id or req.utr or req.reference_id or req.transaction_id
    return _check_and_verify_order(order_id, raw_ref, bg, conn)


@app.get("/v1/transactions")
def list_transactions(merchant=Depends(get_current_merchant), conn=Depends(get_db)):
    expire_stale_orders(conn)
    rows = conn.execute(
        """
        SELECT order_id, amount, customer_ref, note, txn_ref_id, status, paid_at, created_at
        FROM transactions
        WHERE merchant_id = %s
        ORDER BY created_at DESC
        LIMIT 100
        """,
        (merchant["id"],),
    ).fetchall()
    return {"transactions": rows}
