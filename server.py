from fastapi import FastAPI, APIRouter, HTTPException, Header
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field
from typing import List, Optional
import uuid
from datetime import datetime, timedelta, timezone
import httpx

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

app = FastAPI()
api_router = APIRouter(prefix="/api")

ADMIN_PHONES = set(
    p.strip() for p in os.environ.get("ADMIN_PHONES", "9999999999,8178277164").split(",") if p.strip()
)
MOCK_OTP = "123456"
MERCHANT_UPI_VPA = os.environ.get("MERCHANT_UPI_VPA", "9899783297-2@ybl")
MERCHANT_NAME = os.environ.get("MERCHANT_NAME", "Fine Water")
MERCHANT_PHONE = os.environ.get("MERCHANT_PHONE", "8178277164")
RAZORPAY_KEY_ID = os.environ.get("RAZORPAY_KEY_ID", "")  # optional, blank => mock

# -------- OTP provider (MSG91) --------
# If MSG91_AUTH_KEY + MSG91_TEMPLATE_ID are set, real SMS OTPs are sent/verified
# via MSG91. Otherwise the app falls back to the mock OTP ("123456") so preview
# environments keep working without a paid SMS account.
MSG91_AUTH_KEY = os.environ.get("MSG91_AUTH_KEY", "")
MSG91_TEMPLATE_ID = os.environ.get("MSG91_TEMPLATE_ID", "")
MSG91_ENABLED = bool(MSG91_AUTH_KEY and MSG91_TEMPLATE_ID)
MSG91_SEND_URL = "https://control.msg91.com/api/v5/otp"
MSG91_VERIFY_URL = "https://control.msg91.com/api/v5/otp/verify"

# -------- Push notifications (Expo) --------
# No account/keys required for basic use - Expo's push service is free.
EXPO_PUSH_URL = "https://exp.host/--/api/v2/push/send"

FREQUENCY_DAYS = {"weekly": 7, "biweekly": 14, "monthly": 30}


def _msg91_mobile(phone: str) -> str:
    """MSG91 expects a country-code-prefixed number, e.g. 91XXXXXXXXXX."""
    digits = "".join(c for c in phone if c.isdigit())
    if len(digits) == 10:
        digits = "91" + digits
    return digits


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# -------- Models --------
class OTPSendReq(BaseModel):
    phone: str


class OTPVerifyReq(BaseModel):
    phone: str
    otp: str
    name: Optional[str] = None


class User(BaseModel):
    id: str
    phone: str
    name: Optional[str] = None
    is_admin: bool = False
    created_at: str
    push_token: Optional[str] = None


class PushTokenReq(BaseModel):
    push_token: str


class Product(BaseModel):
    id: str
    name: str
    category: str  # can, bottle, pack
    size: str  # e.g., 20L, 1L, 500ml
    price: float
    image_url: str
    description: Optional[str] = ""
    in_stock: bool = True
    created_at: str


class ProductCreate(BaseModel):
    name: str
    category: str
    size: str
    price: float
    image_url: str
    description: Optional[str] = ""
    in_stock: bool = True


class ProductUpdate(BaseModel):
    name: Optional[str] = None
    category: Optional[str] = None
    size: Optional[str] = None
    price: Optional[float] = None
    image_url: Optional[str] = None
    description: Optional[str] = None
    in_stock: Optional[bool] = None


class CartItem(BaseModel):
    product_id: str
    name: str
    size: str
    price: float
    image_url: str
    quantity: int


class OrderCreate(BaseModel):
    items: List[CartItem]
    address: str
    address_label: Optional[str] = None
    delivery_time: str  # e.g., "Today 6-8 PM"
    payment_method: str  # razorpay, phonepe, gpay, upi, cod
    subtotal: float
    delivery_fee: float
    total: float


class Order(BaseModel):
    id: str
    user_id: str
    user_phone: str
    user_name: Optional[str] = None
    items: List[CartItem]
    address: str
    delivery_time: str
    payment_method: str
    payment_status: str  # paid, cod_pending
    status: str  # Pending, Out for Delivery, Delivered
    subtotal: float
    delivery_fee: float
    total: float
    created_at: str
    updated_at: str


class StatusUpdate(BaseModel):
    status: str


class AddressCreate(BaseModel):
    label: str  # Home, Office, Second Location, etc.
    address: str
    is_default: bool = False


class AddressUpdate(BaseModel):
    label: Optional[str] = None
    address: Optional[str] = None
    is_default: Optional[bool] = None


class SubscriptionCreate(BaseModel):
    product_id: str
    quantity: int = 1
    frequency: str  # weekly, biweekly, monthly
    address: str
    delivery_time: str
    payment_method: str
    start_date: Optional[str] = None  # ISO date; default: today


class SubscriptionUpdate(BaseModel):
    action: str  # pause, resume, cancel, skip, change_frequency
    frequency: Optional[str] = None


# -------- Helpers --------
async def get_user_by_token(token: Optional[str]) -> Optional[dict]:
    if not token:
        return None
    user = await db.users.find_one({"token": token}, {"_id": 0})
    return user


async def require_user(authorization: Optional[str]) -> dict:
    token = None
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1]
    user = await get_user_by_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user


async def require_admin(authorization: Optional[str]) -> dict:
    user = await require_user(authorization)
    if not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Admin only")
    return user


# -------- Auth routes --------
@api_router.post("/auth/send-otp")
async def send_otp(req: OTPSendReq):
    if not req.phone or len(req.phone) < 10:
        raise HTTPException(status_code=400, detail="Invalid phone")

    if not MSG91_ENABLED:
        # No SMS provider configured - fall back to the mock OTP so preview
        # environments keep working without a paid SMS account.
        return {"success": True, "message": f"OTP sent to {req.phone}", "hint_otp": MOCK_OTP}

    mobile = _msg91_mobile(req.phone)
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(
                MSG91_SEND_URL,
                params={"template_id": MSG91_TEMPLATE_ID, "mobile": mobile},
                headers={"authkey": MSG91_AUTH_KEY, "Content-Type": "application/json"},
            )
        data = resp.json()
        if data.get("type") != "success":
            logger.error(f"MSG91 send-otp failed: {data}")
            raise HTTPException(status_code=502, detail="Failed to send OTP, please try again")
    except httpx.HTTPError as e:
        logger.error(f"MSG91 send-otp request error: {e}")
        raise HTTPException(status_code=502, detail="Failed to send OTP, please try again")

    return {"success": True, "message": f"OTP sent to {req.phone}"}


@api_router.post("/auth/verify-otp")
async def verify_otp(req: OTPVerifyReq):
    if MSG91_ENABLED:
        mobile = _msg91_mobile(req.phone)
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                resp = await client.get(
                    MSG91_VERIFY_URL,
                    params={"otp": req.otp, "mobile": mobile},
                    headers={"authkey": MSG91_AUTH_KEY},
                )
            data = resp.json()
        except httpx.HTTPError as e:
            logger.error(f"MSG91 verify-otp request error: {e}")
            raise HTTPException(status_code=502, detail="Could not verify OTP, please try again")
        if data.get("type") != "success":
            raise HTTPException(status_code=400, detail="Invalid OTP")
    else:
        if req.otp != MOCK_OTP:
            raise HTTPException(status_code=400, detail="Invalid OTP")

    existing = await db.users.find_one({"phone": req.phone}, {"_id": 0})
    if existing:
        # refresh token
        token = str(uuid.uuid4())
        await db.users.update_one({"phone": req.phone}, {"$set": {"token": token, "name": req.name or existing.get("name")}})
        existing["token"] = token
        if req.name:
            existing["name"] = req.name
        return {"user": {k: v for k, v in existing.items() if k != "token"}, "token": token}

    user_id = str(uuid.uuid4())
    token = str(uuid.uuid4())
    user_doc = {
        "id": user_id,
        "phone": req.phone,
        "name": req.name or "",
        "is_admin": req.phone in ADMIN_PHONES,
        "created_at": now_iso(),
        "token": token,
        "push_token": None,
    }
    await db.users.insert_one(user_doc)
    return {
        "user": {k: v for k, v in user_doc.items() if k not in ("token", "_id")},
        "token": token,
    }


@api_router.get("/auth/me")
async def get_me(authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    return {k: v for k, v in user.items() if k != "token"}


@api_router.post("/auth/push-token")
async def register_push_token(body: PushTokenReq, authorization: Optional[str] = Header(None)):
    """Save the device's Expo push token so admin notifications can reach it."""
    user = await require_user(authorization)
    await db.users.update_one({"id": user["id"]}, {"$set": {"push_token": body.push_token}})
    return {"success": True}


# -------- Product routes --------
@api_router.get("/products")
async def list_products():
    products = await db.products.find({}, {"_id": 0}).to_list(200)
    products.sort(key=lambda p: p.get("created_at", ""))
    return products


@api_router.get("/products/{product_id}")
async def get_product(product_id: str):
    p = await db.products.find_one({"id": product_id}, {"_id": 0})
    if not p:
        raise HTTPException(status_code=404, detail="Product not found")
    return p


@api_router.post("/products")
async def create_product(body: ProductCreate, authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    doc = {
        "id": str(uuid.uuid4()),
        "created_at": now_iso(),
        **body.dict(),
    }
    await db.products.insert_one(doc)
    return {k: v for k, v in doc.items() if k != "_id"}


@api_router.patch("/products/{product_id}")
async def update_product(product_id: str, body: ProductUpdate, authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    updates = {k: v for k, v in body.dict().items() if v is not None}
    if not updates:
        raise HTTPException(status_code=400, detail="No updates provided")
    res = await db.products.update_one({"id": product_id}, {"$set": updates})
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Product not found")
    p = await db.products.find_one({"id": product_id}, {"_id": 0})
    return p


@api_router.delete("/products/{product_id}")
async def delete_product(product_id: str, authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    res = await db.products.delete_one({"id": product_id})
    if res.deleted_count == 0:
        raise HTTPException(status_code=404, detail="Product not found")
    return {"success": True}


# -------- Order routes --------
@api_router.post("/orders")
async def create_order(body: OrderCreate, authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    order_id = str(uuid.uuid4())
    payment_status = "cod_pending" if body.payment_method == "cod" else "paid"
    order = {
        "id": order_id,
        "user_id": user["id"],
        "user_phone": user["phone"],
        "user_name": user.get("name", ""),
        "items": [i.dict() for i in body.items],
        "address": body.address,
        "address_label": body.address_label or "",
        "delivery_time": body.delivery_time,
        "payment_method": body.payment_method,
        "payment_status": payment_status,
        "status": "Pending",
        "subtotal": body.subtotal,
        "delivery_fee": body.delivery_fee,
        "total": body.total,
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    await db.orders.insert_one(order)
    return {k: v for k, v in order.items() if k != "_id"}


@api_router.get("/orders")
async def list_my_orders(authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    orders = await db.orders.find({"user_id": user["id"]}, {"_id": 0}).to_list(500)
    orders.sort(key=lambda o: o.get("created_at", ""), reverse=True)
    return orders


@api_router.get("/orders/{order_id}")
async def get_order(order_id: str, authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    o = await db.orders.find_one({"id": order_id}, {"_id": 0})
    if not o:
        raise HTTPException(status_code=404, detail="Order not found")
    if o["user_id"] != user["id"] and not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Forbidden")
    return o


@api_router.get("/admin/orders")
async def admin_list_orders(authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    orders = await db.orders.find({}, {"_id": 0}).to_list(1000)
    orders.sort(key=lambda o: o.get("created_at", ""), reverse=True)
    return orders


@api_router.patch("/admin/orders/{order_id}/status")
async def update_order_status(order_id: str, body: StatusUpdate, authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    if body.status not in {"Pending", "Out for Delivery", "Delivered", "Cancelled"}:
        raise HTTPException(status_code=400, detail="Invalid status")
    res = await db.orders.update_one(
        {"id": order_id},
        {"$set": {"status": body.status, "updated_at": now_iso()}},
    )
    if res.matched_count == 0:
        raise HTTPException(status_code=404, detail="Order not found")
    o = await db.orders.find_one({"id": order_id}, {"_id": 0})
    return o


async def _send_expo_push(tokens: List[str], title: str, message: str) -> int:
    """Send a push notification to a batch of Expo push tokens. Returns count sent."""
    tokens = [t for t in tokens if t and t.startswith("ExponentPushToken")]
    if not tokens:
        return 0
    messages = [{"to": t, "title": title, "body": message, "sound": "default"} for t in tokens]
    sent = 0
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            # Expo recommends batches of <= 100
            for i in range(0, len(messages), 100):
                chunk = messages[i:i + 100]
                resp = await client.post(
                    EXPO_PUSH_URL,
                    json=chunk,
                    headers={"Content-Type": "application/json", "Accept": "application/json"},
                )
                if resp.status_code == 200:
                    sent += len(chunk)
                else:
                    logger.error(f"Expo push send failed ({resp.status_code}): {resp.text}")
    except httpx.HTTPError as e:
        logger.error(f"Expo push request error: {e}")
    return sent


@api_router.post("/admin/notify")
async def admin_send_notification(body: dict, authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    title = body.get("title", "")
    message = body.get("message", "")
    doc = {
        "id": str(uuid.uuid4()),
        "title": title,
        "message": message,
        "created_at": now_iso(),
    }
    await db.notifications.insert_one(doc)

    users = await db.users.find({"push_token": {"$nin": [None, ""]}}, {"_id": 0, "push_token": 1}).to_list(5000)
    push_sent = await _send_expo_push([u["push_token"] for u in users], title, message)

    return {
        "success": True,
        "notification": {k: v for k, v in doc.items() if k != "_id"},
        "push_sent": push_sent,
        "push_eligible_users": len(users),
    }


# -------- Config route (client can fetch merchant UPI VPA, etc.) --------
@api_router.get("/config")
async def get_config():
    return {
        "merchant_upi_vpa": MERCHANT_UPI_VPA,
        "merchant_name": MERCHANT_NAME,
        "merchant_phone": MERCHANT_PHONE,
        "razorpay_key_id": RAZORPAY_KEY_ID,  # empty => client should mock
        "razorpay_enabled": bool(RAZORPAY_KEY_ID),
        "otp_mock_enabled": not MSG91_ENABLED,
    }


# -------- Address routes --------
@api_router.get("/addresses")
async def list_addresses(authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    addrs = await db.addresses.find({"user_id": user["id"]}, {"_id": 0}).to_list(50)
    addrs.sort(key=lambda a: (not a.get("is_default", False), a.get("created_at", "")))
    return addrs


@api_router.post("/addresses")
async def create_address(body: AddressCreate, authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    if not body.label.strip() or not body.address.strip():
        raise HTTPException(status_code=400, detail="Label and address required")
    doc = {
        "id": str(uuid.uuid4()),
        "user_id": user["id"],
        "label": body.label.strip(),
        "address": body.address.strip(),
        "is_default": body.is_default,
        "created_at": now_iso(),
    }
    if body.is_default:
        await db.addresses.update_many({"user_id": user["id"]}, {"$set": {"is_default": False}})
    await db.addresses.insert_one(doc)
    return {k: v for k, v in doc.items() if k != "_id"}


@api_router.patch("/addresses/{addr_id}")
async def update_address(addr_id: str, body: AddressUpdate, authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    existing = await db.addresses.find_one({"id": addr_id}, {"_id": 0})
    if not existing:
        raise HTTPException(status_code=404, detail="Not found")
    if existing["user_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="Forbidden")
    updates = {k: v for k, v in body.dict().items() if v is not None}
    if updates.get("is_default"):
        await db.addresses.update_many({"user_id": user["id"]}, {"$set": {"is_default": False}})
    if updates:
        await db.addresses.update_one({"id": addr_id}, {"$set": updates})
    return await db.addresses.find_one({"id": addr_id}, {"_id": 0})


@api_router.delete("/addresses/{addr_id}")
async def delete_address(addr_id: str, authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    existing = await db.addresses.find_one({"id": addr_id}, {"_id": 0})
    if not existing:
        raise HTTPException(status_code=404, detail="Not found")
    if existing["user_id"] != user["id"]:
        raise HTTPException(status_code=403, detail="Forbidden")
    await db.addresses.delete_one({"id": addr_id})
    return {"success": True}


# -------- Subscription helpers --------
def _add_days_iso(days: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


async def _process_due_subscriptions(user_id: Optional[str] = None):
    """Auto-create orders for any active subs whose next_delivery is <= now."""
    now = datetime.now(timezone.utc)
    query = {"status": "active"}
    if user_id:
        query["user_id"] = user_id
    subs = await db.subscriptions.find(query, {"_id": 0}).to_list(1000)
    if not subs:
        return

    # Filter to only due subs first to avoid unnecessary batch loads
    due_subs = []
    for s in subs:
        try:
            next_dt = datetime.fromisoformat(s["next_delivery"])
        except Exception:
            continue
        if next_dt <= now:
            due_subs.append(s)
    if not due_subs:
        return

    # Batch load products and users to avoid N+1
    product_ids = list({s["product_id"] for s in due_subs})
    user_ids = list({s["user_id"] for s in due_subs})
    products = await db.products.find({"id": {"$in": product_ids}}, {"_id": 0}).to_list(len(product_ids))
    users = await db.users.find({"id": {"$in": user_ids}}, {"_id": 0}).to_list(len(user_ids))
    product_map = {p["id"]: p for p in products}
    user_map = {u["id"]: u for u in users}

    for s in due_subs:
        p = product_map.get(s["product_id"])
        user = user_map.get(s["user_id"])
        if not p or not user:
            continue
        item = {
            "product_id": p["id"],
            "name": p["name"],
            "size": p["size"],
            "price": p["price"],
            "image_url": p["image_url"],
            "quantity": s["quantity"],
        }
        subtotal = p["price"] * s["quantity"]
        delivery_fee = 20.0
        total = subtotal + delivery_fee
        order = {
            "id": str(uuid.uuid4()),
            "user_id": user["id"],
            "user_phone": user["phone"],
            "user_name": user.get("name", ""),
            "items": [item],
            "address": s["address"],
            "delivery_time": s["delivery_time"],
            "payment_method": s["payment_method"],
            "payment_status": "cod_pending" if s["payment_method"] == "cod" else "paid",
            "status": "Pending",
            "subtotal": subtotal,
            "delivery_fee": delivery_fee,
            "total": total,
            "created_at": now_iso(),
            "updated_at": now_iso(),
            "subscription_id": s["id"],
        }
        await db.orders.insert_one(order)
        days = FREQUENCY_DAYS.get(s["frequency"], 7)
        await db.subscriptions.update_one(
            {"id": s["id"]},
            {"$set": {"next_delivery": _add_days_iso(days), "last_run_at": now_iso()}},
        )


# -------- Subscription routes --------
@api_router.post("/subscriptions")
async def create_subscription(body: SubscriptionCreate, authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    if body.frequency not in FREQUENCY_DAYS:
        raise HTTPException(status_code=400, detail="Invalid frequency")
    product = await db.products.find_one({"id": body.product_id}, {"_id": 0})
    if not product:
        raise HTTPException(status_code=404, detail="Product not found")
    days = FREQUENCY_DAYS[body.frequency]
    start = body.start_date or _add_days_iso(days)
    doc = {
        "id": str(uuid.uuid4()),
        "user_id": user["id"],
        "user_phone": user["phone"],
        "product_id": body.product_id,
        "product_name": product["name"],
        "product_image": product["image_url"],
        "product_size": product["size"],
        "quantity": body.quantity,
        "frequency": body.frequency,
        "address": body.address,
        "delivery_time": body.delivery_time,
        "payment_method": body.payment_method,
        "status": "active",
        "next_delivery": start,
        "created_at": now_iso(),
        "last_run_at": None,
    }
    await db.subscriptions.insert_one(doc)
    return {k: v for k, v in doc.items() if k != "_id"}


@api_router.get("/subscriptions")
async def list_my_subscriptions(authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    await _process_due_subscriptions(user["id"])
    subs = await db.subscriptions.find({"user_id": user["id"]}, {"_id": 0}).to_list(500)
    subs.sort(key=lambda s: s.get("created_at", ""), reverse=True)
    return subs


@api_router.patch("/subscriptions/{sub_id}")
async def update_subscription(sub_id: str, body: SubscriptionUpdate, authorization: Optional[str] = Header(None)):
    user = await require_user(authorization)
    s = await db.subscriptions.find_one({"id": sub_id}, {"_id": 0})
    if not s:
        raise HTTPException(status_code=404, detail="Subscription not found")
    if s["user_id"] != user["id"] and not user.get("is_admin"):
        raise HTTPException(status_code=403, detail="Forbidden")

    updates = {}
    if body.action == "pause":
        updates["status"] = "paused"
    elif body.action == "resume":
        updates["status"] = "active"
    elif body.action == "cancel":
        updates["status"] = "cancelled"
    elif body.action == "skip":
        days = FREQUENCY_DAYS.get(s["frequency"], 7)
        try:
            base = datetime.fromisoformat(s["next_delivery"])
        except Exception:
            base = datetime.now(timezone.utc)
        skipped = (base + timedelta(days=days)).isoformat()
        updates["next_delivery"] = skipped
    elif body.action == "change_frequency":
        if not body.frequency or body.frequency not in FREQUENCY_DAYS:
            raise HTTPException(status_code=400, detail="Invalid frequency")
        updates["frequency"] = body.frequency
    else:
        raise HTTPException(status_code=400, detail="Invalid action")

    await db.subscriptions.update_one({"id": sub_id}, {"$set": updates})
    updated = await db.subscriptions.find_one({"id": sub_id}, {"_id": 0})
    return updated


@api_router.get("/admin/subscriptions")
async def admin_list_subscriptions(authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    await _process_due_subscriptions()
    subs = await db.subscriptions.find({}, {"_id": 0}).to_list(1000)
    subs.sort(key=lambda s: s.get("created_at", ""), reverse=True)
    return subs


@api_router.post("/admin/subscriptions/run-due")
async def admin_run_due(authorization: Optional[str] = Header(None)):
    await require_admin(authorization)
    await _process_due_subscriptions()
    return {"success": True}


# -------- Seed --------
DEFAULT_PRODUCTS = [
    {
        "name": "Fine Water 20L Jug",
        "category": "can",
        "size": "20L",
        "price": 80.0,
        "image_url": "https://images.unsplash.com/photo-1701478008235-da625f3d72d5?crop=entropy&cs=srgb&fm=jpg&ixid=M3w3NTY2Nzh8MHwxfHNlYXJjaHwxfHx3YXRlciUyMGRlbGl2ZXJ5JTIwanVnJTIwMjBsfGVufDB8fHx8MTc4NDYzMDA5N3ww&ixlib=rb-4.1.0&q=85",
        "description": "Premium 20-litre refillable water jug. Perfect for homes and offices.",
        "in_stock": True,
    },
    {
        "name": "Fine Water 1L Bottle",
        "category": "bottle",
        "size": "1L",
        "price": 25.0,
        "image_url": "https://images.unsplash.com/photo-1616118132534-381148898bb4?crop=entropy&cs=srgb&fm=jpg&ixid=M3w4NTYxODl8MHwxfHNlYXJjaHwxfHxwcmVtaXVtJTIwbWluZXJhbCUyMHdhdGVyJTIwYm90dGxlJTIwaXNvbGF0ZWR8ZW58MHx8fHwxNzg0NjMwMDk3fDA&ixlib=rb-4.1.0&q=85",
        "description": "Crisp, mineral-rich 1L premium bottle.",
        "in_stock": True,
    },
    {
        "name": "Fine Water 500ml Bottle",
        "category": "bottle",
        "size": "500ml",
        "price": 15.0,
        "image_url": "https://images.unsplash.com/photo-1616118132534-381148898bb4?crop=entropy&cs=srgb&fm=jpg&ixid=M3w4NTYxODl8MHwxfHNlYXJjaHwxfHxwcmVtaXVtJTIwbWluZXJhbCUyMHdhdGVyJTIwYm90dGxlJTIwaXNvbGF0ZWR8ZW58MHx8fHwxNzg0NjMwMDk3fDA&ixlib=rb-4.1.0&q=85",
        "description": "Grab-and-go 500ml pure water.",
        "in_stock": True,
    },
    {
        "name": "Fine Water 250ml Bottle",
        "category": "bottle",
        "size": "250ml",
        "price": 10.0,
        "image_url": "https://images.unsplash.com/photo-1616118132534-381148898bb4?crop=entropy&cs=srgb&fm=jpg&ixid=M3w4NTYxODl8MHwxfHNlYXJjaHwxfHxwcmVtaXVtJTIwbWluZXJhbCUyMHdhdGVyJTIwYm90dGxlJTIwaXNvbGF0ZWR8ZW58MHx8fHwxNzg0NjMwMDk3fDA&ixlib=rb-4.1.0&q=85",
        "description": "Compact 250ml bottle. Perfect for kids & meetings.",
        "in_stock": True,
    },
    {
        "name": "Fine Water 1L Pack (12 Bottles)",
        "category": "pack",
        "size": "12 x 1L",
        "price": 240.0,
        "image_url": "https://images.pexels.com/photos/2479095/pexels-photo-2479095.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940",
        "description": "Value pack of 12 premium 1L bottles.",
        "in_stock": True,
    },
    {
        "name": "Fine Water 500ml Pack (24 Bottles)",
        "category": "pack",
        "size": "24 x 500ml",
        "price": 300.0,
        "image_url": "https://images.pexels.com/photos/2479095/pexels-photo-2479095.jpeg?auto=compress&cs=tinysrgb&dpr=2&h=650&w=940",
        "description": "Bulk pack of 24 x 500ml bottles.",
        "in_stock": True,
    },
]


@app.on_event("startup")
async def seed_data():
    count = await db.products.count_documents({})
    if count == 0:
        for p in DEFAULT_PRODUCTS:
            await db.products.insert_one({
                "id": str(uuid.uuid4()),
                "created_at": now_iso(),
                **p,
            })
    # Ensure admin user exists for phone 9999999999
    admin = await db.users.find_one({"phone": "9999999999"})
    if not admin:
        await db.users.insert_one({
            "id": str(uuid.uuid4()),
            "phone": "9999999999",
            "name": "Admin",
            "is_admin": True,
            "created_at": now_iso(),
            "token": "",
        })


@api_router.get("/")
async def root():
    return {"message": "Fine Water API", "status": "ok"}


app.include_router(api_router)

CORS_ORIGINS = os.environ.get("CORS_ORIGINS", "*")
_cors_list = [o.strip() for o in CORS_ORIGINS.split(",")] if CORS_ORIGINS != "*" else ["*"]

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=_cors_list,
    allow_methods=["*"],
    allow_headers=["*"],
)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
