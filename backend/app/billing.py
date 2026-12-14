"""Stripe-compatible subscription billing for website monitoring, without the SDK.

The server creates Checkout Sessions with the Stripe REST API and receives
subscription state through a signed webhook. No card data ever reaches this app.
"""
from __future__ import annotations

import hashlib
import hmac
import time

import httpx

from app import user_monitoring
from app.config import settings

STRIPE_API = "https://api.stripe.com/v1"
SIGNATURE_TOLERANCE_SECONDS = 300
ACTIVE_SUBSCRIPTION_STATUSES = {"active", "trialing"}
KNOWN_SUBSCRIPTION_STATUSES = {"active", "trialing", "past_due", "unpaid", "canceled", "incomplete", "incomplete_expired", "paused"}


def stripe_configured() -> bool:
    return bool(settings.stripe_secret_key.strip() and settings.stripe_price_id_monitoring.strip())


def verify_webhook_signature(payload: bytes, signature_header: str, secret: str,
                             tolerance: int = SIGNATURE_TOLERANCE_SECONDS) -> bool:
    """Verify a Stripe-Signature header: t=<timestamp>,v1=<hmac-sha256>."""
    if not secret:
        return False
    parts: dict[str, list[str]] = {}
    for item in (signature_header or "").split(","):
        if "=" in item:
            key, value = item.split("=", 1)
            parts.setdefault(key.strip(), []).append(value.strip())
    try:
        timestamp = int(parts.get("t", ["0"])[0])
    except (TypeError, ValueError):
        return False
    if not timestamp or abs(time.time() - timestamp) > tolerance:
        return False
    signed = f"{timestamp}.".encode() + payload
    expected = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in parts.get("v1", []))


def create_checkout_session(user: dict) -> dict:
    if not stripe_configured():
        raise ValueError("Billing is not configured on this server yet.")
    base = (settings.frontend_origin or "").rstrip("/")
    form = {
        "mode": "subscription",
        "line_items[0][price]": settings.stripe_price_id_monitoring.strip(),
        "line_items[0][quantity]": "1",
        "success_url": f"{base}/monitor.html?billing=success",
        "cancel_url": f"{base}/monitor.html?billing=cancel",
        "client_reference_id": user["id"],
        "customer_email": user["email"],
        "metadata[user_id]": user["id"],
        "subscription_data[metadata][user_id]": user["id"],
        "allow_promotion_codes": "true",
    }
    try:
        response = httpx.post(
            f"{STRIPE_API}/checkout/sessions",
            data=form,
            headers={"Authorization": f"Bearer {settings.stripe_secret_key.strip()}"},
            timeout=20,
        )
        response.raise_for_status()
        body = response.json()
    except httpx.HTTPError as exc:
        raise RuntimeError(f"Payment provider error: {type(exc).__name__}") from exc
    if not body.get("url"):
        raise RuntimeError("Payment provider returned no checkout URL.")
    return {"id": body.get("id"), "url": body["url"]}


def _object_user_id(obj: dict) -> str | None:
    metadata = obj.get("metadata") or {}
    user_id = obj.get("client_reference_id") or metadata.get("user_id")
    if user_id:
        return str(user_id)
    customer = obj.get("customer")
    if customer:
        return user_monitoring.find_user_by_stripe_customer(str(customer))
    return None


def apply_event(event: dict) -> dict:
    """Apply a Stripe webhook event to the local subscription state."""
    event_type = str(event.get("type") or "")
    obj = (event.get("data") or {}).get("object") or {}
    user_id = _object_user_id(obj)
    if not user_id:
        return {"handled": False, "type": event_type, "reason": "no matching user"}

    customer = str(obj.get("customer") or "") or None
    if event_type == "checkout.session.completed":
        subscription = str(obj.get("subscription") or "") or None
        plan_state = user_monitoring.set_user_plan(user_id, "monitoring", "active", None, customer, subscription)
        return {"handled": True, "type": event_type, "plan": plan_state}

    if event_type in ("customer.subscription.created", "customer.subscription.updated", "customer.subscription.deleted"):
        subscription = str(obj.get("id") or "") or None
        status = "canceled" if event_type.endswith("deleted") else str(obj.get("status") or "inactive")
        if status not in KNOWN_SUBSCRIPTION_STATUSES:
            status = "inactive"
        period_end = obj.get("current_period_end")
        try:
            period_end = float(period_end) if period_end else None
        except (TypeError, ValueError):
            period_end = None
        plan = "monitoring" if status in ACTIVE_SUBSCRIPTION_STATUSES or status == "past_due" else "free"
        plan_state = user_monitoring.set_user_plan(user_id, plan, status, period_end, customer, subscription)
        return {"handled": True, "type": event_type, "plan": plan_state}

    return {"handled": False, "type": event_type, "reason": "event ignored"}
