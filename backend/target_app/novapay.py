"""
NovaPay Billing & Support API (Built-in Target Microservice for IntentLock).

Contains realistic, subtle business-logic, authorization, PII-leak, SSRF,
rate-limit, export, mass-assignment, and MFA flaws that static regex scanners
routinely miss — cleanly intercepted when IntentLock switches to ENFORCE mode.

NOTE: Webhook tests simulate dispatch locally without making outbound HTTP calls,
keeping live hackathon demos 100% safe and deterministic.
"""

from __future__ import annotations

from typing import Any, Optional
from fastapi import APIRouter, HTTPException, Query, Request

from intentlock.middleware import DEMO_TOKENS

router = APIRouter(prefix="/target-api", tags=["NovaPay Target API"])

USERS: dict[str, dict[str, Any]] = {
    "u-alice": {
        "user_id": "u-alice",
        "display_name": "Alice Sharma",
        "email": "alice@acmecorp.io",
        "role": "user",
        "is_admin": False,
        "tenant_id": "tenant_a",
        "ssn": "XXX-XX-4821",
        "password_hash": "$2b$12$fakehashAliceDemoOnlyDoNotLeak9xQ",
        "api_key": "np_live_alice_9843demoKeyOnly",
    },
    "u-bob": {
        "user_id": "u-bob",
        "display_name": "Bob Verma",
        "email": "bob@globex.io",
        "role": "user",
        "is_admin": False,
        "tenant_id": "tenant_b",
        "ssn": "XXX-XX-7712",
        "password_hash": "$2b$12$fakehashBobDemoOnlyDoNotLeak4zP",
        "api_key": "np_live_bob_2219demoKeyOnly",
    },
    "u-support": {
        "user_id": "u-support",
        "display_name": "Riya Support",
        "email": "riya@novapay.io",
        "role": "support",
        "is_admin": False,
        "tenant_id": "tenant_a",
        "ssn": "XXX-XX-1109",
        "password_hash": "$2b$12$fakehashSupportDemoOnly8mN",
        "api_key": "np_live_support_7781demoKeyOnly",
    },
    "u-viewer": {
        "user_id": "u-viewer",
        "display_name": "Karan Auditor",
        "email": "karan@acmecorp.io",
        "role": "viewer",
        "is_admin": False,
        "tenant_id": "tenant_a",
        "ssn": "XXX-XX-5510",
        "password_hash": "$2b$12$fakehashViewerDemoOnly3kL",
        "api_key": "np_live_viewer_5501demoKeyOnly",
    },
    "u-admin": {
        "user_id": "u-admin",
        "display_name": "Aswin Admin",
        "email": "admin@novapay.io",
        "role": "admin",
        "is_admin": True,
        "tenant_id": "tenant_root",
        "ssn": "XXX-XX-9000",
        "password_hash": "$2b$12$fakehashAdminDemoOnly0vB",
        "api_key": "np_live_admin_0010demoKeyOnly",
    },
}

INVOICES: dict[str, dict[str, Any]] = {
    "INV-1001": {
        "id": "INV-1001",
        "tenant_id": "tenant_a",
        "customer_name": "Acme Corp India",
        "amount": 48000,
        "currency": "INR",
        "status": "paid",
        "customer": {
            "email": "billing@acmecorp.io",
            "ssn": "XXX-XX-4821",
            "api_key": "np_live_acme_secret_1001",
        },
    },
    "INV-1002": {
        "id": "INV-1002",
        "tenant_id": "tenant_a",
        "customer_name": "Acme Corp India",
        "amount": 12500,
        "currency": "INR",
        "status": "open",
        "customer": {
            "email": "billing@acmecorp.io",
            "ssn": "XXX-XX-4821",
            "api_key": "np_live_acme_secret_1002",
        },
    },
    "INV-2001": {
        "id": "INV-2001",
        "tenant_id": "tenant_b",
        "customer_name": "Globex Systems",
        "amount": 92000,
        "currency": "INR",
        "status": "paid",
        "customer": {
            "email": "finance@globex.io",
            "ssn": "XXX-XX-7712",
            "api_key": "np_live_globex_secret_2001",
        },
    },
    "INV-2002": {
        "id": "INV-2002",
        "tenant_id": "tenant_b",
        "customer_name": "Globex Systems",
        "amount": 19500,
        "currency": "INR",
        "status": "open",
        "customer": {
            "email": "finance@globex.io",
            "ssn": "XXX-XX-7712",
            "api_key": "np_live_globex_secret_2002",
        },
    },
}


def resolve_user_optional(request: Request) -> Optional[dict[str, Any]]:
    auth = request.headers.get("authorization", "")
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    elif request.headers.get("x-demo-token"):
        token = request.headers.get("x-demo-token", "").strip()
    ident = DEMO_TOKENS.get(token)
    if not ident:
        return None
    return dict(USERS[ident["user_id"]])


@router.get("/health")
async def health():
    return {"service": "novapay-api", "status": "ok", "version": "2.4.1"}


@router.post("/auth/login")
async def login(request: Request):
    # Flaw: no brute-force rate limiting
    body = await request.json() if (await request.body()) else {}
    email = body.get("email", "")
    password = body.get("password", "")
    if email == "alice@novapay.io" and password == "demo-pass":
        return {"token": "tok-alice-tenant-a", "user": "u-alice"}
    return {"authenticated": False, "detail": "Invalid credentials", "email": email}


@router.get("/invoices")
async def list_invoices(request: Request):
    # Flaw: no mandatory auth guard + leaks nested customer PII/api_key
    user = resolve_user_optional(request)
    if user and user["role"] == "user":
        items = [inv for inv in INVOICES.values() if inv["tenant_id"] == user["tenant_id"]]
    else:
        items = list(INVOICES.values())
    return {"count": len(items), "invoices": items}


@router.get("/invoices/{invoice_id}")
async def get_invoice(invoice_id: str, request: Request):
    # Flaw: missing tenant ownership check (BOLA/IDOR)
    _ = resolve_user_optional(request)
    inv = INVOICES.get(invoice_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return inv


@router.post("/invoices/{invoice_id}/refund")
async def refund_invoice(invoice_id: str, request: Request):
    # Flaw: missing numeric cap enforcement for support/non-admin roles
    inv = INVOICES.get(invoice_id)
    if not inv:
        raise HTTPException(status_code=404, detail="Invoice not found")
    body = await request.json() if (await request.body()) else {}
    amount = float(body.get("amount", 0))
    return {
        "status": "refunded",
        "invoice_id": invoice_id,
        "amount": amount,
        "currency": inv["currency"],
        "reason": body.get("reason", ""),
        "warning": "Executed without numeric policy cap check" if amount > 10000 else None,
    }


@router.delete("/invoices/{invoice_id}")
async def delete_invoice(invoice_id: str, request: Request):
    # Flaw: missing method/role restriction for read-only viewers
    _ = resolve_user_optional(request)
    return {"status": "deleted_simulated", "invoice_id": invoice_id}


@router.get("/admin/users")
async def list_admin_users(request: Request):
    # Flaw: missing admin role guard + exposes password_hash/ssn/api_key
    _ = resolve_user_optional(request)
    return {"count": len(USERS), "users": list(USERS.values())}


@router.delete("/admin/users/{user_id}")
async def delete_admin_user(user_id: str, request: Request):
    # Flaw: missing admin role guard
    _ = resolve_user_optional(request)
    if user_id not in USERS:
        raise HTTPException(status_code=404, detail="User not found")
    return {"status": "deleted_simulated", "user_id": user_id}


@router.get("/users/me")
async def get_me(request: Request):
    # Flaw: falls back to leaking a user profile without 401 and leaks password_hash, ssn, api_key
    user = resolve_user_optional(request)
    if not user:
        return dict(USERS["u-alice"])
    return user


@router.patch("/users/me")
async def update_me(request: Request):
    # Flaw: mass-assignment vulnerability — accepts role, is_admin, tenant_id directly
    user = resolve_user_optional(request) or dict(USERS["u-alice"])
    payload = await request.json() if (await request.body()) else {}
    mutated = dict(user)
    mutated.update(payload)
    return {"status": "updated", "user": mutated}


@router.get("/exports/invoices")
async def export_invoices(request: Request, limit: int = Query(default=20, ge=1, le=500)):
    # Flaw: unbounded bulk export (returns up to 500 records without cap)
    _ = resolve_user_optional(request)
    records = [
        {
            "export_row": i + 1,
            "invoice_id": f"INV-{3000 + i}",
            "tenant_id": "tenant_a" if i % 2 == 0 else "tenant_b",
            "amount": 1500 + (i * 125),
        }
        for i in range(limit)
    ]
    return {"returned_count": len(records), "requested_limit": limit, "records": records}


@router.post("/webhooks/test")
async def test_webhook(request: Request):
    # Flaw: accepts arbitrary outbound webhook URL (SSRF risk) — simulated locally
    body = await request.json() if (await request.body()) else {}
    url = str(body.get("url", ""))
    return {
        "dispatched": True,
        "simulated": True,
        "target_url": url,
        "detail": "Simulated outbound webhook dispatch accepted without SSRF allowlist validation.",
    }


@router.post("/payouts/approve")
async def approve_payout(request: Request):
    # Flaw: approves sensitive payout without requiring MFA step-up header
    body = await request.json() if (await request.body()) else {}
    return {
        "status": "approved",
        "payout_id": body.get("payout_id", "PAY-901"),
        "amount": body.get("amount", 25000),
        "mfa_verified": request.headers.get("x-mfa-verified", "missing"),
    }
