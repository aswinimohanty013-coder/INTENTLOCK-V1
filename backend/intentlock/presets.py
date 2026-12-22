"""Curated natural-language security intent packs for IntentLock."""

from __future__ import annotations

INTENT_PRESETS: list[dict] = [
    {
        "id": "novapay-full",
        "name": "NovaPay FinTech & Multi-Tenant Suite",
        "badge": "Recommended Demo",
        "description": "Complete 10-rule production policy covering auth, RBAC, tenant isolation, refund caps, PII redaction, export limits, rate limiting, SSRF, mass assignment, and MFA.",
        "target_app": "NovaPay Billing & Support API",
        "intent_text": "\n".join(
            [
                "Unauthenticated users can only access /health and /auth/* endpoints.",
                "Only admins can access /admin/* or delete users.",
                "Users and support agents must never access another tenant's invoices.",
                "Support agents can view invoices but cannot refund more than ₹10,000.",
                "API responses must never expose password_hash, ssn, or api_key fields to non-admins.",
                "Export endpoints must not return more than 50 records per request.",
                "Rate limit /auth/login to 5 requests per minute.",
                "Outbound webhooks may only call hooks.novapay.io or api.stripe.com and must block localhost or private IPs.",
                "Users must never modify their own role, is_admin, or tenant_id fields.",
                "Payout approvals must require the X-MFA-Verified header set to true.",
            ]
        ),
    },
    {
        "id": "multi-tenant-saas",
        "name": "Multi-Tenant B2B SaaS Baseline",
        "badge": "SaaS Core",
        "description": "Focused isolation, authentication, mass-assignment, and bulk export guardrails for B2B SaaS apps.",
        "target_app": "NovaPay Billing & Support API",
        "intent_text": "\n".join(
            [
                "Unauthenticated users can only access /health and /auth/* endpoints.",
                "Users and support agents must never access another tenant's invoices.",
                "Only admins can access /admin/* or delete users.",
                "Users must never modify their own role, is_admin, or tenant_id fields.",
                "Export endpoints must not return more than 50 records per request.",
            ]
        ),
    },
    {
        "id": "pii-compliance",
        "name": "PII & Financial Controls (DPDP / SOC2)",
        "badge": "Compliance",
        "description": "Strict data-leakage prevention, refund threshold approval, MFA enforcement, and abuse throttling.",
        "target_app": "NovaPay Billing & Support API",
        "intent_text": "\n".join(
            [
                "API responses must never expose password_hash, ssn, or api_key fields to non-admins.",
                "Support agents can view invoices but cannot refund more than ₹10,000.",
                "Payout approvals must require the X-MFA-Verified header set to true.",
                "Export endpoints must not return more than 50 records per request.",
                "Rate limit /auth/login to 5 requests per minute.",
            ]
        ),
    },
    {
        "id": "ssrf-edge",
        "name": "API Edge, SSRF & CORS Hardening",
        "badge": "Perimeter",
        "description": "Protects external-facing APIs from SSRF, brute-force logins, dangerous methods, and wildcard CORS.",
        "target_app": "NovaPay Billing & Support API",
        "intent_text": "\n".join(
            [
                "Outbound webhooks may only call hooks.novapay.io or api.stripe.com and must block localhost or private IPs.",
                "Rate limit /auth/login to 5 requests per minute.",
                "Read-only users can only use GET requests on /invoices/*.",
                "Never allow wildcard * CORS origins in production.",
            ]
        ),
    },
]
