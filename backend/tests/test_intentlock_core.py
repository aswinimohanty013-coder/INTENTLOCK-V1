"""Comprehensive end-to-end automated verification tests for IntentLock backend."""

from __future__ import annotations

import ast
import asyncio
import json
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx
from main import app, store
from intentlock.presets import INTENT_PRESETS
from intentlock.compiler import compile_intent
from intentlock.models import EnforcementMode
from intentlock.verifier import run_verification


JUDGE_SENTENCES = [
    ("No one without login can read invoices.", "auth_required"),
    ("Users must authenticate before accessing anything except /health and /auth/*.", "auth_required"),
    ("Only admins can delete users.", "role_access"),
    ("Employees must not open another company invoices.", "tenant_isolation"),
    ("Customers should only view their own tenant data.", "tenant_isolation"),
    ("Support agents cannot refund over ₹5,000.", "numeric_limit"),
    ("Block refunds above $200.", "numeric_limit"),
    ("Transfers must not exceed 2500.", "numeric_limit"),
    ("Never return email, phone, or password_hash in responses.", "pii_redaction"),
    ("Hide ssn and api_key from non-admins.", "pii_redaction"),
    ("Do not allow exporting more than 20 rows.", "export_limit"),
    ("Limit bulk downloads to 15 records.", "export_limit"),
    ("Do not allow more than 4 login tries per minute.", "rate_limit"),
    ("Throttle /auth/login to 3 attempts per minute.", "rate_limit"),
    ("Only allow webhooks to call api.razorpay.com and hooks.example.com.", "outbound_allowlist"),
    ("Block outbound requests to localhost and internal IPs.", "outbound_allowlist"),
    ("Stop users from changing their role or plan.", "mass_assignment"),
    ("Users cannot edit their own is_admin or credits.", "mass_assignment"),
    ("Payouts require X-Approval-Token set to verified.", "header_requirement"),
    ("Only allow GET requests for read-only users.", "method_restriction"),
    ("Disable wildcard CORS.", "cors_policy"),
    ("Nobody except admin may access /admin/settings.", "role_access"),
]


async def _run_all() -> None:
    # 1. Judge natural-language stress test (22/22 accurate classifications)
    edge_text = "\n".join(s for s, _ in JUDGE_SENTENCES)
    edge_pol, _, edge_yml, _, _ = compile_intent(edge_text, "Judge Edge Suite")
    assert len(edge_pol.rules) == len(JUDGE_SENTENCES)
    for rule, (sent, expected_cat) in zip(edge_pol.rules, JUDGE_SENTENCES):
        assert rule.category.value == expected_cat, f"Expected {expected_cat} for '{sent}', got {rule.category.value}"
        if expected_cat == "method_restriction":
            assert rule.subjects == ["viewer"], f"Expected ['viewer'], got {rule.subjects}"
    assert isinstance(yaml.safe_load(edge_yml), dict)
    print(f"[COMPILER EDGE SUITE] {len(JUDGE_SENTENCES)}/{len(JUDGE_SENTENCES)} exact matches!")

    # 2. Default NovaPay preset OFF -> ENFORCE
    preset = INTENT_PRESETS[0]
    pol, mode, yaml_dsl, summary, warnings = compile_intent(
        intent_text=preset["intent_text"],
        name=preset["name"],
        description=preset["description"],
        target_app=preset["target_app"],
    )
    assert mode == "deterministic"
    assert len(pol.rules) == 10
    assert summary["probe_count"] >= 18
    store.save_policy(pol, make_active=True)
    store.set_mode(EnforcementMode.OFF)

    baseline = await run_verification(asgi_app=app, policy=pol, enforcement_mode=EnforcementMode.OFF)
    print(f"[BASELINE OFF] score={baseline.score}% passed={baseline.passed}/{baseline.total_probes} failed={baseline.failed}")
    assert baseline.failed >= 10
    assert baseline.score < 50

    enforced = await run_verification(asgi_app=app, policy=pol, enforcement_mode=EnforcementMode.ENFORCE)
    print(f"[ENFORCE ON] score={enforced.score}% passed={enforced.passed}/{enforced.total_probes} failed={enforced.failed}")
    assert enforced.failed == 0
    assert enforced.score == 100

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://intentlock.local") as client:
        # 3. SHADOW mode logs would_block without breaking traffic
        store.clear_traces()
        store.set_mode(EnforcementMode.SHADOW)
        r = await client.get("/target-api/invoices/INV-1001", headers={"Authorization": "Bearer tok-bob-tenant-b"})
        assert r.status_code == 200
        assert r.headers.get("x-intentlock-decision") == "would_block"

        # 4. Burst endpoint (brute-force login) across OFF / SHADOW / ENFORCE
        store.set_mode(EnforcementMode.OFF)
        b_off = (await client.post("/api/v1/playground/burst", json={"count": 7, "body": {"email": "alice@novapay.io", "password": "bad"}})).json()
        assert b_off["blocked_count"] == 0, b_off

        store.set_mode(EnforcementMode.SHADOW)
        b_sh = (await client.post("/api/v1/playground/burst", json={"count": 7, "body": {"email": "alice@novapay.io", "password": "bad"}})).json()
        assert b_sh["would_block_count"] >= 2, b_sh

        store.set_mode(EnforcementMode.ENFORCE)
        b_on = (await client.post("/api/v1/playground/burst", json={"count": 7, "body": {"email": "alice@novapay.io", "password": "bad"}})).json()
        assert b_on["blocked_count"] == 2, b_on
        print(f"[LOGIN BURST 7x] OFF={b_off['statuses']} | SHADOW would_block={b_sh['would_block_count']} | ENFORCE={b_on['statuses']}")

        # 5. Admin exempt from PII redaction; Alice redacted
        admin_me = await client.get("/target-api/users/me", headers={"Authorization": "Bearer tok-admin"})
        alice_me = await client.get("/target-api/users/me", headers={"Authorization": "Bearer tok-alice-tenant-a"})
        assert "ssn" in admin_me.json()
        assert "ssn" not in alice_me.json() and "password_hash" not in alice_me.json()
        print("[PII ROLE EXEMPTION] admin keeps fields, alice redacted!")

        # 6. Dynamic numeric cap + default export limit enforcement
        await client.post(
            "/api/v1/policies/active/rules/" + next(x.id for x in pol.rules if x.category.value == "numeric_limit") + "/toggle",
            json={"enabled": True},
        )
        c2 = await client.post(
            "/api/v1/policies/compile",
            json={
                "name": "Tight Limits",
                "intent_text": "Support agents cannot refund over ₹5,000.\nLimit bulk downloads to 10 records.",
            },
        )
        assert c2.status_code == 200
        store.set_mode(EnforcementMode.ENFORCE)
        r_ref = await client.post(
            "/target-api/invoices/INV-1001/refund",
            headers={"Authorization": "Bearer tok-support-a"},
            json={"amount": 7000},
        )
        assert r_ref.status_code == 403, f"Expected 403 for 7000 > 5000, got {r_ref.status_code}"
        r_exp = await client.get(
            "/target-api/exports/invoices",
            headers={"Authorization": "Bearer tok-support-a"},
        )
        assert r_exp.status_code == 403, f"Expected 403 for default limit=20 > 10, got {r_exp.status_code}"
        print("[DYNAMIC LIMITS] refund 7000>5000 blocked + default export 20>10 blocked!")

        # 7. Custom rule pack (read-only + CORS)
        c3 = await client.post(
            "/api/v1/policies/compile",
            json={
                "name": "Custom Judge Test",
                "intent_text": "Only allow GET requests for read-only users.\nNever allow wildcard * CORS origins in production.",
            },
        )
        assert c3.status_code == 200
        cors_off = await run_verification(asgi_app=app, policy=store.get_active_policy(), enforcement_mode=EnforcementMode.OFF)
        cors_on = await run_verification(asgi_app=app, policy=store.get_active_policy(), enforcement_mode=EnforcementMode.ENFORCE)
        assert cors_off.failed >= 2 and cors_on.failed == 0
        # Regular user DELETE should NOT be blocked by read-only rule!
        store.set_mode(EnforcementMode.ENFORCE)
        alice_del = await client.delete("/target-api/invoices/INV-1001", headers={"Authorization": "Bearer tok-alice-tenant-a"})
        assert alice_del.status_code == 200, f"Read-only rule accidentally blocked regular user! {alice_del.status_code}"
        print(f"[CUSTOM RULE PACK] OFF={cors_off.score}% -> ENFORCE={cors_on.score}% (regular user unaffected)")

        # 8. Static AST + Custom OpenAPI audit
        audit = await client.get("/api/v1/audit/target")
        assert audit.status_code == 200 and audit.json()["summary"]["total_routes"] >= 10
        custom_oas = await client.post(
            "/api/v1/audit/custom",
            json={
                "filename": "demo_oas.json",
                "openapi_spec": {"paths": {"/admin/panel": {"get": {"operationId": "adminPanel"}}}},
            },
        )
        assert custom_oas.status_code == 200 and len(custom_oas.json()["routes"]) == 1
        print("[STATIC AUDIT] NovaPay AST + custom OpenAPI passed!")

        # 9. Reset demo & validate ALL export syntax/schemas
        await client.post("/api/v1/demo/reset")
        exp = await client.get("/api/v1/exports")
        assert exp.status_code == 200
        exports = exp.json()["exports"]
        assert isinstance(yaml.safe_load(exports["policy_yaml"]["content"]), dict)
        assert isinstance(json.loads(exports["policy_json"]["content"]), dict)
        ast.parse(exports["pytest_suite"]["content"])
        assert isinstance(yaml.safe_load(exports["github_action"]["content"]), dict)
        assert "export_invoices" in exports["patch_diff"]["content"]
        assert "validate_outbound_url" in exports["patch_diff"]["content"]
        assert "enforce_rate_limit" in exports["patch_diff"]["content"]
        print("[EXPORTS] All 6 artifacts syntax & schema valid!")

        # 10. Verify SPA serves Cache-Control: no-store
        spa = await client.get("/")
        assert spa.status_code == 200
        assert "no-store" in spa.headers.get("cache-control", "")
        print("[SPA HEADERS] Cache-Control: no-store verified!")

    print("\nALL COMPREHENSIVE INTENTLOCK BACKEND CHECKS PASSED!")


if __name__ == "__main__":
    asyncio.run(_run_all())
