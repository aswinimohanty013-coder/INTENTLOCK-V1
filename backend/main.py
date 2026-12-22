"""IntentLock Control Plane + Built-in NovaPay Target API Server."""

from __future__ import annotations

import mimetypes
import uuid
from pathlib import Path
from typing import Any, Optional

# Ensure Windows Python serves .webp assets with the proper MIME type.
mimetypes.add_type("image/webp", ".webp")

import httpx
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

load_dotenv(Path(__file__).resolve().parent / ".env")

from intentlock.ai_upgrader import get_ai_status
from intentlock.workspace import (
    apply_ai_upgrades,
    apply_upgrades_to_local_folder,
    build_workspace_zip,
    process_workspace,
    run_workspace_live_probe,
    run_workspace_live_test,
    scan_local_folder,
)

from intentlock.analyzer import (
    analyze_openapi_spec,
    analyze_python_source,
    audit_default_target,
    summarize_static_audit,
)
from intentlock.compiler import compile_intent, policy_to_yaml
from intentlock.generators import build_all_exports
from intentlock.middleware import IntentLockMiddleware, reset_rate_limits
from intentlock.models import (
    CompileRequest,
    CompileResponse,
    EnforcementMode,
    ModeUpdateRequest,
    PlaygroundBurstRequest,
    PlaygroundRequest,
    PolicyDocument,
    RulePatchRequest,
    RuleToggleRequest,
    StaticAuditRequest,
    StaticAuditResponse,
    VerifyRequest,
    utc_now_iso,
)
from intentlock.presets import INTENT_PRESETS
from intentlock.store import IntentLockStore
from intentlock.verifier import PERSONA_TOKENS, run_verification
from target_app.novapay import router as novapay_router

store = IntentLockStore()

# Seed default NovaPay full policy on first launch
if store.get_active_policy() is None:
    default_preset = INTENT_PRESETS[0]
    seeded_policy, _, _, _, _ = compile_intent(
        intent_text=default_preset["intent_text"],
        name=default_preset["name"],
        description=default_preset["description"],
        target_app=default_preset["target_app"],
    )
    store.save_policy(seeded_policy, make_active=True)

app = FastAPI(
    title="IntentLock",
    description="Translate natural-language security requirements into testable, enforceable application policies.",
    version="1.0.0",
)

# Attach CORS for local dev frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:8000", "http://127.0.0.1:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-IntentLock-Mode", "X-IntentLock-Decision", "X-IntentLock-Eval-Ms", "X-IntentLock-Rules"],
)

# Real runtime enforcement & shadow monitoring middleware wrapping /target-api/*
app.add_middleware(IntentLockMiddleware, store=store, get_mode=store.get_mode)

# Mount built-in NovaPay Target Microservice
app.include_router(novapay_router)


def _require_active_policy() -> PolicyDocument:
    pol = store.get_active_policy()
    if not pol:
        raise HTTPException(status_code=404, detail="No active policy compiled yet.")
    return pol


@app.get("/api/v1/health")
async def api_health():
    pol = store.get_active_policy()
    return {
        "status": "ok",
        "service": "intentlock-control-plane",
        "version": "1.0.0",
        "mode": store.get_mode().value,
        "active_policy_id": pol.id if pol else None,
        "rule_count": len(pol.rules) if pol else 0,
    }


@app.get("/api/v1/bootstrap")
async def bootstrap():
    pol = _require_active_policy()
    runs = store.list_runs(limit=12)
    traces = store.list_traces(limit=60)
    mode = store.get_mode()
    baseline_run = next((r for r in runs if r.enforcement_mode == EnforcementMode.OFF), None)
    enforced_run = next((r for r in runs if r.enforcement_mode == EnforcementMode.ENFORCE), None)
    return {
        "mode": mode.value,
        "active_policy": pol.model_dump(),
        "policy_yaml": policy_to_yaml(pol),
        "policies": store.list_policies(),
        "presets": INTENT_PRESETS,
        "runs": [r.model_dump() for r in runs],
        "latest_run": runs[0].model_dump() if runs else None,
        "baseline_run": baseline_run.model_dump() if baseline_run else None,
        "enforced_run": enforced_run.model_dump() if enforced_run else None,
        "traces": [t.model_dump() for t in traces],
        "workspace_history": store.list_workspace_runs(limit=10),
        "ai_status": get_ai_status(),
        "personas": [
            {"id": "anonymous", "label": "Anonymous", "role": "anonymous", "tenant": "none", "badge": "No Auth"},
            {"id": "alice", "label": "Alice Sharma", "role": "user", "tenant": "tenant_a", "badge": "User · Tenant A"},
            {"id": "bob", "label": "Bob Verma", "role": "user", "tenant": "tenant_b", "badge": "User · Tenant B"},
            {"id": "support", "label": "Riya Support", "role": "support", "tenant": "tenant_a", "badge": "Support · Tenant A"},
            {"id": "viewer", "label": "Karan Auditor", "role": "viewer", "tenant": "tenant_a", "badge": "Read-Only · Tenant A"},
            {"id": "admin", "label": "Aswin Admin", "role": "admin", "tenant": "tenant_root", "badge": "Admin · Root"},
        ],
    }


@app.get("/api/v1/presets")
async def get_presets():
    return {"presets": INTENT_PRESETS}


@app.post("/api/v1/policies/compile", response_model=CompileResponse)
async def compile_policy(req: CompileRequest):
    policy, compiler_mode, yaml_dsl, summary, warnings = compile_intent(
        intent_text=req.intent_text,
        name=req.name,
        description=req.description,
        target_app=req.target_app,
        use_llm_if_available=req.use_llm_if_available,
    )
    store.save_policy(policy, make_active=True)
    return CompileResponse(
        policy=policy,
        compiler_mode=compiler_mode,
        yaml_dsl=yaml_dsl,
        summary=summary,
        warnings=warnings,
    )


@app.get("/api/v1/policies/active")
async def get_active_policy():
    pol = _require_active_policy()
    return {"policy": pol.model_dump(), "yaml_dsl": policy_to_yaml(pol)}


@app.patch("/api/v1/policies/active/rules/{rule_id}")
async def update_rule(rule_id: str, patch: RulePatchRequest):
    pol = _require_active_policy()
    target = next((r for r in pol.rules if r.id == rule_id), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    if patch.title is not None:
        target.title = patch.title
    if patch.severity is not None:
        target.severity = patch.severity
    if patch.enabled is not None:
        target.enabled = patch.enabled
    if patch.resource_pattern is not None:
        target.resource_pattern = patch.resource_pattern
    if patch.subjects is not None:
        target.subjects = patch.subjects
    if patch.conditions is not None:
        target.conditions = patch.conditions
        # Regenerate probe limits when condition changes live
        from intentlock.compiler import _build_probes_for_rule

        target.probes = _build_probes_for_rule(target)
    target.compiler_source = "manual"
    pol.updated_at = utc_now_iso()
    store.save_policy(pol, make_active=True)
    return {"policy": pol.model_dump(), "yaml_dsl": policy_to_yaml(pol)}


@app.post("/api/v1/policies/active/rules/{rule_id}/toggle")
async def toggle_rule(rule_id: str, body: RuleToggleRequest):
    pol = _require_active_policy()
    target = next((r for r in pol.rules if r.id == rule_id), None)
    if not target:
        raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
    target.enabled = body.enabled
    pol.updated_at = utc_now_iso()
    store.save_policy(pol, make_active=True)
    return {"policy": pol.model_dump(), "yaml_dsl": policy_to_yaml(pol)}


@app.post("/api/v1/mode")
async def update_mode(body: ModeUpdateRequest):
    store.set_mode(body.mode)
    reset_rate_limits()
    return {"mode": body.mode.value}


@app.post("/api/v1/verify")
async def verify_policy(req: VerifyRequest):
    pol = store.get_policy(req.policy_id) if req.policy_id else store.get_active_policy()
    if not pol:
        raise HTTPException(status_code=404, detail="No policy available to verify.")
    mode = req.mode_override if req.mode_override else store.get_mode()
    run = await run_verification(
        asgi_app=app,
        policy=pol,
        enforcement_mode=mode,
        target_url=req.target_url.strip() if req.target_url else None,
    )
    store.save_run(run)
    return {"run": run.model_dump()}


@app.post("/api/v1/enforce-and-verify")
async def enforce_and_verify():
    """One-click 'Apply Guard Patch & Re-Verify' demo workflow."""
    pol = _require_active_policy()
    # Ensure we also have a fresh OFF baseline if none exists yet
    runs = store.list_runs(limit=20)
    baseline = next((r for r in runs if r.enforcement_mode == EnforcementMode.OFF and r.policy_id == pol.id), None)
    if baseline is None:
        baseline = await run_verification(asgi_app=app, policy=pol, enforcement_mode=EnforcementMode.OFF)
        store.save_run(baseline)
    store.set_mode(EnforcementMode.ENFORCE)
    reset_rate_limits()
    enforced = await run_verification(asgi_app=app, policy=pol, enforcement_mode=EnforcementMode.ENFORCE)
    store.save_run(enforced)
    return {
        "mode": EnforcementMode.ENFORCE.value,
        "baseline_run": baseline.model_dump(),
        "enforced_run": enforced.model_dump(),
    }


@app.get("/api/v1/runs")
async def list_runs(limit: int = Query(default=15, ge=1, le=50)):
    return {"runs": [r.model_dump() for r in store.list_runs(limit=limit)]}


@app.get("/api/v1/audit/target", response_model=StaticAuditResponse)
async def audit_target():
    pol = store.get_active_policy()
    src_label, routes, summary, coverage = audit_default_target(policy=pol)
    return StaticAuditResponse(
        source_label=src_label,
        routes=routes,
        summary=summary,
        policy_coverage=coverage,
    )


@app.post("/api/v1/audit/custom", response_model=StaticAuditResponse)
async def audit_custom(req: StaticAuditRequest):
    pol = store.get_active_policy()
    if req.openapi_spec:
        routes = analyze_openapi_spec(req.openapi_spec, source_label=req.filename or "openapi.json")
        label = req.filename or "openapi.json"
    elif req.code and req.code.strip():
        routes = analyze_python_source(req.code, file_path=req.filename or "uploaded_api.py", policy=pol)
        label = req.filename or "uploaded_api.py"
    else:
        raise HTTPException(status_code=400, detail="Provide Python FastAPI code or an OpenAPI JSON spec.")
    summary, coverage = summarize_static_audit(routes, policy=pol)
    return StaticAuditResponse(source_label=label, routes=routes, summary=summary, policy_coverage=coverage)


@app.post("/api/v1/playground/send")
async def playground_send(req: PlaygroundRequest):
    headers = dict(req.headers or {})
    token = PERSONA_TOKENS.get(req.persona)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    path = req.path if req.path.startswith("/target-api") else "/target-api" + ("" if req.path.startswith("/") else "/") + req.path
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://intentlock.local", timeout=8.0) as client:
        resp = await client.request(method=req.method.upper(), url=path, headers=headers, json=req.body)
    try:
        payload: Any = resp.json()
    except Exception:
        payload = resp.text[:1000]
    traces = store.list_traces(limit=60)
    return {
        "status_code": resp.status_code,
        "headers": {
            k: v
            for k, v in resp.headers.items()
            if k.lower() in ("content-type", "access-control-allow-origin", "x-intentlock-mode", "x-intentlock-decision", "x-intentlock-eval-ms", "x-intentlock-rules")
        },
        "body": payload,
        "latest_trace": traces[0].model_dump() if traces else None,
        "traces": [t.model_dump() for t in traces],
    }


@app.post("/api/v1/playground/burst")
async def playground_burst(req: PlaygroundBurstRequest):
    """Fire rapid sequential requests (e.g. brute-force login burst) through IntentLockMiddleware."""
    rl_scope = f"burst-{uuid.uuid4().hex[:8]}"
    headers: dict[str, str] = {"X-IntentLock-RL-Scope": rl_scope}
    token = PERSONA_TOKENS.get(req.persona)
    if token:
        headers["Authorization"] = f"Bearer {token}"
    path = req.path if req.path.startswith("/target-api") else "/target-api" + ("" if req.path.startswith("/") else "/") + req.path
    attempts: list[dict[str, Any]] = []
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://intentlock.local", timeout=8.0) as client:
        for i in range(req.count):
            resp = await client.request(method=req.method.upper(), url=path, headers=headers, json=req.body)
            attempts.append(
                {
                    "attempt": i + 1,
                    "status_code": resp.status_code,
                    "decision": resp.headers.get("x-intentlock-decision", "allow"),
                    "eval_ms": resp.headers.get("x-intentlock-eval-ms", "0"),
                }
            )
    blocked_count = sum(1 for a in attempts if a["status_code"] == 429)
    would_block_count = sum(1 for a in attempts if a["decision"] == "would_block")
    traces = store.list_traces(limit=60)
    return {
        "count": req.count,
        "blocked_count": blocked_count,
        "would_block_count": would_block_count,
        "statuses": [a["status_code"] for a in attempts],
        "attempts": attempts,
        "mode": store.get_mode().value,
        "traces": [t.model_dump() for t in traces],
    }


@app.get("/api/v1/traces")
async def get_traces(limit: int = Query(default=60, ge=1, le=200)):
    return {"traces": [t.model_dump() for t in store.list_traces(limit=limit)]}


@app.delete("/api/v1/traces")
async def clear_traces():
    store.clear_traces()
    return {"status": "cleared"}


@app.post("/api/v1/demo/reset")
async def reset_demo():
    store.reset_demo()
    reset_rate_limits()
    preset = INTENT_PRESETS[0]
    pol, _, _, _, _ = compile_intent(
        intent_text=preset["intent_text"],
        name=preset["name"],
        description=preset["description"],
        target_app=preset["target_app"],
    )
    store.save_policy(pol, make_active=True)
    return {"status": "reset", "mode": EnforcementMode.OFF.value, "policy": pol.model_dump()}


@app.get("/api/v1/exports")
async def get_exports():
    pol = _require_active_policy()
    runs = store.list_runs(limit=20)
    latest = runs[0] if runs else None
    baseline = next((r for r in runs if r.enforcement_mode == EnforcementMode.OFF), None)
    return {"exports": build_all_exports(pol, latest_run=latest, baseline_run=baseline)}


class WorkspaceFileInput(BaseModel):
    path: str
    content: str


class WorkspaceProcessRequest(BaseModel):
    project_name: str = "My Project"
    goal: str = ""
    mode: str = "offline"  # "offline" | "hybrid" | "ai"
    ai_consent: bool = False
    files: list[WorkspaceFileInput] = Field(default_factory=list)


@app.get("/api/v1/workspace/ai-status")
async def workspace_ai_status():
    return get_ai_status()


@app.post("/api/v1/workspace/process")
async def workspace_process(req: WorkspaceProcessRequest, request: Request):
    raw_files = [f.model_dump() for f in req.files]
    try:
        policy, result = process_workspace(
            files=raw_files,
            goal=req.goal,
            project_name=req.project_name,
        )
        client_key = request.client.host if request.client else "local"
        result = await apply_ai_upgrades(
            original_files=raw_files,
            policy=policy,
            result=result,
            goal=req.goal,
            mode=req.mode,
            ai_consent=req.ai_consent,
            client_key=client_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store.save_policy(policy, make_active=True)
    store.save_workspace_run(result)
    return result


class LocalFolderProcessRequest(BaseModel):
    folder_path: str
    goal: str = ""
    mode: str = "offline"
    ai_consent: bool = False


class LocalFolderApplyRequest(BaseModel):
    run_id: str


def _require_loopback(request: Request) -> None:
    host = (request.client.host if request.client else "").lower()
    if host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(
            status_code=403,
            detail="Direct local folder access is only enabled on localhost. Use folder upload/ZIP remotely.",
        )


@app.post("/api/v1/workspace/process-local")
async def workspace_process_local(req: LocalFolderProcessRequest, request: Request):
    _require_loopback(request)
    try:
        resolved_root, accepted_files, untouched = scan_local_folder(req.folder_path)
        if not accepted_files:
            raise ValueError(
                f"Found {len(untouched)} file(s) in folder, but none were privacy/security files to upgrade."
            )
        project_name = Path(resolved_root).name or "Local Project"
        policy, result = process_workspace(
            files=accepted_files,
            goal=req.goal,
            project_name=project_name,
        )
        client_key = request.client.host if request.client else "local"
        result = await apply_ai_upgrades(
            original_files=accepted_files,
            policy=policy,
            result=result,
            goal=req.goal,
            mode=req.mode,
            ai_consent=req.ai_consent,
            client_key=client_key,
        )
        result["local_folder_path"] = resolved_root
        result["untouched_count"] = len(untouched)
        result["untouched_preview"] = untouched[:15]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    store.save_policy(policy, make_active=True)
    store.save_workspace_run(result)
    return result


@app.post("/api/v1/workspace/apply-local")
async def workspace_apply_local(req: LocalFolderApplyRequest, request: Request):
    _require_loopback(request)
    saved = store.get_workspace_run(req.run_id)
    if not saved:
        raise HTTPException(status_code=404, detail="Saved upgrade run not found.")
    folder_path = saved.get("local_folder_path")
    if not folder_path:
        raise HTTPException(status_code=400, detail="This run was uploaded via browser — use Download ZIP instead.")
    try:
        return apply_upgrades_to_local_folder(folder_path, saved)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/v1/workspace/history")
async def workspace_history():
    return {"history": store.list_workspace_runs(limit=10)}


@app.get("/api/v1/workspace/history/{run_id}")
async def workspace_run_detail(run_id: str):
    item = store.get_workspace_run(run_id)
    if not item:
        raise HTTPException(status_code=404, detail="Workspace run not found.")
    return item


@app.delete("/api/v1/workspace/history/{run_id}")
async def workspace_run_delete(run_id: str):
    store.delete_workspace_run(run_id)
    return {"status": "deleted"}


class WorkspaceLiveTestRequest(BaseModel):
    run_id: str
    mode: str = "enforce"


class WorkspaceLiveProbeRequest(BaseModel):
    run_id: str
    mode: str = "enforce"
    scenario_id: str


@app.post("/api/v1/workspace/live-test")
async def workspace_live_test(req: WorkspaceLiveTestRequest):
    saved = store.get_workspace_run(req.run_id)
    if not saved:
        raise HTTPException(status_code=404, detail="Saved upgrade run not found.")
    try:
        return await run_workspace_live_test(saved, mode=req.mode)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/workspace/live-probe")
async def workspace_live_probe(req: WorkspaceLiveProbeRequest):
    saved = store.get_workspace_run(req.run_id)
    if not saved:
        raise HTTPException(status_code=404, detail="Saved upgrade run not found.")
    try:
        return await run_workspace_live_probe(saved, mode=req.mode, scenario_id=req.scenario_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.post("/api/v1/workspace/zip")
async def workspace_zip(payload: dict[str, Any]):
    zip_bytes = build_workspace_zip(payload)
    name = str(payload.get("project_name", "intentlock-output")).strip() or "intentlock-output"
    safe = "".join(ch if ch.isalnum() or ch in ("-", "_") else "-" for ch in name.lower()).strip("-") or "output"
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f'attachment; filename="{safe}-upgraded.zip"'},
    )


# Serve built production frontend automatically if frontend/dist exists
FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"
if FRONTEND_DIST.exists():
    assets_dir = FRONTEND_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        if full_path.startswith(("api/", "target-api/", "docs", "openapi.json")):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        candidate = FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(str(candidate))
        return FileResponse(
            str(FRONTEND_DIST / "index.html"),
            headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"},
        )
