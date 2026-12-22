"""Optional official server-side AI upgrader for IntentLock (Gemini / OpenAI-compatible).

Keys stay strictly in backend environment variables (.env) and are never sent to
the browser. External calls only run when the user explicitly opts in.
"""

from __future__ import annotations

import ast
import json
import os
import re
import time
from collections import defaultdict, deque
from typing import Any

import httpx

MAX_AI_CONTEXT_CHARS = 80_000
_rate_buckets: dict[str, deque[float]] = defaultdict(deque)


def get_ai_status() -> dict[str, Any]:
    openrouter_key = os.getenv("OPENROUTER_API_KEY", "").strip()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    if openrouter_key:
        return {
            "configured": True,
            "provider": "openrouter",
            "model": os.getenv("OPENROUTER_MODEL", "openrouter/free").strip() or "openrouter/free",
        }
    if gemini_key:
        return {
            "configured": True,
            "provider": "gemini",
            "model": os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash",
        }
    if openai_key:
        base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        is_openrouter = openai_key.startswith("sk-or-") or "openrouter.ai" in base_url.lower()
        return {
            "configured": True,
            "provider": "openrouter" if is_openrouter else "openai",
            "model": os.getenv("OPENAI_MODEL", "openai/gpt-4o-mini" if is_openrouter else "gpt-4o-mini").strip()
            or ("openai/gpt-4o-mini" if is_openrouter else "gpt-4o-mini"),
        }
    return {
        "configured": False,
        "provider": None,
        "model": None,
    }


def _check_rate_limit(client_key: str) -> bool:
    limit = max(1, int(os.getenv("AI_RATE_LIMIT_PER_MIN", "10") or "10"))
    now = time.time()
    q = _rate_buckets[client_key]
    while q and now - q[0] > 60.0:
        q.popleft()
    if len(q) >= limit:
        return False
    q.append(now)
    return True


def _extract_json_object(raw: str) -> dict[str, Any]:
    text = raw.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("Model did not return a JSON object.")
    return json.loads(text[start : end + 1])


def _validate_file_syntax(path: str, content: str) -> bool:
    low = path.lower()
    if low.endswith(".py"):
        try:
            ast.parse(content)
            return True
        except SyntaxError:
            return False
    if low.endswith(".json"):
        try:
            json.loads(content)
            return True
        except Exception:
            return False
    return True


def _build_prompt(files: list[dict[str, str]], goal: str) -> tuple[str, str]:
    system_prompt = (
        "You are a senior application security engineer. "
        "Upgrade ONLY the provided security/privacy files to satisfy the user's request safely. "
        "Preserve existing behavior where possible, never invent fake credentials, and keep output valid syntax. "
        "Return STRICT JSON ONLY with this schema:\n"
        '{"summary": "short plain-English summary", '
        '"files": [{"path": "exact/input/path", "content": "full upgraded file content", "changes": ["short change"]}]}'
    )
    packed = []
    used = 0
    for f in files:
        chunk = f"=== FILE: {f['path']} ===\n{f['content']}\n"
        if used + len(chunk) > MAX_AI_CONTEXT_CHARS:
            continue
        packed.append(chunk)
        used += len(chunk)

    user_prompt = (
        f"User goal:\n{goal.strip() or 'Harden and upgrade all security and privacy settings.'}\n\n"
        "Files to upgrade:\n" + "\n".join(packed)
    )
    return system_prompt, user_prompt


def _extract_message_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "".join(
            str(part.get("text", "")) if isinstance(part, dict) else str(part)
            for part in content
        )
    return ""


async def _call_openai_compatible(
    client: httpx.AsyncClient,
    *,
    base_url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    is_openrouter: bool,
) -> str:
    headers = {"Authorization": f"Bearer {api_key}"}
    if is_openrouter:
        headers["HTTP-Referer"] = "http://127.0.0.1:8000"
        headers["X-Title"] = "IntentLock"

    max_tokens = max(512, int(os.getenv("AI_MAX_TOKENS", "3072") or "3072"))
    payload: dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    # Anthropic Claude Fable / Mythos models reject or omit the temperature parameter.
    if not any(tok in model.lower() for tok in ("fable", "mythos")):
        payload["temperature"] = 0.15

    resp = await client.post(f"{base_url}/chat/completions", headers=headers, json=payload)
    # Some models reject response_format=json_object with HTTP 400; retry once without it.
    if resp.status_code == 400:
        payload.pop("response_format", None)
        resp = await client.post(f"{base_url}/chat/completions", headers=headers, json=payload)
    resp.raise_for_status()
    data = resp.json()
    choices = data.get("choices") or []
    if not choices:
        raise ValueError("Model returned no choices.")
    return _extract_message_text(choices[0].get("message", {}).get("content"))


async def run_ai_upgrade(
    files: list[dict[str, str]],
    goal: str,
    client_key: str = "local",
) -> tuple[dict[str, dict[str, Any]], str, dict[str, Any]]:
    """Call the configured official AI provider and validate returned files.

    Returns (updates_by_path, summary, meta).
    """
    status = get_ai_status()
    if not status["configured"]:
        return {}, "", {**status, "used": False, "fallback_reason": None}

    if not _check_rate_limit(client_key):
        return {}, "", {**status, "used": False, "fallback_reason": "AI rate limit reached — wait a minute and retry."}

    system_prompt, user_prompt = _build_prompt(files, goal)
    allowed_paths = {f["path"] for f in files}
    raw_text = ""
    used_model = status["model"]

    timeout_s = max(5.0, float(os.getenv("AI_TIMEOUT_SECONDS", "18") or "18"))
    try:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            if status["provider"] == "gemini":
                api_key = os.getenv("GEMINI_API_KEY", "").strip()
                model = status["model"]
                url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
                resp = await client.post(
                    url,
                    params={"key": api_key},
                    json={
                        "systemInstruction": {"parts": [{"text": system_prompt}]},
                        "contents": [{"parts": [{"text": user_prompt}]}],
                        "generationConfig": {"temperature": 0.15, "responseMimeType": "application/json"},
                    },
                )
                resp.raise_for_status()
                data = resp.json()
                candidates = data.get("candidates") or []
                parts = (candidates[0].get("content", {}).get("parts") or []) if candidates else []
                raw_text = "".join(str(p.get("text", "")) for p in parts)
            else:
                is_openrouter = status["provider"] == "openrouter"
                if is_openrouter:
                    api_key = os.getenv("OPENROUTER_API_KEY", "").strip() or os.getenv("OPENAI_API_KEY", "").strip()
                    raw_base = (
                        os.getenv("OPENROUTER_BASE_URL", "https://openrouter.ai/api/v1").strip()
                        if os.getenv("OPENROUTER_API_KEY", "").strip()
                        else os.getenv("OPENAI_BASE_URL", "https://openrouter.ai/api/v1").strip()
                    )
                    if "openai.com" in raw_base.lower():
                        raw_base = "https://openrouter.ai/api/v1"
                    base_url = (raw_base or "https://openrouter.ai/api/v1").rstrip("/")
                    fallbacks = [
                        m.strip()
                        for m in os.getenv(
                            "OPENROUTER_FALLBACK_MODELS",
                            "google/gemma-4-31b-it:free,z-ai/glm-5.3:free,google/gemma-4-26b-a4b-it:free",
                        ).split(",")
                        if m.strip()
                    ]
                    # Cap to primary + 1 fast fallback so Run Upgrade stays responsive.
                    candidate_models = list(dict.fromkeys([status["model"], *fallbacks]))[:2]
                else:
                    api_key = os.getenv("OPENAI_API_KEY", "").strip()
                    base_url = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
                    candidate_models = [status["model"]]

                last_exc: Exception | None = None
                for candidate in candidate_models:
                    try:
                        text = await _call_openai_compatible(
                            client,
                            base_url=base_url,
                            api_key=api_key,
                            model=candidate,
                            system_prompt=system_prompt,
                            user_prompt=user_prompt,
                            is_openrouter=is_openrouter,
                        )
                        if not text.strip():
                            last_exc = ValueError("Model returned empty content.")
                            continue
                        # Ensure the response parses as JSON before accepting this model
                        _extract_json_object(text)
                        raw_text = text
                        used_model = candidate
                        last_exc = None
                        break
                    except httpx.HTTPStatusError as exc:
                        last_exc = exc
                        # Retry fallback models on transient/unavailable/rate-limited model errors
                        if exc.response.status_code in (400, 404, 408, 429, 500, 502, 503, 504) and candidate != candidate_models[-1]:
                            continue
                        raise
                    except Exception as exc:
                        last_exc = exc
                        if candidate != candidate_models[-1]:
                            continue
                        raise
                if last_exc is not None:
                    raise last_exc

        parsed = _extract_json_object(raw_text)
        summary = str(parsed.get("summary", "")).strip()
        updates: dict[str, dict[str, Any]] = {}
        rejected_count = 0

        for item in parsed.get("files") or []:
            if not isinstance(item, dict):
                continue
            path = str(item.get("path", "")).replace("\\", "/").lstrip("/")
            content = item.get("content")
            if path not in allowed_paths or not isinstance(content, str):
                continue
            if not _validate_file_syntax(path, content):
                rejected_count += 1
                continue
            changes = [str(c) for c in (item.get("changes") or []) if str(c).strip()]
            updates[path] = {"content": content, "changes": changes}

        note = f" ({rejected_count} file(s) failed syntax check and kept local version)" if rejected_count else ""
        return updates, summary, {**status, "model": used_model, "used": True, "fallback_reason": note.strip() or None}
    except httpx.HTTPStatusError as exc:
        code = exc.response.status_code
        if code == 402:
            reason = f"AI provider returned HTTP 402 (insufficient credits for {status['model']})."
        else:
            reason = f"AI provider returned HTTP {code}."
        return {}, "", {**status, "used": False, "fallback_reason": reason}
    except Exception as exc:
        return {}, "", {**status, "used": False, "fallback_reason": f"AI request failed: {type(exc).__name__}."}
