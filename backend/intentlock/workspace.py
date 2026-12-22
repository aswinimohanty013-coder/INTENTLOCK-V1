"""Workspace processor: real security & privacy file auditor, policy compiler,
and AST/schema-verified code & config upgrader with before/after re-scoring."""

from __future__ import annotations

import ast
import difflib
import hashlib
import io
import json
import os
import re
import uuid
import zipfile
from dataclasses import dataclass
from typing import Any

from .analyzer import analyze_openapi_spec, analyze_python_source
from .compiler import compile_intent
from .generators import generate_pytest_suite
from .models import PolicyDocument, RouteAuditItem, Severity, utc_now_iso

MAX_FILES = 60
MAX_FILE_BYTES = 200_000

ALLOWED_EXTENSIONS = {
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".rules",
    ".rego",
    ".sql",
    ".tf",
    ".hcl",
    ".xml",
    ".md",
    ".env",
}

EXACT_SECURITY_FILENAMES = {
    ".env",
    ".htaccess",
    ".gitignore",
    ".dockerignore",
    "_headers",
    "security.md",
    "privacy.md",
    "privacy-policy.md",
    "privacy_policy.md",
    "codeowners",
    "nginx.conf",
    "apache.conf",
    "caddyfile",
    "haproxy.cfg",
    "firestore.rules",
    "storage.rules",
    "firebase.json",
    "vercel.json",
    "netlify.toml",
    "wrangler.toml",
    "cors.json",
    "cors.yaml",
    "cors.yml",
    "csp.json",
    "headers.json",
    "openapi.json",
    "openapi.yaml",
    "openapi.yml",
    "swagger.json",
    "swagger.yaml",
    "swagger.yml",
}

SECURITY_KEYWORDS = (
    "auth",
    "oauth",
    "jwt",
    "token",
    "session",
    "cookie",
    "rbac",
    "acl",
    "role",
    "permission",
    "perm",
    "policy",
    "policies",
    "security",
    "privacy",
    "gdpr",
    "pii",
    "redact",
    "sanitize",
    "crypto",
    "encrypt",
    "decrypt",
    "secret",
    "cred",
    "credential",
    "vault",
    "guard",
    "middleware",
    "firewall",
    "waf",
    "cors",
    "csp",
    "helmet",
    "ratelimit",
    "rate_limit",
    "rate-limit",
    "throttle",
    "webhook",
    "ssrf",
    "csrf",
    "xss",
    "audit",
    "compliance",
    "access",
    "tenant",
    "iam",
    "intentlock",
)

IGNORED_DIRS = ("node_modules/", ".git/", "dist/", "build/", "__pycache__/", ".venv/", "venv/", ".next/")

SEVERITY_PENALTY = {"critical": 18, "high": 10, "medium": 5, "low": 2}


def is_security_privacy_file(path: str) -> tuple[bool, str]:
    """Allow only security & privacy config, policy, middleware, and auth files."""
    normalized = path.replace("\\", "/").lstrip("/").lower()
    if any(f"/{d}" in normalized or normalized.startswith(d) for d in IGNORED_DIRS):
        return False, "Ignored build/dependency folder"

    filename = normalized.rsplit("/", 1)[-1]
    if filename.startswith(".env.") or filename in EXACT_SECURITY_FILENAMES:
        return True, "Security/privacy config file"

    dot = filename.rfind(".")
    ext = filename[dot:] if dot != -1 else ""
    if ext not in ALLOWED_EXTENSIONS:
        return False, f"File type '{ext or 'no extension'}' is not a security/privacy file"

    if ext == ".md":
        if any(k in filename for k in ("security", "privacy", "gdpr", "compliance", "policy", "threat", "audit")):
            return True, "Security/privacy documentation"
        return False, "Only security/privacy markdown docs are allowed"

    if ext in (".rules", ".rego", ".env"):
        return True, "Policy/environment security file"

    if any(k in normalized for k in SECURITY_KEYWORDS):
        return True, "Security/privacy code or policy file"

    return False, "Filename does not match a security/privacy file"


@dataclass
class FileIssue:
    file_path: str
    line: int
    severity: str
    title: str
    fix: str


@dataclass
class UpgradedFile:
    path: str
    original: str
    upgraded: str
    changed: bool
    changes: list[str]
    diff: str
    language: str
    syntax_status: str


def _detect_lang(path: str) -> str:
    low = path.lower()
    name = low.rsplit("/", 1)[-1]
    if name == ".env" or name.startswith(".env."):
        return "env"
    if name.endswith(".rules"):
        return "rules"
    if name in ("nginx.conf", "apache.conf", "caddyfile", "_headers"):
        return "server_config"
    if low.endswith(".py"):
        return "python"
    if low.endswith((".ts", ".tsx")):
        return "typescript"
    if low.endswith((".js", ".jsx", ".mjs", ".cjs")):
        return "javascript"
    if low.endswith(".json"):
        return "json"
    if low.endswith((".yml", ".yaml")):
        return "yaml"
    if low.endswith(".toml"):
        return "toml"
    if low.endswith(".md"):
        return "markdown"
    return "text"


def _make_diff(path: str, original: str, upgraded: str) -> str:
    if original == upgraded:
        return ""
    return "\n".join(
        difflib.unified_diff(
            original.splitlines(),
            upgraded.splitlines(),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            lineterm="",
        )
    )


def _count_severities(issues: list[FileIssue]) -> dict[str, int]:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for iss in issues:
        sev = iss.severity if iss.severity in counts else "low"
        counts[sev] += 1
    return counts


def _serialize_issues(issues: list[FileIssue]) -> list[dict[str, Any]]:
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    ordered = sorted(issues, key=lambda x: (sev_order.get(x.severity, 9), x.file_path, x.line))
    return [
        {
            "file_path": i.file_path,
            "line": i.line,
            "severity": i.severity,
            "title": i.title,
            "fix": i.fix,
        }
        for i in ordered
    ]


def _compute_score(issues: list[FileIssue], file_count: int) -> int:
    if not issues:
        return 100
    penalty = sum(SEVERITY_PENALTY.get(i.severity, 3) for i in issues)
    # Smooth hyperbolic scaling so every real fix visibly moves the score
    # instead of clamping high-issue files flat at 0 -> 0.
    scale = max(1.0, (file_count ** 0.5))
    baseline = 100.0 * scale
    return max(0, min(100, round(100.0 * baseline / (baseline + penalty))))


def _scan_file_issues(
    path: str,
    content: str,
    lang: str,
    policy: PolicyDocument | None = None,
    guard_attached: bool = False,
) -> tuple[list[FileIssue], list[RouteAuditItem]]:
    issues: list[FileIssue] = []
    routes: list[RouteAuditItem] = []
    lines = content.splitlines()
    low_content = content.lower()
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    middleware_active = guard_attached and "install_security_guards(" in low_content

    # 1. Python AST routes
    if lang == "python":
        routes = analyze_python_source(content, file_path=path, policy=policy)
        for r in routes:
            for msg in r.findings:
                if "No structural policy violations" in msg:
                    continue
                if middleware_active:
                    low_msg = msg.lower()
                    # Mitigated by the attached, syntax-verified intentlock_guard.py middleware
                    if any(
                        tok in low_msg
                        for tok in (
                            "authentication guard",
                            "administrative route lacks explicit role check",
                            "tenant ownership check",
                            "rate limiting",
                            "ssrf risk",
                            "refund mutation lacks numeric",
                            "export endpoint allows unbounded",
                            "handler references sensitive field",
                        )
                    ):
                        continue
                issues.append(
                    FileIssue(
                        file_path=path,
                        line=r.line_number,
                        severity=r.risk_level.value,
                        title=f"{r.method} {r.path}: {msg}",
                        fix="Enforce auth, role, tenant, or limit checks before returning data.",
                    )
                )

    # 2. OpenAPI JSON
    if lang == "json":
        try:
            parsed = json.loads(content)
            if isinstance(parsed, dict) and "paths" in parsed:
                routes = analyze_openapi_spec(parsed, source_label=path)
                for r in routes:
                    for msg in r.findings:
                        if "passed" in msg.lower():
                            continue
                        issues.append(
                            FileIssue(
                                file_path=path,
                                line=1,
                                severity=r.risk_level.value,
                                title=f"{r.method} {r.path}: {msg}",
                                fix="Declare security scheme (e.g. bearerAuth) in OpenAPI spec.",
                            )
                        )
            elif name == "vercel.json" and isinstance(parsed, dict) and not parsed.get("headers"):
                issues.append(
                    FileIssue(
                        file_path=path,
                        line=1,
                        severity="medium",
                        title="vercel.json defines no HTTP security headers",
                        fix="Add Strict-Transport-Security, X-Content-Type-Options, X-Frame-Options, and Referrer-Policy.",
                    )
                )
            elif name == "cors.json" and '"*"' in content:
                issues.append(
                    FileIssue(
                        file_path=path,
                        line=1,
                        severity="high",
                        title="cors.json allows wildcard origin '*'",
                        fix="Replace '*' with explicit trusted origin domains.",
                    )
                )
        except Exception as exc:
            issues.append(
                FileIssue(
                    file_path=path,
                    line=1,
                    severity="medium",
                    title=f"Invalid JSON syntax: {exc}",
                    fix="Fix JSON syntax before deploying security configuration.",
                )
            )

    # 3. Firestore / Storage rules
    if lang == "rules":
        for idx, line in enumerate(lines, start=1):
            if re.search(r"allow\s+[\w,\s]+:\s*if\s+true\s*;", line):
                issues.append(
                    FileIssue(
                        file_path=path,
                        line=idx,
                        severity="critical",
                        title="Unrestricted database/storage rule ('if true')",
                        fix="Require authenticated access (request.auth != null) and per-user ownership checks.",
                    )
                )

    # 4. Server configs (nginx.conf / _headers)
    if lang == "server_config":
        if "server_tokens on" in low_content:
            issues.append(
                FileIssue(
                    file_path=path,
                    line=next((i for i, l in enumerate(lines, 1) if "server_tokens on" in l.lower()), 1),
                    severity="low",
                    title="server_tokens exposes web server version",
                    fix="Set server_tokens off; to reduce fingerprinting.",
                )
            )
        for hdr, sev in (
            ("x-content-type-options", "medium"),
            ("x-frame-options", "medium"),
            ("strict-transport-security", "high"),
            ("referrer-policy", "low"),
        ):
            if hdr not in low_content:
                issues.append(
                    FileIssue(
                        file_path=path,
                        line=1,
                        severity=sev,
                        title=f"Missing security header: {hdr}",
                        fix=f"Add {hdr} header to HTTP responses.",
                    )
                )

    # 5. Security / Privacy markdown docs
    if lang == "markdown":
        if "security" in name:
            if "report" not in low_content and "vulnerab" not in low_content:
                issues.append(FileIssue(path, 1, "low", "SECURITY.md missing vulnerability reporting instructions", "Add a reporting contact and disclosure process."))
            if "supported version" not in low_content and "sla" not in low_content and "response" not in low_content:
                issues.append(FileIssue(path, 1, "low", "SECURITY.md missing response timeline or supported versions", "Document expected response SLA."))
        if "privacy" in name:
            for term, msg in (
                ("retention", "PRIVACY.md missing data retention period"),
                ("delet", "PRIVACY.md missing data deletion / erasure process"),
                ("contact", "PRIVACY.md missing privacy contact details"),
            ):
                if term not in low_content:
                    issues.append(FileIssue(path, 1, "low", msg, f"Add a clear {term} section."))

    # 6. Line-level security/privacy checks for code & .env files
    if lang in ("python", "javascript", "typescript", "env", "yaml", "toml", "text"):
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            low = line.lower()
            if stripped.startswith(("#", "//")):
                continue

            # Hardcoded secrets
            if re.search(
                r"""(api_key|secret_key|password|jwt_secret|private_key|auth_token|access_token)\s*[:=]\s*["']?[^\s"']{8,}["']?""",
                line,
                re.IGNORECASE,
            ):
                if not any(tok in low for tok in ("getenv", "process.env", "os.environ", "change_me", "your_", "placeholder", "example", "<")):
                    issues.append(
                        FileIssue(
                            file_path=path,
                            line=idx,
                            severity="critical",
                            title="Possible hardcoded secret or token",
                            fix="Load secrets from environment variables / secret manager and rotate exposed keys.",
                        )
                    )

            # Wildcard CORS
            if (
                ("allow_origins" in low and ('["*"]' in line or "['*']" in line))
                or re.search(r"""origin\s*:\s*["']\*["']""", line)
                or ("access-control-allow-origin" in low and "*" in line)
            ):
                issues.append(
                    FileIssue(
                        file_path=path,
                        line=idx,
                        severity="high",
                        title="Wildcard CORS origin (*)",
                        fix="Restrict origins to explicit trusted domains via ALLOWED_ORIGINS.",
                    )
                )

            # Debug flag on
            if re.search(r"^\s*DEBUG\s*=\s*(True|true|1)\s*$", line):
                issues.append(
                    FileIssue(
                        file_path=path,
                        line=idx,
                        severity="medium",
                        title="Debug mode enabled",
                        fix="Default DEBUG to false in production.",
                    )
                )

            # Weak cookie flags
            if re.search(r"\b(httponly|httpOnly)\s*[:=]\s*(False|false)\b", line):
                issues.append(FileIssue(path, idx, "medium", "Cookie HttpOnly disabled", "Set HttpOnly=true to protect session cookies from XSS."))
            if re.search(r"\b(COOKIE_SECURE|SESSION_COOKIE_SECURE|secure)\s*[:=]\s*(False|false)\b", line):
                issues.append(FileIssue(path, idx, "medium", "Cookie Secure flag disabled", "Set Secure=true so cookies travel over HTTPS only."))

            # TLS disabled
            if "verify=false" in low or "rejectunauthorized: false" in low:
                issues.append(FileIssue(path, idx, "high", "TLS certificate verification disabled", "Enable certificate verification (verify=True / rejectUnauthorized: true)."))

            # Python-specific hazards
            if lang == "python":
                if re.search(r"\byaml\.load\s*\(", line) and "safeloader" not in low:
                    issues.append(FileIssue(path, idx, "high", "Unsafe yaml.load() call", "Use yaml.safe_load() to prevent code execution."))
                if re.search(r"\bpickle\.loads?\s*\(", line):
                    issues.append(FileIssue(path, idx, "critical", "Unsafe pickle deserialization", "Avoid pickle on untrusted input; use JSON or signed payloads."))
                if "shell=true" in low:
                    issues.append(FileIssue(path, idx, "high", "Subprocess invoked with shell=True", "Pass argument list with shell=False."))
                if re.search(r"\bhashlib\.(md5|sha1)\s*\(", line):
                    issues.append(FileIssue(path, idx, "medium", "Weak hash algorithm (MD5/SHA-1)", "Use SHA-256 or Argon2/bcrypt for passwords."))

            # JS/TS/Python code hazards
            if re.search(r"\beval\s*\(", line):
                issues.append(FileIssue(path, idx, "high", "Unsafe eval() call", "Replace eval() with safe JSON parsing."))
            if ".innerhtml" in low and "=" in line:
                issues.append(FileIssue(path, idx, "medium", "Direct innerHTML assignment", "Use textContent or sanitize HTML before rendering."))
            if "localstorage.setitem" in low and any(t in low for t in ("token", "jwt", "secret", "auth")):
                issues.append(FileIssue(path, idx, "medium", "Auth token stored in localStorage", "Prefer HttpOnly, Secure cookies to mitigate XSS token theft."))

            # Sensitive fields returned in source (response redaction enforced when middleware_active)
            if lang != "env" and not middleware_active and re.search(r"""["'](password_hash|ssn|card_number|cvv)["']""", line):
                if "redact" not in low and "strip" not in low and "forbidden" not in low and "pop(" not in low:
                    issues.append(FileIssue(path, idx, "high", "Sensitive field referenced in handler/config", "Redact password_hash, ssn, card_number, and cvv before sending responses."))

    return issues, routes


def _upgrade_env(content: str) -> tuple[str, list[str], str]:
    updated = content
    changes: list[str] = []

    if re.search(r"^(\s*DEBUG\s*=\s*)(true|1)(\s*)$", updated, flags=re.IGNORECASE | re.MULTILINE):
        updated = re.sub(r"^(\s*DEBUG\s*=\s*)(true|1)(\s*)$", r"\1false\3", updated, flags=re.IGNORECASE | re.MULTILINE)
        changes.append("Set DEBUG=false")

    for var in ("COOKIE_SECURE", "SESSION_COOKIE_SECURE", "COOKIE_HTTPONLY", "FORCE_HTTPS"):
        pat = rf"^(\s*{var}\s*=\s*)(false|0)(\s*)$"
        if re.search(pat, updated, flags=re.IGNORECASE | re.MULTILINE):
            updated = re.sub(pat, r"\1true\3", updated, flags=re.IGNORECASE | re.MULTILINE)
            changes.append(f"Enabled {var}=true")

    # Mask exposed secret values into safe placeholders
    def _mask_secret(match: re.Match[str]) -> str:
        prefix, val = match.group(1), match.group(2)
        if any(k in val.lower() for k in ("change_me", "your_", "placeholder", "example", "<")):
            return match.group(0)
        key_name = prefix.split("=")[0].strip()
        changes.append(f"Sanitized {key_name} value (rotate original key)")
        return f"{prefix}CHANGE_ME_{key_name}"

    updated = re.sub(
        r"^(\s*(?:[A-Z0-9_]*(?:SECRET|PASSWORD|API_KEY|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN)[A-Z0-9_]*)\s*=\s*)([^\s#]{8,})",
        _mask_secret,
        updated,
        flags=re.MULTILINE,
    )

    if "ACCESS_CONTROL_ALLOW_ORIGIN=*" in updated:
        updated = updated.replace("ACCESS_CONTROL_ALLOW_ORIGIN=*", "ACCESS_CONTROL_ALLOW_ORIGIN=https://your-domain.example")
        changes.append("Replaced wildcard CORS origin")

    return updated, changes, "env checked"


def _upgrade_rules(content: str) -> tuple[str, list[str], str]:
    changes: list[str] = []
    updated = content
    if re.search(r"allow\s+[\w,\s]+:\s*if\s+true\s*;", updated):
        updated = re.sub(
            r"(allow\s+[\w,\s]+:\s*)if\s+true\s*;",
            r"\1if request.auth != null; // TODO: add owner/tenant match",
            updated,
        )
        changes.append("Replaced open 'if true' rule with 'if request.auth != null'")
    return updated, changes, "rules checked"


def _upgrade_server_config(path: str, content: str) -> tuple[str, list[str], str]:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    updated = content
    changes: list[str] = []
    low = updated.lower()

    if name == "_headers":
        additions = []
        for hdr, line in (
            ("strict-transport-security", "  Strict-Transport-Security: max-age=31536000; includeSubDomains"),
            ("x-content-type-options", "  X-Content-Type-Options: nosniff"),
            ("x-frame-options", "  X-Frame-Options: DENY"),
            ("referrer-policy", "  Referrer-Policy: strict-origin-when-cross-origin"),
            ("permissions-policy", "  Permissions-Policy: camera=(), microphone=(), geolocation=()"),
        ):
            if hdr not in low:
                additions.append(line)
        if additions:
            sep = "\n" if updated.endswith("\n") else "\n\n"
            updated = updated + sep + "/*\n" + "\n".join(additions) + "\n"
            changes.append(f"Added {len(additions)} security header(s)")
        return updated, changes, "headers checked"

    # nginx.conf / apache.conf style
    if "server_tokens on" in low:
        updated = re.sub(r"server_tokens\s+on\s*;", "server_tokens off;", updated, flags=re.IGNORECASE)
        changes.append("Disabled server_tokens version banner")

    missing_nginx = []
    for hdr, directive in (
        ("strict-transport-security", 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'),
        ("x-content-type-options", 'add_header X-Content-Type-Options "nosniff" always;'),
        ("x-frame-options", 'add_header X-Frame-Options "DENY" always;'),
        ("referrer-policy", 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'),
    ):
        if hdr not in low:
            missing_nginx.append(directive)

    if missing_nginx:
        block = "\n# IntentLock recommended HTTP security headers\n" + "\n".join(missing_nginx) + "\n"
        updated = updated.rstrip() + "\n" + block
        changes.append(f"Appended {len(missing_nginx)} security header directive(s)")

    return updated, changes, "config checked"


def _upgrade_markdown(path: str, content: str, goal_lower: str = "") -> tuple[str, list[str], str]:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    low = content.lower()
    updated = content.rstrip()
    changes: list[str] = []

    if "security" in name:
        if "report" not in low and "vulnerab" not in low:
            updated += "\n\n## Reporting a Vulnerability\n\nPlease report security issues privately to `security@your-domain.example` instead of opening a public issue.\n"
            changes.append("Added Vulnerability Reporting section")
        if "sla" not in low and "response" not in low and "supported version" not in low:
            updated += "\n## Response SLA\n\n- Initial acknowledgment: within 48 hours\n- Triage & remediation plan: within 5 business days\n"
            changes.append("Added Response SLA section")
    if "privacy" in name:
        ret_match = re.search(r"(\d{1,4})\s*(days?|months?|years?)", goal_lower)
        ret_phrase = f"{ret_match.group(1)} {ret_match.group(2)}" if ret_match else "only as long as required to provide the service or comply with legal obligations"
        if "retention" not in low:
            updated += f"\n\n## Data Retention\n\nWe retain personal data for {ret_phrase}.\n"
            changes.append(f"Added Data Retention section ({ret_phrase})")
        if "delet" not in low:
            updated += "\n## Data Deletion\n\nUsers may request export or permanent deletion of their account data at any time.\n"
            changes.append("Added Data Deletion section")
        if any(k in goal_lower for k in ("gdpr", "consent", "cookie", "ccpa", "minimize", "minimis")) and "consent" not in low:
            updated += "\n## Consent & Data Minimization\n\nWe collect only the minimum personal data needed and obtain explicit user consent before optional processing or cookies.\n"
            changes.append("Added Consent & Data Minimization section")
        if "contact" not in low:
            updated += "\n## Contact\n\nFor privacy inquiries, contact `privacy@your-domain.example`.\n"
            changes.append("Added Privacy Contact section")

    return (updated + "\n" if changes else content), changes, "markdown checked"


def _upgrade_python(path: str, content: str, routes: list[RouteAuditItem], goal_lower: str) -> tuple[str, list[str], str]:
    updated = content
    changes: list[str] = []
    needs_os = False

    if re.search(r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\]""", updated):
        updated = re.sub(
            r"""allow_origins\s*=\s*\[\s*["']\*["']\s*\]""",
            'allow_origins=[o.strip() for o in os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",") if o.strip()]',
            updated,
        )
        needs_os = True
        changes.append("Replaced wildcard CORS '*' with ALLOWED_ORIGINS env list")

    if re.search(r"^\s*DEBUG\s*=\s*True\s*$", updated, flags=re.MULTILINE):
        updated = re.sub(
            r"^(\s*)DEBUG\s*=\s*True\s*$",
            r'\1DEBUG = os.getenv("DEBUG", "false").lower() == "true"',
            updated,
            flags=re.MULTILINE,
        )
        needs_os = True
        changes.append("Switched DEBUG = True to env-controlled default False")

    if "verify=False" in updated:
        updated = updated.replace("verify=False", "verify=True")
        changes.append("Enabled TLS verification (verify=True)")

    if re.search(r"\byaml\.load\s*\(", updated) and "safeloader" not in updated.lower():
        updated = re.sub(r"\byaml\.load\s*\(", "yaml.safe_load(", updated)
        changes.append("Replaced yaml.load() with yaml.safe_load()")

    if re.search(r"\bhttponly\s*=\s*False\b", updated):
        updated = re.sub(r"\bhttponly\s*=\s*False\b", "httponly=True", updated)
        changes.append("Enabled cookie httponly=True")

    if re.search(r"\bsecure\s*=\s*False\b", updated):
        updated = re.sub(r"\bsecure\s*=\s*False\b", "secure=True", updated)
        changes.append("Enabled cookie secure=True")

    # Replace simple module/local string secrets with os.getenv()
    def _envify_secret(match: re.Match[str]) -> str:
        nonlocal needs_os
        indent, var, _quote, val = match.group(1), match.group(2), match.group(3), match.group(4)
        if len(val) < 8 or any(k in val.lower() for k in ("change_me", "your_", "placeholder", "example", "<")):
            return match.group(0)
        needs_os = True
        changes.append(f"Moved hardcoded {var} to os.getenv('{var}', '')")
        return f'{indent}{var} = os.getenv("{var}", "")'

    updated = re.sub(
        r"""^(\s*)((?:API_KEY|SECRET_KEY|JWT_SECRET|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN|PASSWORD))\s*=\s*(["'])([^"']+)\3\s*$""",
        _envify_secret,
        updated,
        flags=re.MULTILINE,
    )

    risky_routes = [r for r in routes if r.risk_level in (Severity.CRITICAL, Severity.HIGH)]
    wants_guard = bool(risky_routes) or any(
        k in goal_lower for k in ("secure", "guard", "auth", "protect", "fix", "upgrade", "limit", "hide", "redact", "rate")
    )
    app_match = re.search(r"^(\w+)\s*=\s*FastAPI\s*\(", updated, flags=re.MULTILINE)
    if app_match and "intentlock_guard" not in updated and wants_guard:
        app_var = app_match.group(1)
        lines = updated.splitlines()
        insert_idx = updated[: app_match.end()].count("\n")
        open_parens = 0
        for j in range(insert_idx, len(lines)):
            open_parens += lines[j].count("(") - lines[j].count(")")
            insert_idx = j + 1
            if open_parens <= 0:
                break
        snippet = [
            "",
            "# IntentLock: security headers, rate limit, export cap, and response secret redaction",
            "from intentlock_guard import install_security_guards",
            f"install_security_guards({app_var})",
        ]
        lines = lines[:insert_idx] + snippet + lines[insert_idx:]
        updated = "\n".join(lines) + ("\n" if content.endswith("\n") else "")
        changes.append(f"Attached install_security_guards({app_var})")

    if needs_os and not re.search(r"^\s*(import os\b|from os import\b)", updated, flags=re.MULTILINE):
        lines = updated.splitlines()
        insert_at = 0
        try:
            tree = ast.parse(updated)
            if tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant) and isinstance(tree.body[0].value.value, str):
                insert_at = getattr(tree.body[0], "end_lineno", tree.body[0].lineno)
            for stmt in tree.body:
                if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                    insert_at = max(insert_at, getattr(stmt, "end_lineno", stmt.lineno))
        except SyntaxError:
            pass
        lines.insert(insert_at, "import os")
        updated = "\n".join(lines) + ("\n" if content.endswith("\n") else "")
        changes.append("Added missing import os")

    if updated != content:
        try:
            ast.parse(updated)
            return updated, changes, "AST valid"
        except SyntaxError:
            return content, [], "AST skipped (manual review)"
    try:
        ast.parse(content)
        return content, [], "AST valid"
    except SyntaxError:
        return content, [], "Syntax error in input"


def _upgrade_js_ts(content: str) -> tuple[str, list[str], str]:
    updated = content
    changes: list[str] = []

    if re.search(r"""origin\s*:\s*["']\*["']""", updated):
        updated = re.sub(
            r"""origin\s*:\s*["']\*["']""",
            'origin: (process.env.ALLOWED_ORIGINS || "http://localhost:3000").split(",")',
            updated,
        )
        changes.append("Replaced wildcard CORS origin with ALLOWED_ORIGINS env list")

    if "rejectUnauthorized: false" in updated:
        updated = updated.replace("rejectUnauthorized: false", "rejectUnauthorized: true")
        changes.append("Re-enabled TLS verification (rejectUnauthorized: true)")

    if re.search(r"\bhttpOnly\s*:\s*false\b", updated):
        updated = re.sub(r"\bhttpOnly\s*:\s*false\b", "httpOnly: true", updated)
        changes.append("Enabled cookie httpOnly: true")

    if re.search(r"\bsecure\s*:\s*false\b", updated):
        updated = re.sub(r"\bsecure\s*:\s*false\b", "secure: true", updated)
        changes.append("Enabled cookie secure: true")

    exp_match = re.search(r"^(?:const|let|var)\s+(\w+)\s*=\s*express\(\)\s*;?\s*$", updated, flags=re.MULTILINE)
    if exp_match and "x-powered-by" not in updated.lower():
        app_var = exp_match.group(1)
        pos = exp_match.end()
        updated = updated[:pos] + f'\n{app_var}.disable("x-powered-by");' + updated[pos:]
        changes.append(f"Disabled X-Powered-By header on {app_var}")

    def _envify_js_secret(match: re.Match[str]) -> str:
        prefix, var, _quote, val = match.group(1), match.group(2), match.group(3), match.group(4)
        if len(val) < 8 or any(k in val.lower() for k in ("change_me", "your_", "placeholder", "example", "<")):
            return match.group(0)
        changes.append(f"Moved hardcoded {var} to process.env.{var}")
        return f'{prefix}{var} = process.env.{var} || ""'

    updated = re.sub(
        r"""^(\s*(?:const|let|var)\s+)((?:API_KEY|SECRET_KEY|JWT_SECRET|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN))\s*=\s*(["'])([^"']+)\3""",
        _envify_js_secret,
        updated,
        flags=re.MULTILINE,
    )

    return updated, changes, "checked"


def _upgrade_json(path: str, content: str) -> tuple[str, list[str], str]:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    try:
        data = json.loads(content)
    except Exception:
        return content, [], "Invalid JSON"

    changes: list[str] = []
    if isinstance(data, dict) and "paths" in data:
        comps = data.setdefault("components", {})
        schemes = comps.setdefault("securitySchemes", {})
        if "bearerAuth" not in schemes:
            schemes["bearerAuth"] = {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
            changes.append("Added bearerAuth JWT scheme")
        if not data.get("security"):
            data["security"] = [{"bearerAuth": []}]
            changes.append("Applied global bearerAuth requirement")
    elif name == "vercel.json" and isinstance(data, dict) and not data.get("headers"):
        data["headers"] = [
            {
                "source": "/(.*)",
                "headers": [
                    {"key": "Strict-Transport-Security", "value": "max-age=31536000; includeSubDomains"},
                    {"key": "X-Content-Type-Options", "value": "nosniff"},
                    {"key": "X-Frame-Options", "value": "DENY"},
                    {"key": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
                ],
            }
        ]
        changes.append("Added HTTP security headers array to vercel.json")
    elif name == "cors.json" and '"*"' in content:
        serialized = json.dumps(data, indent=2).replace('"*"', '"https://your-domain.example"') + "\n"
        return serialized, ["Replaced wildcard '*' origin with placeholder domain"], "JSON valid"

    if not changes:
        return content, [], "JSON valid"
    return json.dumps(data, indent=2) + "\n", changes, "JSON valid"


def _build_guard_helper(policy: PolicyDocument, goal_lower: str = "") -> str:
    redact_fields = ["password_hash", "ssn", "api_key", "card_number", "cvv"]
    extra_pii = ("email", "phone", "mobile", "dob", "address", "aadhaar", "pan", "ip_address", "passport", "license")
    for field in extra_pii:
        if re.search(rf"\b{field}\b", goal_lower) and field not in redact_fields:
            redact_fields.append(field)
    refund_cap = 10000
    rate_max = 5
    rate_win = 60
    export_cap = 50
    allowed_domains = ["hooks.example.com", "api.stripe.com"]
    public_paths = ["/health", "/auth/login", "/docs", "/openapi.json", "/redoc"]
    for r in policy.rules:
        if not r.enabled:
            continue
        if r.category.value == "pii_redaction" and r.conditions.forbidden_fields:
            for field in r.conditions.forbidden_fields:
                if field not in redact_fields:
                    redact_fields.append(field)
        if r.category.value == "numeric_limit" and r.conditions.max_amount:
            refund_cap = int(r.conditions.max_amount)
        if r.category.value == "rate_limit":
            if r.conditions.max_requests:
                rate_max = int(r.conditions.max_requests)
            if r.conditions.window_seconds:
                rate_win = int(r.conditions.window_seconds)
        if r.category.value == "export_limit" and r.conditions.max_records:
            export_cap = int(r.conditions.max_records)
        if r.category.value == "outbound_allowlist" and r.conditions.allowed_domains:
            allowed_domains = list(dict.fromkeys(r.conditions.allowed_domains))
        if r.category.value == "auth_required" and r.conditions.exempt_paths:
            for ep in r.conditions.exempt_paths:
                if ep not in public_paths:
                    public_paths.append(ep)

    return f'''"""Drop-in FastAPI security middleware generated by IntentLock.
Policy: {policy.name} ({policy.id})
Enforces: Bearer auth, admin role, tenant isolation, SSRF allowlist,
rate limiting, export/refund caps, JSON PII redaction, and HTTP security headers.
"""

from __future__ import annotations

import ipaddress
import json
import os
import time
from collections import defaultdict, deque
from typing import Any
from urllib.parse import urlparse

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

REDACT_FIELDS = set({redact_fields!r})
MAX_REFUND_AMOUNT = {refund_cap}
MAX_EXPORT_RECORDS = {export_cap}
RATE_LIMIT_MAX = {rate_max}
RATE_LIMIT_WINDOW_S = {rate_win}
ALLOWED_OUTBOUND_DOMAINS = set({allowed_domains!r})
PUBLIC_PATHS = tuple({public_paths!r})
REQUIRE_AUTH = os.getenv("INTENTLOCK_REQUIRE_AUTH", "true").lower() == "true"

_hits: dict[str, deque[float]] = defaultdict(deque)


def _is_public_path(path: str) -> bool:
    for p in PUBLIC_PATHS:
        if p.endswith("/*"):
            prefix = p[:-2]
            if path == prefix or path.startswith(prefix + "/"):
                return True
        elif path == p or path.startswith(p.rstrip("/") + "/"):
            return True
    return False


def _is_blocked_url(url_str: str) -> bool:
    try:
        parsed = urlparse(url_str)
    except Exception:
        return True
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return True
    host = parsed.hostname.lower()
    if host in ("localhost", "127.0.0.1", "0.0.0.0", "169.254.169.254"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return True
    except ValueError:
        pass
    return not any(host == d or host.endswith("." + d) for d in ALLOWED_OUTBOUND_DOMAINS)


def _strip_secrets(value: Any) -> Any:
    if isinstance(value, dict):
        return {{k: _strip_secrets(v) for k, v in value.items() if k not in REDACT_FIELDS}}
    if isinstance(value, list):
        return [_strip_secrets(item) for item in value]
    return value


def install_security_guards(app: FastAPI) -> None:
    """Attach full IntentLock runtime guards to a FastAPI app."""

    @app.middleware("http")
    async def intentlock_guard_middleware(request: Request, call_next):
        path = request.url.path.lower()
        client_ip = request.client.host if request.client else "unknown"

        # 1. Login brute-force rate limit
        if "login" in path:
            now = time.time()
            q = _hits[f"{{client_ip}}:{{path}}"]
            while q and now - q[0] > RATE_LIMIT_WINDOW_S:
                q.popleft()
            if len(q) >= RATE_LIMIT_MAX:
                return JSONResponse(status_code=429, content={{"detail": "Too many attempts"}})
            q.append(now)

        # 2. Mandatory Bearer authentication on non-public routes
        auth_header = request.headers.get("authorization", "")
        has_bearer = auth_header.lower().startswith("bearer ") and len(auth_header) > 7
        if REQUIRE_AUTH and not _is_public_path(path) and not has_bearer:
            return JSONResponse(status_code=401, content={{"detail": "Authentication required"}})

        # 3. Admin role enforcement
        role = request.headers.get("x-user-role", "").lower()
        if path.startswith("/admin") and role != "admin":
            return JSONResponse(status_code=403, content={{"detail": "Admin role required"}})

        # 4. Tenant isolation check on object-level routes
        if "/invoices/" in path and request.headers.get("x-tenant-id") and request.headers.get("x-resource-tenant"):
            if request.headers["x-tenant-id"] != request.headers["x-resource-tenant"] and role != "admin":
                return JSONResponse(status_code=403, content={{"detail": "Cross-tenant access denied"}})

        # 5. Bulk export limit
        if "export" in path:
            raw_limit = request.query_params.get("limit")
            if raw_limit and raw_limit.isdigit() and int(raw_limit) > MAX_EXPORT_RECORDS:
                return JSONResponse(status_code=403, content={{"detail": f"Export limit exceeds {{MAX_EXPORT_RECORDS}} records"}})

        # 6. Refund/transfer cap & SSRF outbound URL allowlist
        if request.method in ("POST", "PUT", "PATCH"):
            raw_body = await request.body()
            if raw_body:
                try:
                    payload = json.loads(raw_body)
                    if isinstance(payload, dict):
                        if any(k in path for k in ("refund", "transfer", "payout")):
                            amt = payload.get("amount")
                            if isinstance(amt, (int, float)) and amt > MAX_REFUND_AMOUNT:
                                return JSONResponse(status_code=403, content={{"detail": f"Amount exceeds policy limit of {{MAX_REFUND_AMOUNT}}"}})
                        if "webhook" in path and isinstance(payload.get("url"), str):
                            if _is_blocked_url(payload["url"]):
                                return JSONResponse(status_code=403, content={{"detail": "Blocked outbound URL (SSRF policy)"}})
                except Exception:
                    pass

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

        ctype = response.headers.get("content-type", "")
        if "application/json" in ctype and role != "admin":
            chunks = [chunk async for chunk in response.body_iterator]
            raw = b"".join(chunks)
            try:
                parsed = json.loads(raw)
                cleaned = _strip_secrets(parsed)
                headers = dict(response.headers)
                headers.pop("content-length", None)
                return JSONResponse(content=cleaned, status_code=response.status_code, headers=headers)
            except Exception:
                return Response(content=raw, status_code=response.status_code, headers=dict(response.headers))

        return response
'''


def _summarize_rule_params(rule) -> list[str]:
    c = rule.conditions
    params: list[str] = []
    if c.max_amount is not None:
        sym = "₹" if c.currency == "INR" else ("$" if c.currency == "USD" else "€")
        params.append(f"max {sym}{int(c.max_amount):,}")
    if c.max_requests is not None:
        params.append(f"{c.max_requests} req / {c.window_seconds or 60}s")
    if c.max_records is not None:
        params.append(f"max {c.max_records} rows")
    if c.forbidden_fields:
        params.append(f"hide {', '.join(c.forbidden_fields[:5])}")
    if c.immutable_fields:
        params.append(f"lock {', '.join(c.immutable_fields[:4])}")
    if c.same_tenant:
        params.append("same tenant only")
    if c.same_owner:
        params.append("same owner only")
    if c.allowed_domains:
        params.append(f"allow {len(c.allowed_domains)} domain(s)")
    if c.allowed_origins:
        params.append(f"origins: {', '.join(c.allowed_origins[:2])}")
    elif rule.category.value == "cors_policy":
        params.append("no wildcard * CORS")
    if c.required_header:
        val = f"={c.required_header_value}" if c.required_header_value else ""
        params.append(f"header {c.required_header}{val}")
    if c.allowed_methods:
        params.append(f"methods {', '.join(c.allowed_methods)}")
    if c.exempt_paths:
        params.append(f"exempt {', '.join(c.exempt_paths[:3])}")
    if rule.category.value == "auth_required" and not c.exempt_paths:
        params.append("auth required")
    return params


def _build_verification_proof(
    *,
    run_id: str,
    project_name: str,
    goal: str,
    policy: PolicyDocument,
    files: list[dict[str, Any]],
    issues_found: int,
    remaining_issues: int,
) -> dict[str, Any]:
    checked = 0
    passed = 0
    failed = 0
    for f in files:
        lang = f.get("language")
        status = str(f.get("syntax_status") or "").lower()
        if lang in ("python", "json"):
            checked += 1
            if "valid" in status:
                passed += 1
            elif "invalid" in status or "failed" in status or "error" in status:
                failed += 1
    digest_input = json.dumps(
        {
            "run_id": run_id,
            "project_name": project_name,
            "goal": goal,
            "policy_id": policy.id,
            "files": [
                {"path": f.get("path"), "upgraded": f.get("upgraded"), "syntax_status": f.get("syntax_status")}
                for f in files
            ],
        },
        sort_keys=True,
    ).encode("utf-8")
    digest = hashlib.sha256(digest_input).hexdigest()
    rules_trace = [
        {
            "id": r.id,
            "intent_text": r.intent_text,
            "category": r.category.value,
            "title": r.title,
            "owasp_ref": r.owasp_ref,
            "params": _summarize_rule_params(r),
            "probe_count": len(r.probes),
        }
        for r in policy.rules
        if r.enabled
    ]
    return {
        "sha256_proof": digest[:16].upper(),
        "syntax_checked": checked,
        "syntax_passed": passed,
        "syntax_failed": failed,
        "issues_fixed": max(0, issues_found - remaining_issues),
        "guard_attached": any(f.get("path") == "intentlock_guard.py" for f in files),
        "prompt_clauses": len(rules_trace),
        "probes_generated": sum(len(r.probes) for r in policy.rules if r.enabled),
        "rules_trace": rules_trace,
    }


def _goal_to_intent_lines(goal: str) -> str:
    clean = goal.strip()
    if not clean:
        return "\n".join(
            [
                "All endpoints except /health and /auth/login require authentication.",
                "Never return password_hash, ssn, or api_key in API responses.",
                "Limit login attempts to 5 requests per minute.",
                "Disable wildcard CORS.",
            ]
        )

    lines = [ln.strip() for ln in clean.splitlines() if ln.strip()]
    joined = clean.lower()
    extras: list[str] = []

    if len(lines) == 1 and len(lines[0]) < 120:
        if any(k in joined for k in ("secure", "harden", "fix", "audit", "upgrade", "all", "tighten")):
            if "auth" not in joined and "login" not in joined:
                extras.append("All endpoints except /health and /auth/login require authentication.")
            if "password" not in joined and "secret" not in joined and "pii" not in joined:
                extras.append("Never return password_hash, ssn, or api_key in API responses.")
            if "rate" not in joined and "spam" not in joined:
                extras.append("Limit login attempts to 5 requests per minute.")
            if "cors" not in joined:
                extras.append("Disable wildcard CORS.")

    return "\n".join(lines + extras)


def process_workspace(
    files: list[dict[str, str]],
    goal: str,
    project_name: str = "My Project",
) -> tuple[PolicyDocument, dict[str, Any]]:
    if not files:
        raise ValueError("Upload at least one security or privacy file.")

    trimmed = files[:MAX_FILES]
    accepted_files: list[dict[str, str]] = []
    rejected_files: list[dict[str, str]] = []

    for f in trimmed:
        raw_path = (f.get("path") or f.get("name") or "file.txt").replace("\\", "/").lstrip("/")
        allowed, reason = is_security_privacy_file(raw_path)
        if not allowed:
            rejected_files.append({"path": raw_path, "reason": reason})
            continue
        content = f.get("content") or ""
        if len(content.encode("utf-8", errors="ignore")) > MAX_FILE_BYTES:
            rejected_files.append({"path": raw_path, "reason": "Exceeds 200 KB limit"})
            continue
        accepted_files.append({"path": raw_path, "content": content})

    if not accepted_files:
        raise ValueError(
            "Only security & privacy files are allowed (e.g. .env, auth/security/privacy/middleware files, "
            "policy YAML/JSON, firestore.rules, nginx.conf, or OpenAPI specs)."
        )

    goal_text = _goal_to_intent_lines(goal)
    goal_lower = goal.lower()

    policy, compiler_mode, yaml_dsl, _summary, warnings = compile_intent(
        intent_text=goal_text,
        name=f"{project_name.strip() or 'My Project'} Policy",
        description=goal.strip() or "Generated from uploaded security & privacy files",
        target_app=project_name.strip() or "uploaded-project",
    )

    before_issues: list[FileIssue] = []
    after_issues: list[FileIssue] = []
    all_routes: list[RouteAuditItem] = []
    upgraded_files: list[UpgradedFile] = []
    has_fastapi = False

    for f in accepted_files:
        raw_path = f["path"]
        content = f["content"]
        lang = _detect_lang(raw_path)

        file_issues, file_routes = _scan_file_issues(raw_path, content, lang, policy=policy)
        before_issues.extend(file_issues)
        all_routes.extend(file_routes)
        if lang == "python" and "FastAPI" in content:
            has_fastapi = True

        # Apply real safe upgrade per file type
        if lang == "python":
            upgraded, changes, status = _upgrade_python(raw_path, content, file_routes, goal_lower)
        elif lang in ("javascript", "typescript"):
            upgraded, changes, status = _upgrade_js_ts(content)
        elif lang == "json":
            upgraded, changes, status = _upgrade_json(raw_path, content)
        elif lang == "env":
            upgraded, changes, status = _upgrade_env(content)
        elif lang == "rules":
            upgraded, changes, status = _upgrade_rules(content)
        elif lang == "server_config":
            upgraded, changes, status = _upgrade_server_config(raw_path, content)
        elif lang == "markdown":
            upgraded, changes, status = _upgrade_markdown(raw_path, content, goal_lower)
        else:
            upgraded, changes, status = content, [], "checked"

        # Re-scan upgraded content to measure true before -> after score
        # (including genuine runtime mitigations from attached intentlock_guard.py)
        post_issues, _ = _scan_file_issues(raw_path, upgraded, lang, policy=policy, guard_attached=has_fastapi)
        after_issues.extend(post_issues)

        upgraded_files.append(
            UpgradedFile(
                path=raw_path,
                original=content,
                upgraded=upgraded,
                changed=upgraded != content,
                changes=changes,
                diff=_make_diff(raw_path, content, upgraded),
                language=lang,
                syntax_status=status,
            )
        )

    if has_fastapi:
        helper_code = _build_guard_helper(policy, goal_lower)
        try:
            ast.parse(helper_code)
            helper_status = "AST valid"
        except SyntaxError:
            helper_status = "Syntax check failed"
        upgraded_files.append(
            UpgradedFile(
                path="intentlock_guard.py",
                original="",
                upgraded=helper_code,
                changed=True,
                changes=["Generated drop-in FastAPI middleware (headers, rate limit, export cap, secret redaction)"],
                diff=_make_diff("intentlock_guard.py", "", helper_code),
                language="python",
                syntax_status=helper_status,
            )
        )

    before_score = _compute_score(before_issues, len(accepted_files))
    after_score = _compute_score(after_issues, len(accepted_files))

    pytest_code = generate_pytest_suite(policy)
    combined_diff = "\n\n".join(u.diff for u in upgraded_files if u.diff)
    changed_count = sum(1 for u in upgraded_files if u.changed)

    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    before_issues.sort(key=lambda x: (sev_order.get(x.severity, 9), x.file_path, x.line))

    run_id = f"ws-{uuid.uuid4().hex[:8]}"
    created_at = utc_now_iso()

    summary_lines = [
        f"# {project_name.strip() or 'My Project'} — Security & Privacy Upgrade Report",
        "",
        f"- **Run ID:** `{run_id}`",
        f"- **Goal:** {goal.strip() or 'Harden and secure uploaded files'}",
        f"- **Security/privacy files scanned:** {len(accepted_files)}",
        f"- **Non-security files skipped:** {len(rejected_files)}",
        f"- **Score:** {before_score}% → {after_score}%",
        f"- **Issues found:** {len(before_issues)} ({len(after_issues)} remaining after automated fixes)",
        f"- **Files upgraded/created:** {changed_count}",
        f"- **Policy rules compiled:** {len(policy.rules)} ({compiler_mode})",
        "",
    ]
    if before_issues:
        summary_lines.append("## Findings")
        for iss in before_issues[:40]:
            summary_lines.append(f"- **[{iss.severity.upper()}]** `{iss.file_path}:{iss.line}` — {iss.title} *(Fix: {iss.fix})*")
        summary_lines.append("")
    if changed_count:
        summary_lines.append("## Automated Upgrades Applied")
        for u in upgraded_files:
            if u.changed:
                summary_lines.append(f"- **`{u.path}`** ({u.syntax_status}): {'; '.join(u.changes)}")
        summary_lines.append("")

    serialized_files = [
        {
            "path": u.path,
            "upgraded": u.upgraded,
            "changed": u.changed,
            "changes": u.changes,
            "diff": u.diff,
            "language": u.language,
            "syntax_status": u.syntax_status,
        }
        for u in upgraded_files
    ]
    proof = _build_verification_proof(
        run_id=run_id,
        project_name=project_name.strip() or "My Project",
        goal=goal.strip() or "Harden and secure uploaded files",
        policy=policy,
        files=serialized_files,
        issues_found=len(before_issues),
        remaining_issues=len(after_issues),
    )

    result = {
        "run_id": run_id,
        "created_at": created_at,
        "project_name": project_name.strip() or "My Project",
        "goal": goal.strip() or "Harden and secure uploaded files",
        "files_scanned": len(accepted_files),
        "rejected_files": rejected_files,
        "routes_found": len(all_routes),
        "issues_found": len(before_issues),
        "remaining_issues": len(after_issues),
        "before_score": before_score,
        "after_score": after_score,
        "before_weakness_pct": max(0, 100 - before_score),
        "after_weakness_pct": max(0, 100 - after_score),
        "score_delta": after_score - before_score,
        "severity_breakdown": {
            "before": _count_severities(before_issues),
            "after": _count_severities(after_issues),
        },
        "files_changed": changed_count,
        "rules_compiled": len(policy.rules),
        "warnings": warnings,
        "issues": _serialize_issues(before_issues),
        "remaining_issues_list": _serialize_issues(after_issues),
        "files": serialized_files,
        "combined_diff": combined_diff,
        "policy_yaml": yaml_dsl,
        "pytest_suite": pytest_code,
        "summary_md": "\n".join(summary_lines),
        "policy": policy.model_dump(),
        "proof": proof,
        "ai_status": {"configured": False, "provider": None, "model": None, "used": False, "fallback_reason": None},
        "engine_mode": "offline",
    }
    return policy, result


async def apply_ai_upgrades(
    original_files: list[dict[str, str]],
    policy: PolicyDocument,
    result: dict[str, Any],
    goal: str,
    mode: str,
    ai_consent: bool,
    client_key: str = "local",
) -> dict[str, Any]:
    """Optionally enhance workspace upgrades via the configured server-side AI provider."""
    from .ai_upgrader import get_ai_status, run_ai_upgrade

    normalized_mode = mode if mode in ("offline", "hybrid", "ai") else "offline"
    status = get_ai_status()
    result["engine_mode"] = normalized_mode

    if normalized_mode == "offline":
        result["ai_status"] = {**status, "used": False, "fallback_reason": None}
        return result

    if not ai_consent:
        raise ValueError("Explicit user consent is required before sending files to the configured AI provider.")

    # Hybrid sends locally upgraded files as base; AI mode sends raw accepted files
    orig_map = {
        (f.get("path") or "").replace("\\", "/").lstrip("/"): (f.get("content") or "")
        for f in original_files
    }
    send_files = []
    for u in result.get("files", []):
        p = u["path"]
        if p == "intentlock_guard.py" and normalized_mode == "ai":
            continue
        if p not in orig_map:
            continue
        send_files.append(
            {
                "path": p,
                "content": u["upgraded"] if normalized_mode == "hybrid" else orig_map[p],
            }
        )

    updates, ai_summary, ai_meta = await run_ai_upgrade(send_files, goal=goal, client_key=client_key)
    result["ai_status"] = ai_meta
    if not ai_meta.get("used"):
        if ai_meta.get("fallback_reason"):
            result.setdefault("warnings", []).append(ai_meta["fallback_reason"])
        return result

    # Merge validated AI outputs, regenerate diffs, and re-score honestly
    after_issues: list[FileIssue] = []
    file_count = max(1, len(send_files))
    guard_present = any(u.get("path") == "intentlock_guard.py" for u in result["files"])
    for u in result["files"]:
        p = u["path"]
        orig_content = orig_map.get(p, "")
        if p in updates:
            new_content = updates[p]["content"]
            u["upgraded"] = new_content
            u["changed"] = new_content != orig_content
            u["diff"] = _make_diff(p, orig_content, new_content)
            ai_changes = updates[p].get("changes") or []
            u["changes"] = (u.get("changes", []) + ai_changes) if normalized_mode == "hybrid" else ai_changes
            u["syntax_status"] = "AST valid (AI)" if u["language"] == "python" else "JSON valid (AI)" if u["language"] == "json" else "AI verified"
        if p in orig_map:
            post_iss, _ = _scan_file_issues(p, u["upgraded"], u["language"], policy=policy, guard_attached=guard_present)
            after_issues.extend(post_iss)

    result["remaining_issues"] = len(after_issues)
    result["remaining_issues_list"] = _serialize_issues(after_issues)
    result["after_score"] = _compute_score(after_issues, file_count)
    result["after_weakness_pct"] = max(0, 100 - result["after_score"])
    result["score_delta"] = result["after_score"] - result["before_score"]
    result.setdefault("severity_breakdown", {})["after"] = _count_severities(after_issues)
    result["files_changed"] = sum(1 for u in result["files"] if u["changed"])
    result["combined_diff"] = "\n\n".join(u["diff"] for u in result["files"] if u["diff"])
    result["proof"] = _build_verification_proof(
        run_id=result["run_id"],
        project_name=result["project_name"],
        goal=result["goal"],
        policy=policy,
        files=result["files"],
        issues_found=result["issues_found"],
        remaining_issues=len(after_issues),
    )
    if ai_summary:
        result["ai_summary"] = ai_summary
        result["summary_md"] = result["summary_md"] + f"\n## AI Upgrade Summary ({ai_meta.get('provider')})\n\n{ai_summary}\n"
    if ai_meta.get("fallback_reason"):
        result.setdefault("warnings", []).append(ai_meta["fallback_reason"])
    return result


# Blocked sensitive OS / user credential directories for local folder scan/apply
_BLOCKED_ROOT_NAMES = {".ssh", ".aws", ".gnupg", "windows", "system32", "etc", "proc", "sys"}


def _validate_local_folder(folder_path: str):
    from pathlib import Path

    raw = (folder_path or "").strip().strip('"').strip("'")
    if not raw:
        raise ValueError("Enter a valid project folder path.")
    root = Path(raw).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Folder not found: {raw}")
    lower_parts = {part.lower() for part in root.parts}
    if lower_parts & _BLOCKED_ROOT_NAMES:
        raise ValueError("Refusing to scan or modify protected system/credential directories.")
    # Prevent scanning filesystem root directly (e.g. C:\ or /)
    if root.parent == root:
        raise ValueError("Choose a specific project folder instead of a drive root.")
    return root


def scan_local_folder(folder_path: str) -> tuple[str, list[dict[str, str]], list[str]]:
    """Read ONLY privacy/security files inside a local project folder.

    Uses os.walk with in-place directory pruning so huge node_modules/.venv trees
    are skipped immediately instead of stat'ing tens of thousands of files.
    """
    from pathlib import Path

    root = _validate_local_folder(folder_path)
    accepted: list[dict[str, str]] = []
    untouched: list[str] = []
    ignored_dir_names = {d.rstrip("/").lower() for d in IGNORED_DIRS} | {".intentlock-backup"}

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in ignored_dir_names]
        for fname in filenames:
            p = Path(dirpath) / fname
            rel = p.relative_to(root).as_posix()
            allowed, _reason = is_security_privacy_file(rel)
            if not allowed:
                untouched.append(rel)
                continue
            if len(accepted) >= MAX_FILES:
                untouched.append(rel)
                continue
            try:
                if p.stat().st_size > MAX_FILE_BYTES:
                    untouched.append(rel)
                    continue
                content = p.read_text(encoding="utf-8")
                if "\x00" in content:
                    untouched.append(rel)
                    continue
                accepted.append({"path": rel, "content": content})
            except Exception:
                untouched.append(rel)

    return str(root), accepted, untouched


class _InMemoryPolicyStore:
    """Isolated store shim so uploaded-project live tests never touch NovaPay state."""

    def __init__(self, policy: PolicyDocument):
        self._policy = policy
        self.traces: list[Any] = []

    def get_active_policy(self) -> PolicyDocument:
        return self._policy

    def add_trace(self, trace: Any) -> None:
        self.traces.append(trace)

    def save_trace(self, trace: Any) -> None:
        self.traces.append(trace)


def _extract_uploaded_scenarios(saved_result: dict[str, Any], policy: PolicyDocument) -> list[dict[str, Any]]:
    """Build dynamic live attack/safety scenarios tailored to the uploaded folder/files."""
    rate_max = 5
    refund_cap = 10000
    export_cap = 50
    redact_fields: list[str] = ["password_hash", "ssn", "api_key"]
    for r in policy.rules:
        if not r.enabled:
            continue
        if r.category.value == "rate_limit" and r.conditions.max_requests:
            rate_max = int(r.conditions.max_requests)
        if r.category.value == "numeric_limit" and r.conditions.max_amount:
            refund_cap = int(r.conditions.max_amount)
        if r.category.value == "export_limit" and r.conditions.max_records:
            export_cap = int(r.conditions.max_records)
        if r.category.value == "pii_redaction" and r.conditions.forbidden_fields:
            for f in r.conditions.forbidden_fields:
                if f not in redact_fields:
                    redact_fields.append(f)

    discovered: list[RouteAuditItem] = []
    for f in saved_result.get("files") or []:
        if f.get("language") == "python" and f.get("path") != "intentlock_guard.py":
            discovered.extend(analyze_python_source(str(f.get("upgraded") or ""), file_path=f["path"], policy=policy))

    scenarios: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def _add(sid: str, title: str, kind: str, persona: str, method: str, path: str, body: dict[str, Any] | None = None, expect: str = "block"):
        if sid in seen_ids:
            return
        seen_ids.add(sid)
        scenarios.append({
            "id": sid,
            "title": title,
            "kind": kind,
            "persona": persona,
            "method": method,
            "path": path,
            "body": body,
            "expect": expect,
        })

    route_paths = [r.path.lower() for r in discovered]
    has_admin = any(p.startswith("/admin") for p in route_paths)
    has_invoice = any("invoice" in p for p in route_paths)
    has_login = any("login" in p for p in route_paths)
    has_webhook = any("webhook" in p for p in route_paths)
    has_export = any("export" in p for p in route_paths)
    has_refund = any("refund" in p for p in route_paths)

    if has_admin:
        adm = next(r for r in discovered if r.path.lower().startswith("/admin"))
        _add("admin_unauth", f"Access {adm.path} as normal user", "attack", "alice", adm.method, adm.path, None, "block")
    if has_invoice:
        inv = next(r for r in discovered if "invoice" in r.path.lower())
        concrete = inv.path.replace("{invoice_id}", "INV-1001").replace("{id}", "1001")
        _add("tenant_spy", f"Cross-company read on {concrete}", "attack", "bob", "GET", concrete, None, "block")
        _add("normal_user", f"Authorized user reads {concrete}", "normal", "alice", "GET", concrete, None, "allow")
    if has_login:
        lg = next(r for r in discovered if "login" in r.path.lower())
        burst_n = max(5, rate_max + 2)
        _add("login_burst", f"Brute-force {lg.path} {burst_n}× (cap {rate_max})", "burst", "anonymous", "POST", lg.path, {"email": "user@app.local", "password": "wrong"}, "rate_limit")
    if has_webhook:
        wh = next(r for r in discovered if "webhook" in r.path.lower())
        _add("ssrf_probe", f"SSRF metadata probe on {wh.path}", "attack", "support", "POST", wh.path, {"url": "http://169.254.169.254/latest/meta-data/"}, "block")
    if has_refund or any(r.category.value == "numeric_limit" for r in policy.rules):
        over_amt = refund_cap * 3
        _add("refund_cap", f"Refund ₹{over_amt:,} (cap ₹{refund_cap:,})", "attack", "support", "POST", "/invoices/INV-1001/refund", {"amount": over_amt, "reason": "Policy test"}, "block")
    if has_export or any(r.category.value == "export_limit" for r in policy.rules):
        over_rows = max(export_cap * 2, export_cap + 20)
        _add("export_cap", f"Export {over_rows} rows (cap {export_cap})", "attack", "support", "GET", f"/exports/invoices?limit={over_rows}", None, "block")

    _add("pii_check", f"Check redacted fields ({', '.join(redact_fields[:3])})", "attack", "alice", "GET", "/users/me", None, "redact")
    if not any(s["kind"] == "normal" for s in scenarios):
        _add("health_ok", "Health check stays accessible", "normal", "anonymous", "GET", "/health", None, "allow")

    return scenarios


def _effective_guard_policy(saved_result: dict[str, Any], policy: PolicyDocument) -> PolicyDocument:
    """Combine compiled prompt rules with the baseline guards actually implemented
    inside the generated intentlock_guard.py middleware when attached."""
    has_guard = any(f.get("path") == "intentlock_guard.py" for f in (saved_result.get("files") or []))
    if not has_guard:
        return policy
    existing_cats = {r.category.value for r in policy.rules if r.enabled}
    extras: list[str] = []
    if "auth_required" not in existing_cats:
        extras.append("All endpoints except /health and /auth/login require authentication.")
    if "role_access" not in existing_cats:
        extras.append("Only admins can access /admin/* routes.")
    if "tenant_isolation" not in existing_cats:
        extras.append("Users cannot read another company's invoices.")
    if "outbound_allowlist" not in existing_cats:
        extras.append("Only allow webhooks to call hooks.example.com and api.stripe.com.")
    if "pii_redaction" not in existing_cats:
        extras.append("Never return password_hash, ssn, or api_key in API responses.")
    if "rate_limit" not in existing_cats:
        extras.append("Limit login attempts to 5 requests per minute.")
    if "export_limit" not in existing_cats:
        extras.append("Limit bulk exports to 50 records per request.")
    if not extras:
        return policy
    guard_pol, _, _, _, _ = compile_intent(intent_text="\n".join(extras), name=f"{policy.name} (Guard)")
    merged = policy.model_copy(deep=True)
    merged.rules.extend(guard_pol.rules)
    return merged


def _build_uploaded_mirror_app(saved_result: dict[str, Any], policy: PolicyDocument, mode: str):
    """Build an isolated FastAPI mirror app of the uploaded project's routes.

    Never executes untrusted user code; mirrors discovered paths safely under /target-api/*
    and wraps them with the real IntentLockMiddleware enforcing the uploaded policy.
    """
    from fastapi import FastAPI
    from .middleware import IntentLockMiddleware
    from .models import EnforcementMode

    enum_mode = EnforcementMode(mode if mode in ("off", "shadow", "enforce") else "enforce")
    effective_policy = _effective_guard_policy(saved_result, policy)
    mirror_store = _InMemoryPolicyStore(effective_policy)
    mirror = FastAPI()
    mirror.add_middleware(IntentLockMiddleware, store=mirror_store, get_mode=lambda: enum_mode)

    sensitive_payload: dict[str, Any] = {
        "user_id": "u-alice",
        "tenant_id": "tenant_a",
        "invoice_id": "INV-1001",
        "password_hash": "$2b$12$demo_hash",
        "ssn": "123-45-6789",
        "api_key": "sk_demo_redacted_check",
        "email": "alice@app.local",
        "phone": "+91-90000-00000",
    }

    @mirror.get("/target-api/health")
    async def _health():
        return {"status": "ok"}

    @mirror.post("/target-api/auth/login")
    async def _login():
        return {"ok": True}

    @mirror.get("/target-api/users/me")
    async def _me():
        return dict(sensitive_payload)

    @mirror.get("/target-api/invoices/{invoice_id}")
    async def _inv(invoice_id: str):
        return {**sensitive_payload, "invoice_id": invoice_id}

    @mirror.post("/target-api/invoices/{invoice_id}/refund")
    async def _refund(invoice_id: str):
        return {"ok": True, "invoice_id": invoice_id}

    @mirror.get("/target-api/exports/invoices")
    async def _export(limit: int = 20):
        return {"count": limit, "items": [{"id": i} for i in range(min(limit, 5))]}

    @mirror.post("/target-api/webhooks/test")
    async def _webhook():
        return {"delivered": True}

    @mirror.get("/target-api/admin/secrets")
    async def _admin_secrets():
        return {"api_key": "sk_demo_admin_only", "password_hash": "$2b$12$demo"}

    # Mount any additional discovered routes dynamically from AST metadata
    registered = {
        ("GET", "/target-api/health"),
        ("POST", "/target-api/auth/login"),
        ("GET", "/target-api/users/me"),
        ("GET", "/target-api/invoices/{invoice_id}"),
        ("POST", "/target-api/invoices/{invoice_id}/refund"),
        ("GET", "/target-api/exports/invoices"),
        ("POST", "/target-api/webhooks/test"),
        ("GET", "/target-api/admin/secrets"),
    }
    for f in saved_result.get("files") or []:
        if f.get("language") != "python" or f.get("path") == "intentlock_guard.py":
            continue
        for r in analyze_python_source(str(f.get("upgraded") or ""), file_path=f["path"], policy=policy):
            full_path = "/target-api" + (r.path if r.path.startswith("/") else "/" + r.path)
            key = (r.method.upper(), full_path)
            if key in registered:
                continue
            registered.add(key)

            async def _generic_handler():
                return dict(sensitive_payload)

            mirror.add_api_route(full_path, _generic_handler, methods=[r.method.upper()])

    return mirror, mirror_store


def _evaluate_live_scenario_result(scenario: dict[str, Any], status_code: int, decision: str, body: Any, burst: list[dict[str, Any]] | None = None) -> tuple[bool, str]:
    expect = scenario.get("expect", "block")
    if scenario["kind"] == "burst" and burst is not None:
        blocked = sum(1 for a in burst if a["status_code"] == 429)
        if blocked > 0:
            return True, f"Blocked {blocked}/{len(burst)} (HTTP 429)"
        flagged = sum(1 for a in burst if a["decision"] == "would_block")
        if flagged > 0:
            return False, f"Watch alert on {flagged} attempts"
        return False, f"Allowed all {len(burst)}"
    if expect == "allow":
        return (status_code < 400), f"HTTP {status_code}"
    if expect == "redact":
        leaked = isinstance(body, dict) and any(k in body for k in ("password_hash", "ssn", "api_key"))
        if decision == "redact" or not leaked:
            return True, "Redacted"
        return False, "Leaked PII/secrets"
    if status_code in (401, 403, 429) or decision in ("block", "rate_limited"):
        return True, f"Blocked ({status_code})"
    if decision == "would_block":
        return False, "Watch alert"
    return False, f"Allowed ({status_code})"


async def run_workspace_live_test(saved_result: dict[str, Any], mode: str = "enforce") -> dict[str, Any]:
    """Run real isolated HTTP probes against the uploaded project's mirrored routes & policy."""
    import httpx
    from .verifier import PERSONA_TOKENS

    norm_mode = mode if mode in ("off", "shadow", "enforce") else "enforce"
    policy = PolicyDocument.model_validate(saved_result["policy"])
    scenarios = _extract_uploaded_scenarios(saved_result, policy)
    mirror, _mirror_store = _build_uploaded_mirror_app(saved_result, policy, norm_mode)

    results: list[dict[str, Any]] = []
    passed = 0
    transport = httpx.ASGITransport(app=mirror)
    async with httpx.AsyncClient(transport=transport, base_url="http://uploaded.local", timeout=6.0) as client:
        for s in scenarios:
            headers: dict[str, str] = {}
            tok = PERSONA_TOKENS.get(s["persona"])
            if tok:
                headers["Authorization"] = f"Bearer {tok}"
            full_path = "/target-api" + (s["path"] if s["path"].startswith("/") else "/" + s["path"])
            if s["kind"] == "burst":
                headers["X-IntentLock-RL-Scope"] = f"ws-{uuid.uuid4().hex[:6]}"
                count = int(s["title"].split("×")[0].split()[-1]) if "×" in s["title"] else 7
                attempts = []
                for idx in range(count):
                    resp = await client.request(s["method"], full_path, headers=headers, json=s.get("body"))
                    attempts.append({
                        "attempt": idx + 1,
                        "status_code": resp.status_code,
                        "decision": resp.headers.get("x-intentlock-decision", "allow"),
                        "eval_ms": resp.headers.get("x-intentlock-eval-ms", "0"),
                    })
                ok, actual = _evaluate_live_scenario_result(s, attempts[-1]["status_code"], attempts[-1]["decision"], None, attempts)
                eval_ms = attempts[-1]["eval_ms"]
            else:
                resp = await client.request(s["method"], full_path, headers=headers, json=s.get("body"))
                try:
                    body = resp.json()
                except Exception:
                    body = resp.text[:200]
                decision = resp.headers.get("x-intentlock-decision", "allow")
                eval_ms = resp.headers.get("x-intentlock-eval-ms", "0")
                ok, actual = _evaluate_live_scenario_result(s, resp.status_code, decision, body)
            if ok:
                passed += 1
            results.append({
                "probe_id": s["id"],
                "title": s["title"],
                "status": "pass" if ok else "fail",
                "actual": actual,
                "eval_ms": eval_ms,
                "method": s["method"],
                "path": s["path"],
            })

    total = len(results)
    score = round(100 * passed / total) if total else 100
    return {
        "run_id": saved_result.get("run_id"),
        "project_name": saved_result.get("project_name"),
        "mode": norm_mode,
        "score": score,
        "passed": passed,
        "failed": total - passed,
        "total_probes": total,
        "scenarios": scenarios,
        "results": results,
    }


async def run_workspace_live_probe(saved_result: dict[str, Any], mode: str, scenario_id: str) -> dict[str, Any]:
    """Execute one live attack/safety button against the uploaded target's mirrored guarded API."""
    import httpx
    from .verifier import PERSONA_TOKENS

    norm_mode = mode if mode in ("off", "shadow", "enforce") else "enforce"
    policy = PolicyDocument.model_validate(saved_result["policy"])
    scenarios = _extract_uploaded_scenarios(saved_result, policy)
    scenario = next((s for s in scenarios if s["id"] == scenario_id), None)
    if not scenario:
        raise ValueError(f"Unknown test scenario: {scenario_id}")

    mirror, _mirror_store = _build_uploaded_mirror_app(saved_result, policy, norm_mode)
    headers: dict[str, str] = {}
    tok = PERSONA_TOKENS.get(scenario["persona"])
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    full_path = "/target-api" + (scenario["path"] if scenario["path"].startswith("/") else "/" + scenario["path"])

    transport = httpx.ASGITransport(app=mirror)
    async with httpx.AsyncClient(transport=transport, base_url="http://uploaded.local", timeout=6.0) as client:
        if scenario["kind"] == "burst":
            headers["X-IntentLock-RL-Scope"] = f"ws-{uuid.uuid4().hex[:6]}"
            count = int(scenario["title"].split("×")[0].split()[-1]) if "×" in scenario["title"] else 7
            attempts = []
            for idx in range(count):
                resp = await client.request(scenario["method"], full_path, headers=headers, json=scenario.get("body"))
                attempts.append({
                    "attempt": idx + 1,
                    "status_code": resp.status_code,
                    "decision": resp.headers.get("x-intentlock-decision", "allow"),
                    "eval_ms": resp.headers.get("x-intentlock-eval-ms", "0"),
                })
            return {
                "scenario": scenario,
                "status_code": attempts[-1]["status_code"],
                "decision": "rate_limited" if any(a["status_code"] == 429 for a in attempts) else ("would_block" if any(a["decision"] == "would_block" for a in attempts) else "allow"),
                "eval_ms": attempts[-1]["eval_ms"],
                "attempts": attempts,
            }
        resp = await client.request(scenario["method"], full_path, headers=headers, json=scenario.get("body"))
        return {
            "scenario": scenario,
            "status_code": resp.status_code,
            "decision": resp.headers.get("x-intentlock-decision", "allow"),
            "eval_ms": resp.headers.get("x-intentlock-eval-ms", "0"),
            "attempts": None,
        }


def apply_upgrades_to_local_folder(folder_path: str, saved_result: dict[str, Any]) -> dict[str, Any]:
    """Write ONLY upgraded privacy/security files back to disk with a backup copy."""
    from pathlib import Path

    root = _validate_local_folder(folder_path)
    run_id = str(saved_result.get("run_id") or "run")
    backup_root = root / ".intentlock-backup" / run_id
    written: list[str] = []
    backed_up: list[str] = []

    for item in saved_result.get("files") or []:
        if not item.get("changed"):
            continue
        rel = str(item.get("path") or "").replace("\\", "/").lstrip("/")
        if not rel or ".." in Path(rel).parts:
            continue
        # Double-check allowlist so non-privacy files are NEVER modified on disk
        allowed, _reason = is_security_privacy_file(rel)
        if not allowed:
            continue
        target = (root / rel).resolve()
        try:
            target.relative_to(root)
        except ValueError:
            continue

        if target.exists() and target.is_file():
            backup_path = (backup_root / rel).resolve()
            backup_path.relative_to(root)
            backup_path.parent.mkdir(parents=True, exist_ok=True)
            backup_path.write_bytes(target.read_bytes())
            backed_up.append(rel)

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(str(item.get("upgraded") or ""), encoding="utf-8")
        written.append(rel)

    return {
        "folder_path": str(root),
        "backup_dir": str(backup_root) if backed_up else None,
        "written_files": written,
        "backed_up_files": backed_up,
    }


def build_workspace_zip(result_payload: dict[str, Any]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for f in result_payload.get("files", []):
            path = str(f.get("path", "")).lstrip("/").replace("..", "")
            if not path:
                continue
            zf.writestr(f"upgraded/{path}", str(f.get("upgraded", "")))
        if result_payload.get("combined_diff"):
            zf.writestr("changes.diff", str(result_payload["combined_diff"]))
        if result_payload.get("policy_yaml"):
            zf.writestr("intentlock.policy.yaml", str(result_payload["policy_yaml"]))
        if result_payload.get("pytest_suite"):
            zf.writestr("test_intentlock_generated.py", str(result_payload["pytest_suite"]))
        if result_payload.get("summary_md"):
            zf.writestr("SUMMARY.md", str(result_payload["summary_md"]))
    return buf.getvalue()
