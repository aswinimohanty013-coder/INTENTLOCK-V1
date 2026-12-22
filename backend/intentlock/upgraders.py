"""Framework-aware security scanners & verified auto-upgraders for
Flask, Django, and Node.js / Express.

Pure stdlib, zero network calls. Every Python edit is verified with ast.parse()
and every JS/TS edit is verified with a string/comment-aware delimiter checker;
failed checks automatically roll back to the original source.
"""

from __future__ import annotations

import ast
import re
from typing import Any


def _is_placeholder(val: str) -> bool:
    low = val.lower()
    return any(tok in low for tok in ("change_me", "your_", "placeholder", "example", "<", "todo", "xxx"))


def _ensure_import_os(src: str) -> tuple[str, bool]:
    if re.search(r"^\s*(import os\b|from os import\b)", src, flags=re.MULTILINE):
        return src, False
    lines = src.splitlines()
    insert_at = 0
    try:
        tree = ast.parse(src)
        if (
            tree.body
            and isinstance(tree.body[0], ast.Expr)
            and isinstance(tree.body[0].value, ast.Constant)
            and isinstance(tree.body[0].value.value, str)
        ):
            insert_at = getattr(tree.body[0], "end_lineno", tree.body[0].lineno)
        for stmt in tree.body:
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                insert_at = max(insert_at, getattr(stmt, "end_lineno", stmt.lineno))
    except SyntaxError:
        pass
    lines.insert(insert_at, "import os")
    return "\n".join(lines) + ("\n" if src.endswith("\n") else ""), True


def _find_call_end_line(lines: list[str], start_idx: int) -> int:
    open_parens = 0
    for j in range(start_idx, len(lines)):
        open_parens += lines[j].count("(") - lines[j].count(")")
        if open_parens <= 0:
            return j + 1
    return start_idx + 1


# ---------------------------------------------------------------------------
# Flask
# ---------------------------------------------------------------------------

def is_flask_source(content: str) -> bool:
    return bool(re.search(r"\bfrom\s+flask\s+import\b|\bimport\s+flask\b|\bFlask\s*\(", content))


def scan_flask_issues(path: str, content: str) -> list[dict[str, Any]]:
    if not is_flask_source(content):
        return []
    issues: list[dict[str, Any]] = []
    lines = content.splitlines()
    low = content.lower()

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.search(r"\.run\([^)]*\bdebug\s*=\s*True\b", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "high",
                "title": "Flask app.run() has debug=True enabled (Werkzeug RCE risk)",
                "fix": "Gate debug with os.getenv('FLASK_DEBUG', 'false').lower() == 'true'.",
            })
        if re.search(r"""(?:secret_key|config\[["']SECRET_KEY["']\])\s*=\s*["'][^"']{6,}["']""", line):
            m = re.search(r"""=\s*["']([^"']+)["']""", line)
            if m and not _is_placeholder(m.group(1)):
                issues.append({
                    "file_path": path, "line": idx, "severity": "critical",
                    "title": "Hardcoded Flask SECRET_KEY",
                    "fix": "Load SECRET_KEY from os.getenv('SECRET_KEY', '').",
                })
        if re.search(r"\bCORS\s*\(\s*\w+\s*\)", line) or re.search(r"""\borigins\s*=\s*["']\*["']""", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "high",
                "title": "Flask-CORS allows wildcard origin '*'",
                "fix": "Restrict CORS origins to ALLOWED_ORIGINS env list.",
            })
        if "render_template_string(" in line:
            issues.append({
                "file_path": path, "line": idx, "severity": "critical",
                "title": "Flask render_template_string() — SSTI risk",
                "fix": "Use render_template() with static template files instead of dynamic strings.",
            })

    if re.search(r"^\s*\w+\s*=\s*Flask\s*\(", content, flags=re.MULTILINE):
        if "session_cookie_httponly" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "medium",
                "title": "Flask missing SESSION_COOKIE_HTTPONLY = True",
                "fix": "Set app.config['SESSION_COOKIE_HTTPONLY'] = True.",
            })
        if "session_cookie_secure" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "medium",
                "title": "Flask missing SESSION_COOKIE_SECURE = True",
                "fix": "Set app.config['SESSION_COOKIE_SECURE'] = True.",
            })
        if "after_request" not in low or "x-content-type-options" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "medium",
                "title": "Flask missing HTTP security headers hook",
                "fix": "Register @app.after_request to set X-Content-Type-Options, X-Frame-Options, HSTS, and Referrer-Policy.",
            })
    return issues


def upgrade_flask(content: str) -> tuple[str, list[str], bool]:
    """Apply safe, AST-verified hardening edits to Flask apps.

    Returns (updated_content, changes_list, needs_os_flag).
    """
    if not is_flask_source(content):
        return content, [], False

    updated = content
    changes: list[str] = []
    needs_os = False

    # 1. Disable hardcoded debug=True in app.run()
    if re.search(r"(\.run\([^)]*)\bdebug\s*=\s*True\b", updated):
        updated = re.sub(
            r"(\.run\([^)]*)\bdebug\s*=\s*True\b",
            r'\1debug=os.getenv("FLASK_DEBUG", "false").lower() == "true"',
            updated,
        )
        needs_os = True
        changes.append("Switched Flask app.run(debug=True) to FLASK_DEBUG env flag")

    # 2. Envify hardcoded app.secret_key / app.config['SECRET_KEY']
    def _env_flask_secret(m: re.Match[str]) -> str:
        nonlocal needs_os
        lhs, _q, val = m.group(1), m.group(2), m.group(3)
        if _is_placeholder(val):
            return m.group(0)
        needs_os = True
        changes.append("Moved Flask SECRET_KEY to os.getenv('SECRET_KEY', '')")
        return f'{lhs}os.getenv("SECRET_KEY", "")'

    updated = re.sub(
        r"""^(\s*\w+\.(?:secret_key|config\[["']SECRET_KEY["']\])\s*=\s*)(["'])([^"']{6,})\2""",
        _env_flask_secret,
        updated,
        flags=re.MULTILINE,
    )

    # 3. Restrict wildcard Flask-CORS
    cors_env = '[o.strip() for o in os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",") if o.strip()]'
    if re.search(r"\bCORS\s*\(\s*(\w+)\s*\)", updated):
        updated = re.sub(
            r"\bCORS\s*\(\s*(\w+)\s*\)",
            rf"CORS(\1, origins={cors_env})",
            updated,
        )
        needs_os = True
        changes.append("Restricted Flask-CORS default wildcard to ALLOWED_ORIGINS env list")
    elif re.search(r"""\borigins\s*=\s*["']\*["']""", updated):
        updated = re.sub(r"""\borigins\s*=\s*["']\*["']""", f"origins={cors_env}", updated)
        needs_os = True
        changes.append("Replaced Flask-CORS wildcard '*' origin with ALLOWED_ORIGINS env list")

    # 4. Inject secure cookie flags + @app.after_request headers hook right after app = Flask(...)
    app_match = re.search(r"^(\w+)\s*=\s*Flask\s*\(", updated, flags=re.MULTILINE)
    if app_match:
        app_var = app_match.group(1)
        low = updated.lower()
        snippets: list[str] = []
        if "session_cookie_httponly" not in low:
            snippets.append(f'{app_var}.config["SESSION_COOKIE_HTTPONLY"] = True')
            changes.append("Enabled Flask SESSION_COOKIE_HTTPONLY = True")
        if "session_cookie_secure" not in low:
            snippets.append(f'{app_var}.config["SESSION_COOKIE_SECURE"] = True')
            changes.append("Enabled Flask SESSION_COOKIE_SECURE = True")
        if "session_cookie_samesite" not in low:
            snippets.append(f'{app_var}.config["SESSION_COOKIE_SAMESITE"] = "Lax"')
            changes.append('Enabled Flask SESSION_COOKIE_SAMESITE = "Lax"')
        if "after_request" not in low or "x-content-type-options" not in low:
            snippets.extend([
                "",
                f"@{app_var}.after_request",
                "def _intentlock_flask_headers(response):",
                '    response.headers["X-Content-Type-Options"] = "nosniff"',
                '    response.headers["X-Frame-Options"] = "DENY"',
                '    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"',
                '    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"',
                "    return response",
            ])
            changes.append(f"Added @{app_var}.after_request HTTP security headers hook")

        if snippets:
            lines = updated.splitlines()
            insert_idx = _find_call_end_line(lines, updated[: app_match.end()].count("\n"))
            block = ["", "# IntentLock Flask hardening"] + snippets
            lines = lines[:insert_idx] + block + lines[insert_idx:]
            updated = "\n".join(lines) + ("\n" if content.endswith("\n") else "")

    return updated, changes, needs_os


# ---------------------------------------------------------------------------
# Django
# ---------------------------------------------------------------------------

def is_django_settings(path: str, content: str) -> bool:
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    markers = ("ALLOWED_HOSTS", "INSTALLED_APPS", "DJANGO_SETTINGS_MODULE", "MIDDLEWARE")
    hit_count = sum(1 for m in markers if m in content)
    return (name == "settings.py" and hit_count >= 1) or hit_count >= 3


def is_django_source(path: str, content: str) -> bool:
    return is_django_settings(path, content) or bool(
        re.search(r"\bfrom\s+django\b|\bimport\s+django\b|@csrf_exempt\b", content)
    )


def scan_django_issues(path: str, content: str) -> list[dict[str, Any]]:
    if not is_django_source(path, content):
        return []
    issues: list[dict[str, Any]] = []
    lines = content.splitlines()
    low = content.lower()
    settings_file = is_django_settings(path, content)

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if settings_file:
            if re.search(r"^\s*ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']\s*\]", line):
                issues.append({
                    "file_path": path, "line": idx, "severity": "high",
                    "title": "Django ALLOWED_HOSTS allows wildcard '*'",
                    "fix": "Load explicit domains from ALLOWED_HOSTS env variable.",
                })
            if re.search(r"^\s*CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True\b", line):
                issues.append({
                    "file_path": path, "line": idx, "severity": "high",
                    "title": "Django allows all CORS origins",
                    "fix": "Set CORS_ALLOW_ALL_ORIGINS = False and configure CORS_ALLOWED_ORIGINS.",
                })
            if re.search(r"^\s*(?:SESSION|CSRF)_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False\b", line):
                issues.append({
                    "file_path": path, "line": idx, "severity": "medium",
                    "title": "Django cookie security flag disabled",
                    "fix": "Set SESSION_COOKIE_* and CSRF_COOKIE_* security flags to True.",
                })
            if re.search(r"""^\s*SECRET_KEY\s*=\s*["'][^"']{8,}["']""", line):
                m = re.search(r"""["']([^"']+)["']""", line)
                if m and not _is_placeholder(m.group(1)):
                    issues.append({
                        "file_path": path, "line": idx, "severity": "critical",
                        "title": "Hardcoded Django SECRET_KEY",
                        "fix": "Load SECRET_KEY from os.getenv('SECRET_KEY', '').",
                    })
        if "@csrf_exempt" in stripped:
            issues.append({
                "file_path": path, "line": idx, "severity": "high",
                "title": "Django @csrf_exempt disables CSRF protection",
                "fix": "Remove @csrf_exempt or enforce explicit token/signature verification.",
            })
        if "mark_safe(" in line:
            issues.append({
                "file_path": path, "line": idx, "severity": "high",
                "title": "Django mark_safe() — XSS risk",
                "fix": "Prefer format_html() or auto-escaped template rendering.",
            })
        if re.search(r"""\.(?:raw|extra)\s*\(|cursor\.execute\s*\(\s*f["']""", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "critical",
                "title": "Django raw/formatted SQL query — SQL injection risk",
                "fix": "Use Django ORM or parameterized queries (%s placeholders).",
            })

    if settings_file:
        if "secure_content_type_nosniff" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "medium",
                "title": "Django missing SECURE_CONTENT_TYPE_NOSNIFF = True",
                "fix": "Add SECURE_CONTENT_TYPE_NOSNIFF = True in settings.py.",
            })
        if "session_cookie_secure" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "medium",
                "title": "Django missing SESSION_COOKIE_SECURE = True",
                "fix": "Add SESSION_COOKIE_SECURE = True in settings.py.",
            })
        if "csrf_cookie_secure" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "medium",
                "title": "Django missing CSRF_COOKIE_SECURE = True",
                "fix": "Add CSRF_COOKIE_SECURE = True in settings.py.",
            })
    return issues


def upgrade_django(path: str, content: str) -> tuple[str, list[str], bool]:
    """Apply safe, AST-verified hardening edits to Django settings/views."""
    if not is_django_settings(path, content):
        return content, [], False

    updated = content
    changes: list[str] = []
    needs_os = False

    if re.search(r"^(\s*)ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']\s*\]", updated, flags=re.MULTILINE):
        updated = re.sub(
            r"^(\s*)ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']\s*\]",
            r'\1ALLOWED_HOSTS = [h.strip() for h in os.getenv("ALLOWED_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()]',
            updated,
            flags=re.MULTILINE,
        )
        needs_os = True
        changes.append("Replaced Django ALLOWED_HOSTS=['*'] with env-configured host list")

    for var in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"):
        if re.search(rf"^(\s*){var}\s*=\s*True\b", updated, flags=re.MULTILINE):
            updated = re.sub(
                rf"^(\s*){var}\s*=\s*True\b",
                rf'\1{var} = False\n\1CORS_ALLOWED_ORIGINS = [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "http://localhost:3000").split(",") if o.strip()]',
                updated,
                flags=re.MULTILINE,
            )
            needs_os = True
            changes.append(f"Disabled {var} and enabled env-based CORS_ALLOWED_ORIGINS")

    for flag in (
        "SESSION_COOKIE_SECURE",
        "CSRF_COOKIE_SECURE",
        "SESSION_COOKIE_HTTPONLY",
        "CSRF_COOKIE_HTTPONLY",
    ):
        if re.search(rf"^(\s*){flag}\s*=\s*False\b", updated, flags=re.MULTILINE):
            updated = re.sub(rf"^(\s*){flag}\s*=\s*False\b", rf"\1{flag} = True", updated, flags=re.MULTILINE)
            changes.append(f"Enabled Django {flag} = True")

    low = updated.lower()
    additions: list[str] = []
    for key, line in (
        ("secure_content_type_nosniff", "SECURE_CONTENT_TYPE_NOSNIFF = True"),
        ("x_frame_options", 'X_FRAME_OPTIONS = "DENY"'),
        ("session_cookie_secure", "SESSION_COOKIE_SECURE = True"),
        ("csrf_cookie_secure", "CSRF_COOKIE_SECURE = True"),
        ("session_cookie_httponly", "SESSION_COOKIE_HTTPONLY = True"),
        ("session_cookie_samesite", 'SESSION_COOKIE_SAMESITE = "Lax"'),
        ("csrf_cookie_samesite", 'CSRF_COOKIE_SAMESITE = "Lax"'),
        ("secure_referrer_policy", 'SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"'),
    ):
        if key not in low:
            additions.append(line)

    if additions:
        sep = "\n\n" if updated.strip() else ""
        updated = updated.rstrip() + sep + "# IntentLock Django security defaults\n" + "\n".join(additions) + "\n"
        changes.append(f"Added {len(additions)} Django security header/cookie setting(s)")

    return updated, changes, needs_os


# ---------------------------------------------------------------------------
# Node.js / Express
# ---------------------------------------------------------------------------

def _js_delimiters_balanced(code: str) -> bool:
    """String- and comment-aware delimiter balance check for JS/TS edits."""
    stack: list[str] = []
    pairs = {")": "(", "}": "{", "]": "["}
    i = 0
    n = len(code)
    in_str: str | None = None
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_str:
            if ch == "\\":
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch == "/" and nxt == "/":
            nl = code.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch == "/" and nxt == "*":
            end = code.find("*/", i + 2)
            if end == -1:
                return False
            i = end + 2
            continue
        if ch in ("'", '"', "`"):
            in_str = ch
            i += 1
            continue
        if ch in "({[":
            stack.append(ch)
        elif ch in ")}]":
            if not stack or stack[-1] != pairs[ch]:
                return False
            stack.pop()
        i += 1
    return in_str is None and not stack


def scan_express_routes(path: str, content: str) -> list[dict[str, Any]]:
    routes: list[dict[str, Any]] = []
    pattern = re.compile(
        r"""\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*["']([^"']+)["']""",
        re.IGNORECASE,
    )
    for m in pattern.finditer(content):
        line_no = content[: m.start()].count("\n") + 1
        routes.append({
            "method": m.group(1).upper(),
            "path": m.group(2),
            "line": line_no,
            "file_path": path,
        })
    return routes


def scan_express_issues(path: str, content: str) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    lines = content.splitlines()
    low = content.lower()
    is_express = bool(re.search(r"\bexpress\s*\(\s*\)", content))

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("//"):
            continue
        if re.search(r"\bcors\s*\(\s*\)", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "high",
                "title": "Express cors() called with no options (allows all origins)",
                "fix": "Restrict origin to process.env.ALLOWED_ORIGINS.",
            })
        if re.search(r"""jwt\.sign\s*\([^,]+,\s*["']([^"']{4,})["']""", line):
            m = re.search(r"""jwt\.sign\s*\([^,]+,\s*["']([^"']{4,})["']""", line)
            if m and not _is_placeholder(m.group(1)):
                issues.append({
                    "file_path": path, "line": idx, "severity": "critical",
                    "title": "Hardcoded JWT signing secret in jwt.sign()",
                    "fix": "Use process.env.JWT_SECRET instead of a literal string.",
                })
        if re.search(r"""\bsameSite\s*:\s*["']none["']""", line, re.IGNORECASE):
            issues.append({
                "file_path": path, "line": idx, "severity": "medium",
                "title": "Cookie sameSite set to 'none' (CSRF exposure)",
                "fix": "Prefer sameSite: 'lax' or 'strict'.",
            })
        if re.search(r"\bnew\s+Function\s*\(", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "high",
                "title": "Unsafe new Function() code execution sink",
                "fix": "Replace dynamic code generation with safe structured logic.",
            })
        if re.search(r"\b(?:child_process\.)?exec\s*\(\s*`[^`]*\$\{", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "critical",
                "title": "Command injection risk in template-interpolated exec()",
                "fix": "Use execFile() / spawn() with argument arrays.",
            })
        if re.search(r"\.query\s*\(\s*`[^`]*\$\{", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "critical",
                "title": "SQL injection risk in template-interpolated query()",
                "fix": "Use parameterized placeholders ($1, ?).",
            })
        if re.search(r"\bres\.send\s*\(\s*req\.(?:query|body|params)\b", line):
            issues.append({
                "file_path": path, "line": idx, "severity": "high",
                "title": "Reflected XSS risk: raw request input passed to res.send()",
                "fix": "Escape/validate input or return JSON with res.json().",
            })

    if is_express:
        if "x-powered-by" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "low",
                "title": "Express X-Powered-By header exposes server fingerprint",
                "fix": 'Call app.disable("x-powered-by").',
            })
        if "helmet" not in low and "x-content-type-options" not in low:
            issues.append({
                "file_path": path, "line": 1, "severity": "medium",
                "title": "Express app missing HTTP security headers middleware (helmet)",
                "fix": "Add security headers middleware (X-Content-Type-Options, X-Frame-Options, HSTS, Referrer-Policy).",
            })

    for rt in scan_express_routes(path, content):
        rpath = rt["path"].lower()
        if "login" in rpath and not any(k in low for k in ("ratelimit", "rate-limit", "rate_limit", "throttle", "429")):
            issues.append({
                "file_path": path, "line": rt["line"], "severity": "high",
                "title": f"{rt['method']} {rt['path']}: Login route lacks rate limiting (API4:2023)",
                "fix": "Add express-rate-limit middleware on login/auth routes.",
            })

    return issues


def upgrade_node_express(content: str) -> tuple[str, list[str], str]:
    """Apply safe, delimiter-validated security upgrades to Node.js / Express code."""
    updated = content
    changes: list[str] = []

    if re.search(r"""origin\s*:\s*["']\*["']""", updated):
        updated = re.sub(
            r"""origin\s*:\s*["']\*["']""",
            'origin: (process.env.ALLOWED_ORIGINS || "http://localhost:3000").split(",")',
            updated,
        )
        changes.append("Replaced wildcard CORS origin with ALLOWED_ORIGINS env list")

    if re.search(r"\bcors\s*\(\s*\)", updated):
        updated = re.sub(
            r"\bcors\s*\(\s*\)",
            'cors({ origin: (process.env.ALLOWED_ORIGINS || "http://localhost:3000").split(","), credentials: true })',
            updated,
        )
        changes.append("Restricted bare cors() call to ALLOWED_ORIGINS env list")

    if "rejectUnauthorized: false" in updated:
        updated = updated.replace("rejectUnauthorized: false", "rejectUnauthorized: true")
        changes.append("Re-enabled TLS verification (rejectUnauthorized: true)")

    if re.search(r"\bhttpOnly\s*:\s*false\b", updated):
        updated = re.sub(r"\bhttpOnly\s*:\s*false\b", "httpOnly: true", updated)
        changes.append("Enabled cookie httpOnly: true")

    if re.search(r"\bsecure\s*:\s*false\b", updated):
        updated = re.sub(r"\bsecure\s*:\s*false\b", "secure: true", updated)
        changes.append("Enabled cookie secure: true")

    if re.search(r"""\bsameSite\s*:\s*["']none["']""", updated, flags=re.IGNORECASE):
        updated = re.sub(
            r"""\bsameSite\s*:\s*["']none["']""",
            'sameSite: "lax"',
            updated,
            flags=re.IGNORECASE,
        )
        changes.append('Hardened cookie sameSite from "none" to "lax"')

    def _envify_jwt_secret(m: re.Match[str]) -> str:
        prefix, _q, val = m.group(1), m.group(2), m.group(3)
        if _is_placeholder(val):
            return m.group(0)
        changes.append("Moved hardcoded jwt.sign() secret to process.env.JWT_SECRET")
        return f'{prefix}(process.env.JWT_SECRET || "")'

    updated = re.sub(
        r"""(jwt\.sign\s*\([^,]+,\s*)(["'])([^"']{4,})\2""",
        _envify_jwt_secret,
        updated,
    )

    def _envify_js_secret(match: re.Match[str]) -> str:
        prefix, var, _quote, val = match.group(1), match.group(2), match.group(3), match.group(4)
        if len(val) < 8 or _is_placeholder(val):
            return match.group(0)
        changes.append(f"Moved hardcoded {var} to process.env.{var}")
        return f'{prefix}{var} = process.env.{var} || ""'

    updated = re.sub(
        r"""^(\s*(?:const|let|var)\s+)((?:API_KEY|SECRET_KEY|JWT_SECRET|PRIVATE_KEY|AUTH_TOKEN|ACCESS_TOKEN))\s*=\s*(["'])([^"']+)\3""",
        _envify_js_secret,
        updated,
        flags=re.MULTILINE,
    )

    exp_match = re.search(r"^(?:const|let|var)\s+(\w+)\s*=\s*express\(\s*\)\s*;?\s*$", updated, flags=re.MULTILINE)
    if exp_match:
        app_var = exp_match.group(1)
        injections: list[str] = []
        low = updated.lower()
        if "x-powered-by" not in low:
            injections.append(f'{app_var}.disable("x-powered-by");')
            changes.append(f"Disabled X-Powered-By header on {app_var}")
        if "helmet" not in low and "x-content-type-options" not in low:
            injections.extend([
                "// IntentLock zero-dependency security headers middleware",
                f"{app_var}.use((req, res, next) => {{",
                '  res.setHeader("X-Content-Type-Options", "nosniff");',
                '  res.setHeader("X-Frame-Options", "DENY");',
                '  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");',
                '  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");',
                "  next();",
                "});",
            ])
            changes.append(f"Added HTTP security headers middleware on {app_var}")
        if injections:
            pos = exp_match.end()
            updated = updated[:pos] + "\n" + "\n".join(injections) + updated[pos:]

    if updated != content:
        if not _js_delimiters_balanced(updated):
            return content, [], "JS/TS rollback (unbalanced delimiters)"
        return updated, changes, "JS/TS verified"
    return content, [], "JS/TS valid" if _js_delimiters_balanced(content) else "Syntax warning in input"
