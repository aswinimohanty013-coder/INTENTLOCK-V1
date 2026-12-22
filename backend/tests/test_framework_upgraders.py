"""Automated tests for Flask, Django, and Node.js / Express scanners & upgraders."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from intentlock.analyzer import analyze_python_source
from intentlock.upgraders import _js_delimiters_balanced
from intentlock.workspace import is_security_privacy_file, process_workspace


def test_flask() -> None:
    flask_src = '''from flask import Flask, request, render_template_string
from flask_cors import CORS

app = Flask(__name__)
app.secret_key = "super-hardcoded-flask-secret"
CORS(app)

@app.route("/health")
def health():
    return {"ok": True}

@app.route("/admin/panel", methods=["GET", "POST"])
def admin_panel():
    return {"secret": "demo"}

if __name__ == "__main__":
    app.run(debug=True)
'''
    routes = analyze_python_source(flask_src, "flask_security.py")
    paths = {(r.method, r.path) for r in routes}
    assert ("GET", "/health") in paths
    assert ("GET", "/admin/panel") in paths and ("POST", "/admin/panel") in paths, paths

    _pol, res = process_workspace(
        [{"path": "security/flask_auth.py", "content": flask_src}],
        "Harden Flask app, disable wildcard CORS, hide secrets",
        "Flask Demo",
    )
    f = res["files"][0]
    ast.parse(f["upgraded"])
    assert f["syntax_status"] == "AST valid"
    assert 'os.getenv("SECRET_KEY", "")' in f["upgraded"]
    assert 'os.getenv("FLASK_DEBUG", "false")' in f["upgraded"]
    assert "SESSION_COOKIE_HTTPONLY" in f["upgraded"]
    assert "SESSION_COOKIE_SECURE" in f["upgraded"]
    assert "after_request" in f["upgraded"]
    assert "ALLOWED_ORIGINS" in f["upgraded"]
    assert res["after_score"] > res["before_score"], (res["before_score"], res["after_score"])
    print(f"[FLASK] {res['before_score']}% -> {res['after_score']}% ({res['issues_found']} -> {res['remaining_issues']} issues) | AST valid!")


def test_django() -> None:
    django_settings = '''SECRET_KEY = "django-insecure-very-long-hardcoded-key-12345"
DEBUG = True
ALLOWED_HOSTS = ["*"]
CORS_ALLOW_ALL_ORIGINS = True
SESSION_COOKIE_SECURE = False
CSRF_COOKIE_SECURE = False
INSTALLED_APPS = ["django.contrib.admin", "django.contrib.auth"]
'''
    ok, _ = is_security_privacy_file("myproj/settings.py")
    assert ok, "Django settings.py must be allowed by workspace filter"

    _pol, res = process_workspace(
        [{"path": "myproj/settings.py", "content": django_settings}],
        "Lock down Django production settings",
        "Django Demo",
    )
    f = res["files"][0]
    ast.parse(f["upgraded"])
    assert f["syntax_status"] == "AST valid"
    assert 'os.getenv("SECRET_KEY", "")' in f["upgraded"]
    assert 'os.getenv("DEBUG", "false")' in f["upgraded"]
    assert 'os.getenv("ALLOWED_HOSTS"' in f["upgraded"]
    assert "CORS_ALLOW_ALL_ORIGINS = False" in f["upgraded"]
    assert "SESSION_COOKIE_SECURE = True" in f["upgraded"]
    assert "CSRF_COOKIE_SECURE = True" in f["upgraded"]
    assert "SECURE_CONTENT_TYPE_NOSNIFF = True" in f["upgraded"]
    assert 'X_FRAME_OPTIONS = "DENY"' in f["upgraded"]
    assert res["after_score"] > res["before_score"], (res["before_score"], res["after_score"])
    print(f"[DJANGO] {res['before_score']}% -> {res['after_score']}% ({res['issues_found']} -> {res['remaining_issues']} issues) | AST valid!")


def test_node_express() -> None:
    express_src = '''const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");

const app = express();
const SECRET_KEY = "hardcoded-node-secret-key";

app.use(cors());

app.post("/auth/login", (req, res) => {
  const token = jwt.sign({ id: 1 }, "my-jwt-secret-value", {
    expiresIn: "1h",
  });
  res.cookie("sid", token, { httpOnly: false, secure: false, sameSite: "none" });
  res.json({ ok: true });
});
'''
    _pol, res = process_workspace(
        [{"path": "security/auth_server.js", "content": express_src}],
        "Harden Express auth server, fix CORS and cookies",
        "Express Demo",
    )
    f = res["files"][0]
    assert _js_delimiters_balanced(f["upgraded"])
    assert f["syntax_status"] == "JS/TS verified"
    assert 'app.disable("x-powered-by");' in f["upgraded"]
    assert "X-Content-Type-Options" in f["upgraded"]
    assert "process.env.ALLOWED_ORIGINS" in f["upgraded"]
    assert "process.env.JWT_SECRET" in f["upgraded"]
    assert "process.env.SECRET_KEY" in f["upgraded"]
    assert "httpOnly: true" in f["upgraded"]
    assert "secure: true" in f["upgraded"]
    assert 'sameSite: "lax"' in f["upgraded"]
    assert res["after_score"] > res["before_score"], (res["before_score"], res["after_score"])
    print(f"[NODE/EXPRESS] {res['before_score']}% -> {res['after_score']}% ({res['issues_found']} -> {res['remaining_issues']} issues) | JS/TS verified!")


def test_js_rollback_on_unbalanced() -> None:
    broken_js = 'const app = express();\napp.use(cors());\nfunction bad( { return 1;\n'
    _pol, res = process_workspace(
        [{"path": "security/broken_auth.js", "content": broken_js}],
        "Harden JS",
        "Rollback Test",
    )
    f = res["files"][0]
    assert f["upgraded"] == broken_js, "Must roll back unbalanced JS edit"
    assert "rollback" in f["syntax_status"].lower(), f["syntax_status"]
    print(f"[JS ROLLBACK] Verified safe rollback ({f['syntax_status']})")


if __name__ == "__main__":
    test_flask()
    test_django()
    test_node_express()
    test_js_rollback_on_unbalanced()
    print("\nALL FRAMEWORK UPGRADER TESTS PASSED!")
