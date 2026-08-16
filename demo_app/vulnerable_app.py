"""Intentionally vulnerable Flask app — a SAFE, LOCAL target for the scanner.

This file exists so you can demo the scanner end-to-end without touching any
third-party system. It contains deliberate vulnerabilities (SQLi, reflected XSS,
missing security headers) and deliberate bad patterns for the SAST engine to
flag. DO NOT deploy this anywhere reachable from the internet.

Run:  pip install flask && python demo_app/vulnerable_app.py
Then: python -m appsec_scanner http://127.0.0.1:5001 --mode dast --ai heuristic
"""
from __future__ import annotations

import sqlite3

try:
    from flask import Flask, request, Response
except Exception:  # pragma: no cover
    raise SystemExit("Install Flask to run the demo: pip install flask")

app = Flask(__name__)

# Deliberately weak / for-demo-only "secret" so SAST has something to find.
API_KEY = "sk_demo_51H8kZq2example3not4real5abcdef"  # noqa: S105  (demo)


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, name TEXT, email TEXT)")
    conn.executemany(
        "INSERT INTO users VALUES (?,?,?)",
        [(1, "alice", "alice@example.com"), (2, "bob", "bob@example.com")],
    )
    conn.commit()
    return conn


@app.route("/")
def index() -> str:
    return (
        '<h1>Vulnerable Demo App</h1>'
        '<ul>'
        '<li><a href="/search?q=alice">/search?q=alice</a> (SQLi + XSS)</li>'
        '<li><a href="/greet?name=world">/greet?name=world</a> (reflected XSS)</li>'
        '</ul>'
    )


@app.route("/search")
def search() -> Response:
    q = request.args.get("q", "")
    conn = _db()
    # VULNERABLE: string-formatted SQL (do not do this in real code).
    query = "SELECT name, email FROM users WHERE name = '%s'" % q
    try:
        rows = conn.execute(query).fetchall()
        body = "".join(f"<p>{name}: {email}</p>" for name, email in rows)
    except Exception as exc:  # surfaces SQL errors -> error-based SQLi signal
        body = f"<p>SQL error: {exc}</p>"
    # VULNERABLE: reflects raw input -> XSS.
    html = f"<h2>Results for {q}</h2>{body}"
    return Response(html, mimetype="text/html")


@app.route("/greet")
def greet() -> Response:
    name = request.args.get("name", "")
    return Response(f"<p>Hello, {name}!</p>", mimetype="text/html")  # reflected XSS


if __name__ == "__main__":
    # debug=True is itself a finding the SAST engine will flag.
    app.run(host="127.0.0.1", port=5001, debug=True)
