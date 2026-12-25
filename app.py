
import os
import hmac
import sqlite3
import secrets
import ipaddress
from io import BytesIO
from datetime import datetime, timezone
from functools import wraps

from flask import (
    Flask, request, session, redirect,
    url_for, render_template_string,
    flash, send_file, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from reportlab.lib.pagesizes import A4
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table
from reportlab.lib.styles import getSampleStyleSheet

from detector import NetworkDetector


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "development-only-change-this")
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024

DB = os.environ.get("DATABASE_PATH", "netsentinel.db")
detector = NetworkDetector()


def connect_db():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    with connect_db() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user'
        );

        CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            ip TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            status TEXT NOT NULL,
            recommendation TEXT NOT NULL,
            request_count INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );

        CREATE INDEX IF NOT EXISTS idx_analysis_ip
        ON analyses(ip);

        CREATE INDEX IF NOT EXISTS idx_analysis_user
        ON analyses(user_id);
        """)

        admin_name = os.environ.get("ADMIN_USERNAME")
        admin_password = os.environ.get("ADMIN_PASSWORD")

        if admin_name and admin_password:
            db.execute(
                """INSERT OR IGNORE INTO users
                (username, password, role) VALUES (?, ?, 'admin')""",
                (admin_name, generate_password_hash(admin_password))
            )


init_db()


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            abort(403)

        return function(*args, **kwargs)
    return wrapper


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)
    return session["csrf"]


@app.before_request
def protect_forms():
    if request.method == "POST":
        submitted = request.form.get("csrf_token", "")
        expected = session.get("csrf", "")

        if not expected or not hmac.compare_digest(submitted, expected):
            abort(400, "Invalid form token. Refresh and try again.")


def get_stats(user_id=None):
    with connect_db() as db:
        if user_id is None:
            rows = db.execute(
                "SELECT risk_level, COUNT(*) AS total FROM analyses GROUP BY risk_level"
            ).fetchall()
            total = db.execute(
                "SELECT COUNT(*) FROM analyses"
            ).fetchone()[0]
        else:
            rows = db.execute(
                """SELECT risk_level, COUNT(*) AS total
                FROM analyses WHERE user_id=?
                GROUP BY risk_level""",
                (user_id,)
            ).fetchall()
            total = db.execute(
                "SELECT COUNT(*) FROM analyses WHERE user_id=?",
                (user_id,)
            ).fetchone()[0]

    stats = {"total": total, "Low Risk": 0,
             "Medium Risk": 0, "High Risk": 0}

    for row in rows:
        stats[row["risk_level"]] = row["total"]

    return stats


def page(title, content, **values):
    return render_template_string(
        TEMPLATE,
        title=title,
        content=content,
        username=session.get("username"),
        role=session.get("role"),
        csrf=csrf_token(),
        **values
    )


TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ title }} | NetSentinel</title>
<style>
* {box-sizing:border-box;margin:0;padding:0}
body {
    background:#17151f;color:#eee9f5;
    font-family:Arial,sans-serif;min-height:100vh;
}
header {
    background:#211d2b;border-bottom:1px solid #393044;
    padding:20px 7%;display:flex;justify-content:space-between;
    align-items:center;flex-wrap:wrap;gap:12px;
}
.logo {font-size:25px;font-weight:bold;color:#c4a5ff}
nav {display:flex;gap:15px;flex-wrap:wrap}
a {color:#c4a5ff;text-decoration:none}
a:hover {color:#e1d0ff}
main {max-width:1050px;margin:40px auto;padding:0 18px}
h1 {font-size:30px;margin-bottom:12px}
h2 {font-size:20px;margin-bottom:15px}
p {line-height:1.6;color:#c4bbd1}
.card {
    background:#211d2b;border:1px solid #393044;
    padding:22px;border-radius:13px;margin-bottom:20px;
}
.grid {display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:14px}
.metric {background:#292432;border-radius:10px;padding:20px}
.metric strong {font-size:29px;display:block;margin-top:9px}
input {
    width:100%;padding:13px;margin:9px 0 15px;
    background:#17151f;border:1px solid #50435f;
    color:white;border-radius:7px;
}
button,.btn {
    background:#8054c7;color:white;border:0;
    padding:12px 18px;border-radius:7px;
    cursor:pointer;display:inline-block;font-weight:bold;
}
button:hover,.btn:hover {background:#966ed8;color:white}
table {width:100%;border-collapse:collapse;margin-top:12px}
th,td {padding:12px;text-align:left;border-bottom:1px solid #393044}
th {color:#c4a5ff}
.low {color:#65d6a5}
.medium {color:#f4c66a}
.high {color:#ff788a}
.muted {color:#a99db7;font-size:13px}
.alert {padding:12px;background:#332b40;border-radius:7px;margin:12px 0}
.result {margin-top:18px}
footer {text-align:center;color:#8f849e;padding:30px;font-size:12px}
@media(max-width:600px) {
    header {padding:17px}
    main {margin:25px auto}
    table {font-size:12px}
    th,td {padding:8px}
}
</style>
</head>
<body>
<header>
    <div class="logo">◈ NetSentinel</div>
    <nav>
    {% if username %}
        <a href="{{ url_for('dashboard') }}">Dashboard</a>
        <a href="{{ url_for('history') }}">History</a>
        {% if role == 'admin' %}
        <a href="{{ url_for('admin') }}">Admin</a>
        {% endif %}
        <form method="POST" action="{{ url_for('logout') }}" style="display:inline">
            <input type="hidden" name="csrf_token" value="{{ csrf }}">
            <button type="submit">Logout</button>
        </form>
    {% else %}
        <a href="{{ url_for('login') }}">Login</a>
        <a href="{{ url_for('register') }}">Register</a>
    {% endif %}
    </nav>
</header>
<main>
{{ content|safe }}
</main>
<footer>NetSentinel © 2026 | Network Security Project</footer>
</body>
</html>
"""


@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3 or len(username) > 40:
            flash("Username must contain 3 to 40 characters.")
        elif len(password) < 10:
            flash("Password must contain at least 10 characters.")
        else:
            try:
                with connect_db() as db:
                    db.execute(
                        "INSERT INTO users(username,password) VALUES(?,?)",
                        (username, generate_password_hash(password))
                    )
                flash("Registration successful. Please log in.")
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                flash("Username already exists.")

    content = """
    <div class="card" style="max-width:470px;margin:auto">
    <h1>Create Account</h1>
    <p>Register to use NetSentinel.</p>
    {% for message in get_flashed_messages() %}<div class="alert">{{ message }}</div>{% endfor %}
    <form method="POST">
    <input type="hidden" name="csrf_token" value="{{ csrf }}">
    <label>Username</label>
    <input name="username" minlength="3" maxlength="40" required>
    <label>Password (minimum 10 characters)</label>
    <input type="password" name="password" minlength="10" required>
    <button type="submit">Register</button>
    </form>
    <p>Already registered? <a href="{{ url_for('login') }}">Login</a></p>
    </div>
    """
    return page("Register", content)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with connect_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE username=?",
                (username,)
            ).fetchone()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            session["csrf"] = secrets.token_hex(32)
            return redirect(url_for("dashboard"))

        flash("Incorrect username or password.")

    content = """
    <div class="card" style="max-width:470px;margin:auto">
    <h1>Welcome Back</h1>
    <p>Login to your security dashboard.</p>
    {% for message in get_flashed_messages() %}<div class="alert">{{ message }}</div>{% endfor %}
    <form method="POST">
    <input type="hidden" name="csrf_token" value="{{ csrf }}">
    <label>Username</label>
    <input name="username" required>
    <label>Password</label>
    <input type="password" name="password" required>
    <button type="submit">Login</button>
    </form>
    <p>New user? <a href="{{ url_for('register') }}">Create account</a></p>
    </div>
    """
    return page("Login", content)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    result = None
    error = None

    if request.method == "POST":
        ip = request.form.get("ip", "").strip()

        try:
            ip = str(ipaddress.ip_address(ip))
            with connect_db() as db:
                count = db.execute(
                    "SELECT COUNT(*) FROM analyses WHERE ip=?",
                    (ip,)
                ).fetchone()[0] + 1

            result = detector.analyze(ip, count)

            with connect_db() as db:
                cursor = db.execute(
                    """INSERT INTO analyses
                    (user_id,ip,risk_score,risk_level,status,
                    recommendation,request_count,created_at)
                    VALUES(?,?,?,?,?,?,?,?)""",
                    (
                        session["user_id"], result["ip"],
                        result["risk_score"], result["risk_level"],
                        result["status"], result["recommendation"],
                        result["request_count"],
                        datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    )
                )
                result["id"] = cursor.lastrowid

        except ValueError:
            error = "Invalid IP address. Enter a valid IPv4 or IPv6 address."

    stats = get_stats(session["user_id"])

    content = """
    <h1>Security Overview</h1>
    <p>Welcome, {{ username }}. Analyze an IP address and review your results.</p>
    <div class="grid" style="margin:22px 0">
        <div class="metric"><p>Total Requests</p><strong>{{ stats.total }}</strong></div>
        <div class="metric"><p>Low Risk</p><strong class="low">{{ stats['Low Risk'] }}</strong></div>
        <div class="metric"><p>Medium Risk</p><strong class="medium">{{ stats['Medium Risk'] }}</strong></div>
        <div class="metric"><p>High Risk</p><strong class="high">{{ stats['High Risk'] }}</strong></div>
    </div>
    <div class="card">
        <h2>Network Analysis</h2>
        <p>Enter an IP address for a demonstration risk analysis.</p>
        {% if error %}<div class="alert">{{ error }}</div>{% endif %}
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf }}">
            <label>IP Address</label>
            <input name="ip" placeholder="Example: 192.0.2.1" required>
            <button type="submit">Analyze Activity</button>
        </form>
        {% if result %}
        <div class="result">
            <h2>Analysis Result</h2>
            <p>IP Address: {{ result.ip }}</p>
            <p>Risk Score: {{ result.risk_score }}/100</p>
            <p>Risk Level: <strong class="{{ 'low' if result.risk_score <= 10 else ('medium' if result.risk_score <= 45 else 'high') }}">{{ result.risk_level }}</strong></p>
            <p>Status: {{ result.status }}</p>
            <p>Request Count: {{ result.request_count }}</p>
            <p>Recommendation: {{ result.recommendation }}</p>
            <p><a class="btn" href="{{ url_for('report', analysis_id=result.id) }}">Download PDF Report</a></p>
        </div>
        {% endif %}
    </div>
    <div class="card">
        <h2>Risk Alerts</h2>
        {% if stats['High Risk'] > 0 %}
        <p class="high">High-risk demonstration results are present in your history.</p>
        {% elif stats['Medium Risk'] > 0 %}
        <p class="medium">Some suspicious demonstration activity is present.</p>
        {% else %}
        <p class="low">No high-risk results in your analysis history.</p>
        {% endif %}
    </div>
    <p class="muted">This prototype evaluates repeated submissions of an IP address. It does not verify whether an IP is malicious or monitor live network packets.</p>
    """
    return page("Dashboard", content, stats=stats, result=result, error=error)


@app.route("/history")
@login_required
def history():
    with connect_db() as db:
        rows = db.execute(
            """SELECT * FROM analyses WHERE user_id=?
            ORDER BY id DESC LIMIT 100""",
            (session["user_id"],)
        ).fetchall()

    content = """
    <h1>Analysis History</h1>
    <div class="card">
    {% if rows %}
    <div style="overflow-x:auto">
    <table>
    <tr><th>IP Address</th><th>Score</th><th>Risk</th><th>Date</th><th>Report</th></tr>
    {% for r in rows %}
    <tr>
        <td>{{ r.ip }}</td>
        <td>{{ r.risk_score }}/100</td>
        <td>{{ r.risk_level }}</td>
        <td>{{ r.created_at }}</td>
        <td><a href="{{ url_for('report', analysis_id=r.id) }}">PDF</a></td>
    </tr>
    {% endfor %}
    </table>
    </div>
    {% else %}
    <p>No analysis records yet. Start from the dashboard.</p>
    {% endif %}
    </div>
    """
    return page("History", content, rows=rows)


@app.route("/admin")
@admin_required
def admin():
    stats = get_stats()

    with connect_db() as db:
        users = db.execute(
            "SELECT id,username,role FROM users ORDER BY id"
        ).fetchall()
        rows = db.execute(
            "SELECT * FROM analyses ORDER BY id DESC LIMIT 100"
        ).fetchall()

    content = """
    <h1>Admin Dashboard</h1>
    <p>Overview of registered accounts and application analysis records.</p>
    <div class="grid" style="margin:22px 0">
        <div class="metric"><p>Total Requests</p><strong>{{ stats.total }}</strong></div>
        <div class="metric"><p>Low Risk</p><strong class="low">{{ stats['Low Risk'] }}</strong></div>
        <div class="metric"><p>Medium Risk</p><strong class="medium">{{ stats['Medium Risk'] }}</strong></div>
        <div class="metric"><p>High Risk</p><strong class="high">{{ stats['High Risk'] }}</strong></div>
    </div>
    <div class="card">
    <h2>Registered Users</h2>
    <table><tr><th>ID</th><th>Username</th><th>Role</th></tr>
    {% for u in users %}
    <tr><td>{{ u.id }}</td><td>{{ u.username }}</td><td>{{ u.role }}</td></tr>
    {% endfor %}
    </table>
    </div>
    <div class="card">
    <h2>Recent Analysis Records</h2>
    <div style="overflow-x:auto">
    <table><tr><th>User ID</th><th>IP</th><th>Risk</th><th>Date</th></tr>
    {% for r in rows %}
    <tr><td>{{ r.user_id }}</td><td>{{ r.ip }}</td><td>{{ r.risk_level }}</td><td>{{ r.created_at }}</td></tr>
    {% endfor %}
    </table>
    </div>
    </div>
    """
    return page("Admin", content, stats=stats, users=users, rows=rows)


@app.route("/report/<int:analysis_id>")
@login_required
def report(analysis_id):
    with connect_db() as db:
        if session.get("role") == "admin":
            row = db.execute(
                "SELECT * FROM analyses WHERE id=?",
                (analysis_id,)
            ).fetchone()
        else:
            row = db.execute(
                "SELECT * FROM analyses WHERE id=? AND user_id=?",
                (analysis_id, session["user_id"])
            ).fetchone()

    if row is None:
        abort(404)

    buffer = BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4)
    styles = getSampleStyleSheet()

    story = [
        Paragraph("NetSentinel - Analysis Report", styles["Title"]),
        Spacer(1, 20),
        Paragraph("Network Security Demonstration Report", styles["Heading2"]),
        Spacer(1, 15)
    ]

    data = [
        ["Field", "Result"],
        ["IP Address", row["ip"]],
        ["Risk Score", str(row["risk_score"]) + "/100"],
        ["Risk Level", row["risk_level"]],
        ["Detection Status", row["status"]],
        ["Request Count", str(row["request_count"])],
        ["Recommendation", row["recommendation"]],
        ["Date", row["created_at"]]
    ]

    story.append(Table(data, colWidths=[150, 330]))
    story.append(Spacer(1, 20))
    story.append(Paragraph(
        "Disclaimer: This report uses demonstration rules based on repeated IP submissions. "
        "It does not establish that an IP address is malicious and is not a live network threat report.",
        styles["BodyText"]
    ))

    document.build(story)
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="NetSentinel_Report.pdf",
        mimetype="application/pdf"
    )


@app.errorhandler(403)
def forbidden(error):
    return page("Access Denied", "<div class='card'><h1>403</h1><p>Admin access required.</p></div>"), 403


@app.errorhandler(404)
def not_found(error):
    return page("Not Found", "<div class='card'><h1>404</h1><p>Record or page not found.</p></div>"), 404


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
