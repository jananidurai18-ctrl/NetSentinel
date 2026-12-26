
import os
import sqlite3
import secrets
from io import BytesIO
from functools import wraps
from datetime import datetime
from markupsafe import Markup

from flask import (
    Flask, request, session, redirect,
    url_for, render_template_string,
    flash, send_file, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from detector import NetworkDetector

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "change-this-demo-secret-key")
detector = NetworkDetector()

DATABASE = os.environ.get("DATABASE_PATH", "netsentinel.db")


def connect_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    with connect_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                role TEXT DEFAULT 'user'
            )
        """)

        db.execute("""
            CREATE TABLE IF NOT EXISTS analyses (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                ip TEXT NOT NULL,
                risk_score INTEGER,
                risk_level TEXT,
                status TEXT,
                recommendation TEXT,
                request_count INTEGER,
                created_at TEXT
            )
        """)

        admin_name = os.environ.get("ADMIN_USERNAME")
        admin_password = os.environ.get("ADMIN_PASSWORD")

        if admin_name and admin_password:
            existing = db.execute(
                "SELECT id FROM users WHERE username = ?",
                (admin_name,)
            ).fetchone()

            if not existing:
                db.execute(
                    "INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                    (admin_name, generate_password_hash(admin_password), "admin")
                )


init_db()


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(24)
    return session["csrf_token"]


@app.before_request
def protect_forms():
    if request.method == "POST":
        token = request.form.get("csrf_token", "")
        if not token or token != session.get("csrf_token"):
            abort(400, description="Form expired. Please refresh and try again.")


BASE = """
<!DOCTYPE html>
<html>
<head>
    <title>{{ title }} | NetSentinel</title>
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <style>
        * { box-sizing: border-box; }
        body {
            margin: 0;
            font-family: Arial, sans-serif;
            background: #17151f;
            color: #f4f0ff;
        }
        nav {
            background: #211d2d;
            padding: 18px 7%;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 12px;
            border-bottom: 1px solid #393047;
        }
        nav a {
            color: #d9c6ff;
            text-decoration: none;
            margin: 0 8px;
        }
        .brand { font-size: 22px; font-weight: bold; color: #b88aff; }
        .container { max-width: 950px; margin: 35px auto; padding: 0 18px; }
        .card {
            background: #24202f;
            border: 1px solid #40364f;
            border-radius: 14px;
            padding: 25px;
            margin-bottom: 20px;
        }
        h1, h2 { color: #c7a5ff; }
        input {
            width: 100%;
            padding: 13px;
            margin: 9px 0 16px;
            border: 1px solid #55466b;
            border-radius: 8px;
            background: #17151f;
            color: white;
        }
        button, .btn {
            display: inline-block;
            background: #8955d9;
            color: white;
            border: 0;
            border-radius: 8px;
            padding: 12px 20px;
            text-decoration: none;
            cursor: pointer;
            font-weight: bold;
        }
        button:hover, .btn:hover { background: #a477ed; }
        .muted { color: #b9b0c8; }
        .result { border-left: 4px solid #a477ed; padding-left: 15px; }
        .message { background: #382d49; padding: 12px; border-radius: 8px; margin-bottom: 12px; }
        table { width: 100%; border-collapse: collapse; }
        th, td { padding: 12px; border-bottom: 1px solid #40364f; text-align: left; }
        a { color: #c7a5ff; }
        .danger { color: #ff9292; }
        .good { color: #8ee5b2; }
        @media(max-width:600px) {
            nav { padding: 15px; }
            nav a { margin: 4px; }
            .card { padding: 18px; }
            table { font-size: 13px; }
        }
    </style>
</head>
<body>
<nav>
    <div class="brand">NetSentinel</div>
    <div>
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
    </div>
</nav>

<div class="container">
    {% with messages = get_flashed_messages() %}
        {% for message in messages %}
            <div class="message">{{ message }}</div>
        {% endfor %}
    {% endwith %}
    {{ content|safe }}
</div>
</body>
</html>
"""


def page(title, body, **values):
    context = {
        "csrf": csrf_token(),
        "username": session.get("username"),
        "role": session.get("role"),
    }
    context.update(values)

    rendered_body = render_template_string(body, **context)

    return render_template_string(
        BASE,
        title=title,
        content=Markup(rendered_body),
        csrf=csrf_token(),
        username=session.get("username"),
        role=session.get("role")
    )


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


@app.route("/")
def home():
    if "username" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if len(username) < 3 or len(username) > 30:
            flash("Username must be between 3 and 30 characters.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        try:
            with connect_db() as db:
                db.execute(
                    "INSERT INTO users (username, password) VALUES (?, ?)",
                    (username, generate_password_hash(password))
                )

            flash("Account created successfully. Please login.")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("That username is already taken.")
            return redirect(url_for("register"))

    body = """
    <div class="card">
        <h1>Create Account</h1>
        <p class="muted">Join the NetSentinel security dashboard.</p>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf }}">
            <label>Username</label>
            <input name="username" minlength="3" maxlength="30" required>
            <label>Password</label>
            <input type="password" name="password" minlength="8" required>
            <button type="submit">Register</button>
        </form>
        <p>Already registered? <a href="{{ url_for('login') }}">Login</a></p>
    </div>
    """
    return page("Register", body)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        with connect_db() as db:
            user = db.execute(
                "SELECT * FROM users WHERE username = ?",
                (username,)
            ).fetchone()

        if user and check_password_hash(user["password"], password):
            session.clear()
            session["username"] = user["username"]
            session["role"] = user["role"]
            csrf_token()
            return redirect(url_for("dashboard"))

        flash("Incorrect username or password.")
        return redirect(url_for("login"))

    body = """
    <div class="card">
        <h1>Welcome Back</h1>
        <p class="muted">Login to your security dashboard.</p>
        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf }}">
            <label>Username</label>
            <input name="username" required>
            <label>Password</label>
            <input type="password" name="password" required>
            <button type="submit">Login</button>
        </form>
        <p>New user? <a href="{{ url_for('register') }}">Create Account</a></p>
    </div>
    """
    return page("Login", body)


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    result = None

    if request.method == "POST":
        ip = request.form.get("ip", "").strip()

        try:
            result = detector.analyze(ip)

            with connect_db() as db:
                db.execute("""
                    INSERT INTO analyses
                    (username, ip, risk_score, risk_level, status,
                     recommendation, request_count, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    session["username"],
                    result["ip"],
                    result["risk_score"],
                    result["risk_level"],
                    result["status"],
                    result["recommendation"],
                    result["request_count"],
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                ))

        except ValueError as error:
            flash(str(error))

        except RuntimeError as error:
            flash(str(error))

    with connect_db() as db:
        total = db.execute(
            "SELECT COUNT(*) AS n FROM analyses WHERE username = ?",
            (session["username"],)
        ).fetchone()["n"]

        high = db.execute(
            "SELECT COUNT(*) AS n FROM analyses WHERE username = ? AND risk_level = 'Listed'",
            (session["username"],)
        ).fetchone()["n"]

        recent = db.execute(
            "SELECT * FROM analyses WHERE username = ? ORDER BY id DESC LIMIT 5",
            (session["username"],)
        ).fetchall()

    body = """
    <div class="card">
        <h1>Security Dashboard</h1>
        <p class="muted">Welcome, {{ username }}. Check an IP address against public threat blocklists.</p>

        <form method="POST">
            <input type="hidden" name="csrf_token" value="{{ csrf }}">
            <label>Public IP Address</label>
            <input name="ip" placeholder="Example: 8.8.8.8" required>
            <button type="submit">Check IP Reputation</button>
        </form>
    </div>

    <div class="card">
        <h2>Dashboard Summary</h2>
        <p>Total analyses: <strong>{{ total }}</strong></p>
        <p>Listed IP results: <strong>{{ high }}</strong></p>
    </div>

    {% if result %}
    <div class="card result">
        <h2>IP Reputation Result</h2>
        <p>IP Address: <strong>{{ result.ip }}</strong></p>
        <p>Reputation Status: <strong>{{ result.risk_level }}</strong></p>
        <p>Detection Status: <strong>{{ result.status }}</strong></p>
        <p>Matching Sources: <strong>{{ result.request_count }}</strong></p>
        <p>Recommendation: {{ result.recommendation }}</p>

        {% if result.sources %}
            <h3>Matching Public Sources</h3>
            <ul>
                {% for source in result.sources %}
                    <li>
                        {{ source.get('filename', 'Unknown source') }}
                        — {{ source.get('category', 'Unspecified category') }}
                    </li>
                {% endfor %}
            </ul>
        {% else %}
            <p class="good">No matching sources were returned.</p>
        {% endif %}

        <p class="muted">
            Note: A blocklist match is not proof that an IP is malicious.
            No match does not guarantee that an IP is safe.
        </p>
    </div>
    {% endif %}

    <div class="card">
        <h2>Recent Analysis</h2>
        {% if recent %}
        <table>
            <tr><th>IP</th><th>Reputation</th><th>Status</th></tr>
            {% for item in recent %}
            <tr>
                <td>{{ item.ip }}</td>
                <td>{{ item.risk_level }}</td>
                <td>{{ item.status }}</td>
            </tr>
            {% endfor %}
        </table>
        {% else %}
        <p class="muted">No analysis records yet.</p>
        {% endif %}
    </div>
    """

    return page(
        "Dashboard", body,
        total=total, high=high, recent=recent, result=result
    )


@app.route("/history")
@login_required
def history():
    with connect_db() as db:
        if session.get("role") == "admin":
            records = db.execute(
                "SELECT * FROM analyses ORDER BY id DESC LIMIT 100"
            ).fetchall()
        else:
            records = db.execute(
                "SELECT * FROM analyses WHERE username = ? ORDER BY id DESC LIMIT 100",
                (session["username"],)
            ).fetchall()

    body = """
    <div class="card">
        <h1>Analysis History</h1>
        {% if records %}
        <table>
            <tr><th>IP</th><th>Reputation</th><th>Status</th><th>Report</th></tr>
            {% for item in records %}
            <tr>
                <td>{{ item.ip }}</td>
                <td>{{ item.risk_level }}</td>
                <td>{{ item.status }}</td>
                <td><a href="{{ url_for('report', analysis_id=item.id) }}">PDF</a></td>
            </tr>
            {% endfor %}
        </table>
        {% else %}
        <p class="muted">No records found.</p>
        {% endif %}
    </div>
    """
    return page("History", body, records=records)


@app.route("/report/<int:analysis_id>")
@login_required
def report(analysis_id):
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
    except ImportError:
        abort(500, description="PDF library is not installed.")

    with connect_db() as db:
        record = db.execute(
            "SELECT * FROM analyses WHERE id = ?",
            (analysis_id,)
        ).fetchone()

    if not record:
        abort(404)

    if record["username"] != session["username"] and session.get("role") != "admin":
        abort(403)

    buffer = BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    pdf.setTitle("NetSentinel IP Reputation Report")

    pdf.drawString(60, 790, "NetSentinel - IP Reputation Report")
    pdf.drawString(60, 750, "Username: " + record["username"])
    pdf.drawString(60, 725, "IP Address: " + record["ip"])
    pdf.drawString(60, 700, "Reputation Status: " + str(record["risk_level"]))
    pdf.drawString(60, 675, "Detection Status: " + str(record["status"]))
    pdf.drawString(60, 650, "Matching Sources: " + str(record["request_count"]))
    pdf.drawString(60, 625, "Date: " + str(record["created_at"]))

    pdf.drawString(60, 585, "Recommendation:")
    pdf.drawString(60, 560, str(record["recommendation"])[:100])

    pdf.drawString(60, 500, "Important Information:")
    pdf.drawString(60, 475, "A blocklist match does not prove malicious activity.")
    pdf.drawString(60, 450, "No match does not guarantee that an IP is safe.")
    pdf.drawString(60, 425, "Results depend on the public lists checked.")

    pdf.save()
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="NetSentinel_Report.pdf",
        mimetype="application/pdf"
    )


@app.route("/admin")
@login_required
def admin():
    if session.get("role") != "admin":
        abort(403)

    with connect_db() as db:
        users = db.execute(
            "SELECT username, role FROM users ORDER BY id DESC"
        ).fetchall()

        count = db.execute(
            "SELECT COUNT(*) AS n FROM analyses"
        ).fetchone()["n"]

        records = db.execute(
            "SELECT * FROM analyses ORDER BY id DESC LIMIT 20"
        ).fetchall()

    body = """
    <div class="card">
        <h1>Admin Dashboard</h1>
        <p>Registered users: <strong>{{ users|length }}</strong></p>
        <p>Total analyses: <strong>{{ count }}</strong></p>
    </div>

    <div class="card">
        <h2>Users</h2>
        {% for user in users %}
            <p>{{ user.username }} — {{ user.role }}</p>
        {% endfor %}
    </div>

    <div class="card">
        <h2>Recent Activity</h2>
        {% for item in records %}
            <p>{{ item.username }} — {{ item.ip }} — {{ item.risk_level }}</p>
        {% endfor %}
    </div>
    """

    return page("Admin", body, users=users, count=count, records=records)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
