"""
NoteKeeper - a small note taking web application (SECURE version).

Same features as vulnerable_app/app.py, rewritten after the secure coding
review. Every fix is tagged with the finding ID from
reports/SECURITY_REVIEW_REPORT.md (e.g. "[F-02]") so the two versions can be
compared side by side.

Run:
    export NOTEKEEPER_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
    export NOTEKEEPER_ADMIN_PASSWORD='choose-a-long-password'
    python secure_app/app.py
"""
import ast
import hmac
import ipaddress
import logging
import operator
import os
import secrets
import socket
import shutil
import sqlite3
# subprocess is only used with a fixed argument list and no shell, see run_ping()
import subprocess  # nosec B404
import time
import urllib.parse
import urllib.request
from functools import wraps

from flask import (Flask, abort, g, redirect, render_template, request,
                   send_from_directory, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)

# [F-01] secrets come from the environment, never from source code
app.secret_key = os.environ.get("NOTEKEEPER_SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    DATABASE=os.path.join(BASE_DIR, "notekeeper.db"),
    UPLOAD_FOLDER=os.path.join(BASE_DIR, "uploads"),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,              # [F-14] 2 MB upload limit
    SESSION_COOKIE_HTTPONLY=True,                    # [F-19] hardened cookies
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("NOTEKEEPER_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=1800,
)

ALLOWED_EXTENSIONS = {"txt", "pdf", "png", "jpg", "jpeg", "gif"}
PREVIEW_ALLOWED_SCHEMES = {"http", "https"}
MAX_LOGIN_ATTEMPTS = 5
LOCKOUT_SECONDS = 300

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("notekeeper")

_failed_logins = {}   # username -> (count, first_failure_time)


# --------------------------------------------------------------------------
# security headers  [F-19]
# --------------------------------------------------------------------------
@app.after_request
def set_security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; frame-ancestors 'none'; base-uri 'self'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "same-origin"
    return resp


# --------------------------------------------------------------------------
# database helpers
# --------------------------------------------------------------------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def hash_password(password):
    # [F-04] salted, slow, modern hash (scrypt via Werkzeug)
    return generate_password_hash(password)


def init_db():
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    db = sqlite3.connect(app.config["DATABASE"])
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id               INTEGER PRIMARY KEY AUTOINCREMENT,
            username         TEXT UNIQUE NOT NULL,
            password         TEXT NOT NULL,
            is_admin         INTEGER DEFAULT 0,
            reset_token_hash TEXT,
            reset_expires    INTEGER
        );
        CREATE TABLE IF NOT EXISTS notes (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            title    TEXT NOT NULL,
            body     TEXT NOT NULL
        );
    """)
    admin_password = os.environ.get("NOTEKEEPER_ADMIN_PASSWORD")
    exists = db.execute("SELECT 1 FROM users WHERE username = ?", ("admin",)).fetchone()
    if exists is None and admin_password:
        db.execute("INSERT INTO users (username, password, is_admin) VALUES (?, ?, 1)",
                   ("admin", hash_password(admin_password)))
    db.commit()
    db.close()


def current_user():
    user_id = session.get("user_id")
    if user_id is None:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if current_user() is None:
            return redirect(url_for("login", next=request.path))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    # [F-11] authorisation is decided on the server from the database
    @wraps(view)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None or not user["is_admin"]:
            abort(403)
        return view(*args, **kwargs)
    return wrapper


def load_prefs():
    # [F-07] preferences live in the signed session as plain JSON data
    prefs = session.get("prefs") or {}
    theme = prefs.get("theme") if isinstance(prefs, dict) else None
    return {"theme": theme if theme in ("light", "dark") else "light"}


# --------------------------------------------------------------------------
# CSRF protection  [F-15]
# --------------------------------------------------------------------------
def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method == "POST":
        sent = request.form.get("csrf_token", "")
        expected = session.get("csrf_token", "")
        if not expected or not hmac.compare_digest(sent, expected):
            abort(400, description="Invalid or missing CSRF token")


def is_safe_redirect(target):
    # [F-12] only allow relative paths on this site
    if not target:
        return False
    parts = urllib.parse.urlparse(target)
    return (not parts.scheme and not parts.netloc
            and target.startswith("/") and not target.startswith("//")
            and "\\" not in target)


# --------------------------------------------------------------------------
# authentication
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not (3 <= len(username) <= 32) or not username.isalnum():
            error = "Username must be 3-32 letters or digits."
        elif len(password) < 10:
            error = "Password must be at least 10 characters."
        else:
            db = get_db()
            try:
                # [F-02] parameterised query
                db.execute("INSERT INTO users (username, password) VALUES (?, ?)",
                           (username, hash_password(password)))
                db.commit()
                return redirect(url_for("login"))
            except sqlite3.IntegrityError:
                error = "That username is not available."
    return render_template("auth.html", action="register", error=error, user=None)


def _locked_out(username):
    count, first = _failed_logins.get(username, (0, 0.0))
    if count >= MAX_LOGIN_ATTEMPTS and time.time() - first < LOCKOUT_SECONDS:
        return True
    if time.time() - first >= LOCKOUT_SECONDS:
        _failed_logins.pop(username, None)
    return False


def _record_failure(username):
    count, first = _failed_logins.get(username, (0, time.time()))
    _failed_logins[username] = (count + 1, first)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        # [F-16] never log credentials
        log.info("login attempt for user=%r from %s", username, request.remote_addr)
        if _locked_out(username):
            error = "Too many failed attempts. Try again later."   # [F-18]
        else:
            user = get_db().execute("SELECT * FROM users WHERE username = ?",
                                    (username,)).fetchone()
            if user and check_password_hash(user["password"], password):
                _failed_logins.pop(username, None)
                session.clear()                     # avoid session fixation
                session["user_id"] = user["id"]
                session["prefs"] = {"theme": "light"}
                session.permanent = True
                target = request.args.get("next")
                return redirect(target if is_safe_redirect(target) else url_for("index"))
            _record_failure(username)
            error = "Invalid username or password."  # [F-16] no user enumeration
    return render_template("auth.html", action="login", error=error, user=None)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/reset", methods=["GET", "POST"])
def reset_password():
    message = None
    if request.method == "POST":
        username = request.form.get("username", "")
        token = secrets.token_urlsafe(32)           # [F-13] CSPRNG token
        token_hash = generate_password_hash(token)  # store only a hash
        db = get_db()
        db.execute("UPDATE users SET reset_token_hash = ?, reset_expires = ? WHERE username = ?",
                   (token_hash, int(time.time()) + 900, username))
        db.commit()
        # The token would be e-mailed to the account owner, never shown here.
        message = "If that account exists, a reset link has been sent."
    return render_template("reset.html", message=message, user=current_user())


# --------------------------------------------------------------------------
# notes
# --------------------------------------------------------------------------
@app.route("/")
@login_required
def index():
    user = current_user()
    notes = get_db().execute("SELECT * FROM notes WHERE owner_id = ?", (user["id"],)).fetchall()
    return render_template("index.html", user=user, notes=notes, prefs=load_prefs())


@app.route("/notes/new", methods=["POST"])
@login_required
def new_note():
    title = request.form.get("title", "").strip()[:200]
    body = request.form.get("body", "").strip()[:10000]
    if not title or not body:
        abort(400)
    db = get_db()
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
               (current_user()["id"], title, body))
    db.commit()
    return redirect(url_for("index"))


def get_own_note(note_id):
    # [F-10] the note must belong to the logged-in user
    note = get_db().execute("SELECT * FROM notes WHERE id = ? AND owner_id = ?",
                            (note_id, current_user()["id"])).fetchone()
    if note is None:
        abort(404)
    return note


@app.route("/notes/<int:note_id>")
@login_required
def view_note(note_id):
    # [F-03] note body is auto-escaped by Jinja (no |safe in the template)
    return render_template("note.html", note=get_own_note(note_id), user=current_user())


@app.route("/notes/<int:note_id>/delete", methods=["POST"])
@login_required
def delete_note(note_id):
    get_own_note(note_id)
    db = get_db()
    db.execute("DELETE FROM notes WHERE id = ? AND owner_id = ?", (note_id, current_user()["id"]))
    db.commit()
    return redirect(url_for("index"))


@app.route("/search")
@login_required
def search():
    q = request.args.get("q", "")[:100]
    # [F-02] parameterised LIKE, [F-10] only own notes
    rows = get_db().execute(
        "SELECT id, title FROM notes WHERE owner_id = ? AND title LIKE ? ESCAPE '\\'",
        (current_user()["id"], "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"),
    ).fetchall()
    # [F-03] fixed template file, user input passed as data
    return render_template("search.html", q=q, rows=rows, user=current_user())


# --------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------
_ALLOWED_OPS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.Pow: operator.pow, ast.USub: operator.neg, ast.UAdd: operator.pos,
}


def safe_calculate(expression):
    """[F-06] evaluate arithmetic only, by walking the AST ourselves."""
    if len(expression) > 100:
        raise ValueError("expression too long")

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _ALLOWED_OPS:
            left, right = _eval(node.left), _eval(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent too large")
            return _ALLOWED_OPS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _ALLOWED_OPS:
            return _ALLOWED_OPS[type(node.op)](_eval(node.operand))
        raise ValueError("only numbers and + - * / // % ** ( ) are allowed")

    return _eval(ast.parse(expression, mode="eval"))


def run_ping(host):
    """[F-05] validate input, no shell, fixed argument list, timeout."""
    ip = ipaddress.ip_address(host.strip())        # raises ValueError if not an IP
    ping = shutil.which("ping")
    if ping is None:
        raise RuntimeError("ping is not installed on this server")
    result = subprocess.run([ping, "-c", "1", "-W", "2", str(ip)],
                            capture_output=True, text=True, timeout=5, check=False)
    return result.stdout or result.stderr


def _is_public_address(hostname):
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            return False
    return True


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def fetch_preview(url):
    """[F-09] block SSRF: http(s) only, public addresses only, no redirects."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme not in PREVIEW_ALLOWED_SCHEMES or not parts.hostname:
        raise ValueError("only http:// and https:// URLs are allowed")
    if not _is_public_address(parts.hostname):
        raise ValueError("that address is not allowed")
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(url, timeout=5) as resp:  # scheme and host validated above
        return resp.read(2000).decode(errors="replace")


@app.route("/tools", methods=["GET", "POST"])
@login_required
def tools():
    output = error = None
    if request.method == "POST":
        tool = request.form.get("tool")
        try:
            if tool == "ping":
                output = run_ping(request.form.get("host", ""))
            elif tool == "calc":
                output = str(safe_calculate(request.form.get("expression", "")))
            elif tool == "preview":
                output = fetch_preview(request.form.get("url", ""))
            else:
                error = "Unknown tool."
        except (ValueError, SyntaxError, ZeroDivisionError, OverflowError) as exc:
            error = "Invalid input: %s" % exc
        except Exception:
            log.exception("tool %s failed", tool)
            error = "The tool failed. Please try again."   # [F-17]
    return render_template("tools.html", output=output, error=error, user=current_user())


# --------------------------------------------------------------------------
# files
# --------------------------------------------------------------------------
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route("/files", methods=["GET", "POST"])
@login_required
def files():
    error = None
    if request.method == "POST":
        upload = request.files.get("file")
        # [F-14] sanitise the name and restrict the type
        filename = secure_filename(upload.filename) if upload else ""
        if not filename or not allowed_file(filename):
            error = "File type not allowed."
        else:
            stored = "%s_%s" % (secrets.token_hex(4), filename)
            upload.save(os.path.join(app.config["UPLOAD_FOLDER"], stored))
    names = sorted(os.listdir(app.config["UPLOAD_FOLDER"]))
    return render_template("files.html", files=names, error=error, user=current_user())


@app.route("/download")
@login_required
def download():
    # [F-08] send_from_directory refuses paths that leave UPLOAD_FOLDER
    name = request.args.get("name", "")
    return send_from_directory(app.config["UPLOAD_FOLDER"], name, as_attachment=True)


# --------------------------------------------------------------------------
# admin
# --------------------------------------------------------------------------
@app.route("/admin")
@admin_required
def admin():
    # password hashes are not sent to the browser
    users = get_db().execute("SELECT id, username, is_admin FROM users").fetchall()
    return render_template("admin.html", users=users, user=current_user())


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
def http_error(e):
    return render_template("error.html", code=e.code, name=e.name, user=None), e.code


@app.errorhandler(500)
def server_error(e):
    # [F-17] details go to the server log, the user gets a generic message
    log.error("unhandled error: %s", e)
    return render_template("error.html", code=500, name="Internal Server Error", user=None), 500


if __name__ == "__main__":
    init_db()
    # [F-20] debug off and bound to localhost unless explicitly configured
    app.run(host=os.environ.get("NOTEKEEPER_HOST", "127.0.0.1"),
            port=int(os.environ.get("NOTEKEEPER_PORT", "5000")),
            debug=False)
