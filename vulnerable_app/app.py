"""
NoteKeeper - a small note taking web application (INSECURE version).

This is the application that was audited for the secure coding review.
It contains real-world style security bugs on purpose so they can be found,
explained and fixed. Never deploy this file on a machine that is reachable
from a network you do not control.

Run:  python vulnerable_app/app.py
"""
import base64
import hashlib
import logging
import os
import pickle
import random
import sqlite3
import subprocess
import urllib.request

from flask import (Flask, g, make_response, redirect, render_template,
                   render_template_string, request, send_file, session)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

app = Flask(__name__)
app.secret_key = "supersecret123"
app.config["DATABASE"] = os.path.join(BASE_DIR, "notekeeper.db")
app.config["UPLOAD_FOLDER"] = os.path.join(BASE_DIR, "uploads")

ADMIN_PASSWORD = "admin@123"

logging.basicConfig(level=logging.DEBUG)
log = logging.getLogger("notekeeper")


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
    return hashlib.md5(password.encode()).hexdigest()


def init_db():
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    db = sqlite3.connect(app.config["DATABASE"])
    db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT UNIQUE NOT NULL,
            password    TEXT NOT NULL,
            is_admin    INTEGER DEFAULT 0,
            reset_token TEXT
        );
        CREATE TABLE IF NOT EXISTS notes (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL,
            title    TEXT NOT NULL,
            body     TEXT NOT NULL
        );
    """)
    if db.execute("SELECT 1 FROM users WHERE username = 'admin'").fetchone() is None:
        db.execute("INSERT INTO users (username, password, is_admin) VALUES (?, ?, 1)",
                   ("admin", hash_password(ADMIN_PASSWORD)))
        db.execute("INSERT INTO notes (owner_id, title, body) VALUES (1, ?, ?)",
                   ("Server credentials", "db user: root / db pass: Pr0d-Passw0rd!"))
    db.commit()
    db.close()


def current_user():
    if "user_id" not in session:
        return None
    return get_db().execute("SELECT * FROM users WHERE id = " + str(session["user_id"])).fetchone()


def load_prefs():
    """User preferences (theme etc.) are kept in a cookie."""
    raw = request.cookies.get("prefs")
    if not raw:
        return {"theme": "light"}
    return pickle.loads(base64.b64decode(raw))


# --------------------------------------------------------------------------
# authentication
# --------------------------------------------------------------------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        db = get_db()
        db.execute(f"INSERT INTO users (username, password) VALUES ('{username}', '{hash_password(password)}')")
        db.commit()
        return redirect("/login")
    return render_template("auth.html", action="register", user=None)


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form["username"]
        password = request.form["password"]
        log.debug("login attempt user=%s password=%s", username, password)
        query = ("SELECT * FROM users WHERE username = '" + username +
                 "' AND password = '" + hash_password(password) + "'")
        user = get_db().execute(query).fetchone()
        if user:
            session["user_id"] = user["id"]
            resp = make_response(redirect(request.args.get("next", "/")))
            resp.set_cookie("is_admin", str(user["is_admin"]))
            resp.set_cookie("prefs", base64.b64encode(pickle.dumps({"theme": "light"})).decode())
            return resp
        error = "Invalid password for user " + username
    return render_template("auth.html", action="login", error=error, user=None)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/reset", methods=["GET", "POST"])
def reset_password():
    message = None
    if request.method == "POST":
        username = request.form["username"]
        token = str(random.randint(100000, 999999))
        db = get_db()
        db.execute("UPDATE users SET reset_token = '%s' WHERE username = '%s'" % (token, username))
        db.commit()
        message = "Reset code sent. (debug: %s)" % token
    return render_template("reset.html", message=message, user=current_user())


# --------------------------------------------------------------------------
# notes
# --------------------------------------------------------------------------
@app.route("/")
def index():
    user = current_user()
    if not user:
        return redirect("/login")
    notes = get_db().execute("SELECT * FROM notes WHERE owner_id = ?", (user["id"],)).fetchall()
    return render_template("index.html", user=user, notes=notes, prefs=load_prefs())


@app.route("/notes/new", methods=["POST"])
def new_note():
    user = current_user()
    if not user:
        return redirect("/login")
    db = get_db()
    db.execute("INSERT INTO notes (owner_id, title, body) VALUES (?, ?, ?)",
               (user["id"], request.form["title"], request.form["body"]))
    db.commit()
    return redirect("/")


@app.route("/notes/<note_id>")
def view_note(note_id):
    note = get_db().execute("SELECT * FROM notes WHERE id = " + note_id).fetchone()
    if note is None:
        return "Note not found", 404
    return render_template("note.html", note=note, user=current_user())


@app.route("/notes/<int:note_id>/delete", methods=["GET", "POST"])
def delete_note(note_id):
    db = get_db()
    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    return redirect("/")


@app.route("/search")
def search():
    q = request.args.get("q", "")
    rows = get_db().execute(
        "SELECT id, title FROM notes WHERE title LIKE '%" + q + "%'").fetchall()
    items = "".join(f"<li><a href='/notes/{r['id']}'>{r['title']}</a></li>" for r in rows)
    return render_template_string(f"""
        {{% extends "base.html" %}}
        {{% block content %}}
        <h2>Results for: {q}</h2>
        <ul>{items}</ul>
        {{% endblock %}}
    """, user=current_user())


# --------------------------------------------------------------------------
# tools
# --------------------------------------------------------------------------
@app.route("/tools", methods=["GET", "POST"])
def tools():
    output = None
    if request.method == "POST":
        tool = request.form.get("tool")
        if tool == "ping":
            host = request.form["host"]
            output = subprocess.check_output(f"ping -c 1 {host}", shell=True,
                                             stderr=subprocess.STDOUT).decode()
        elif tool == "calc":
            output = str(eval(request.form["expression"]))
        elif tool == "preview":
            url = request.form["url"]
            output = urllib.request.urlopen(url).read(2000).decode(errors="replace")
    return render_template("tools.html", output=output, user=current_user())


# --------------------------------------------------------------------------
# files
# --------------------------------------------------------------------------
@app.route("/files", methods=["GET", "POST"])
def files():
    if request.method == "POST":
        upload = request.files["file"]
        upload.save(os.path.join(app.config["UPLOAD_FOLDER"], upload.filename))
    names = os.listdir(app.config["UPLOAD_FOLDER"])
    return render_template("files.html", files=names, user=current_user())


@app.route("/download")
def download():
    name = request.args.get("name")
    return send_file(os.path.join(app.config["UPLOAD_FOLDER"], name))


# --------------------------------------------------------------------------
# admin
# --------------------------------------------------------------------------
@app.route("/admin")
def admin():
    if request.cookies.get("is_admin") != "1":
        return "Admins only", 403
    users = get_db().execute("SELECT id, username, password, is_admin FROM users").fetchall()
    return render_template("admin.html", users=users, user=current_user())


@app.errorhandler(Exception)
def handle_error(e):
    import traceback
    return "<pre>" + traceback.format_exc() + "</pre>", 500


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000, debug=True)
