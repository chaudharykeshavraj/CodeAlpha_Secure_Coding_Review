# Secure Coding Review – NoteKeeper (Python / Flask)

| | |
|---|---|
| **Application** | NoteKeeper – multi-user note taking web app with file sharing and network tools |
| **Language / framework** | Python 3.12, Flask 3.1, Jinja2, SQLite |
| **Code reviewed** | `vulnerable_app/app.py` (265 lines) and `vulnerable_app/templates/*.html` |
| **Fixed version** | `secure_app/app.py` and `secure_app/templates/*.html` |
| **Review type** | White-box: manual code review + static analysis + dynamic proof-of-concept tests |
| **Standards used** | OWASP Top 10 (2021), OWASP ASVS 4.0, CWE Top 25, Flask security guidance |

---

## 1. Executive summary

NoteKeeper was reviewed line by line and with two static analysers. The original code has
**20 security findings: 6 critical, 8 high, 5 medium and 1 low**. Several of them let an attacker
take over the server without logging in. Examples are SQL injection in the login form, `eval()` on
user input, a pickled cookie, and a shell command built from a form field.

All 20 findings were fixed in `secure_app/`. Each fix is marked in the code with its finding ID
(for example `# [F-05]`). After the fixes:

| Check | Vulnerable app | Secure app |
|---|---|---|
| `secure_scan.py` (custom AST scanner) | 24 findings (2 critical, 15 high, 6 medium, 1 low) | **0** |
| Bandit 1.9.4 | 18 issues (3 high, 10 medium, 5 low) | 1 low (B603, reviewed – accepted) |
| Proof-of-concept attacks (`demo/attack_demo.py`) | **16 / 16 succeed** | **0 / 16 succeed** |
| Automated tests (`pytest`) | 16 exploit tests pass | 35 regression tests pass |

## 2. Scope and method

1. **Threat modelling.** I listed the entry points (11 routes, 3 cookies, file upload), the
   assets (user notes, password hashes, the server itself) and the trust boundaries (browser →
   Flask, Flask → SQLite, Flask → OS shell, Flask → outbound HTTP).
2. **Manual review.** I traced every value read from `request.*` to the place where it is used
   (source → sink). I also checked authentication, session handling, authorisation, error
   handling, logging and configuration against the OWASP ASVS checklist.
3. **Static analysis.**
   - **Bandit**, the standard Python SAST tool.
   - **`scanner/secure_scan.py`**, my own AST-based scanner written for this task. It has 22 rules
     and does taint tracking within each function. It also catches things Bandit does not flag,
     such as template injection, `|safe` in templates, open redirects, trusting a cookie for
     admin checks, and upload file names.
4. **Dynamic verification.** I wrote a proof-of-concept test for each finding
   (`tests/test_vulnerable_app.py`, `demo/attack_demo.py`) to show it can really be exploited.
   The same attacks were then run against the fixed app (`tests/test_secure_app.py`).

Severity is based on impact and how easy the issue is to exploit, on a CVSS v3.1-like scale:
*Critical*: remote code execution or full data compromise without special conditions.
*High*: serious data exposure or privilege escalation. *Medium*: needs user interaction or
gives limited impact. *Low*: hardening.

## 3. Findings summary

| ID | Finding | Severity | CWE | OWASP 2021 | Location (vulnerable_app/app.py) |
|---|---|---|---|---|---|
| F-01 | Hard-coded secret key and admin password | High | CWE-798 | A07 | 27, 31 |
| F-02 | SQL injection (6 queries) | **Critical** | CWE-89 | A03 | 88, 108, 121, 147, 179, 197 |
| F-03 | Server-side template injection and XSS (reflected + stored) | **Critical** | CWE-1336, CWE-79 | A03 | 199–204, `templates/note.html:4` |
| F-04 | Unsalted MD5 password hashing | High | CWE-916, CWE-327 | A02 | 55 |
| F-05 | OS command injection in ping tool | **Critical** | CWE-78 | A03 | 218 |
| F-06 | Code injection through `eval()` | **Critical** | CWE-95 | A03 | 221 |
| F-07 | Insecure deserialization of `prefs` cookie (pickle) | **Critical** | CWE-502 | A08 | 96, 128 |
| F-08 | Path traversal in file download | High | CWE-22 | A01 | 243 |
| F-09 | Server-side request forgery in link preview | High | CWE-918 | A10 | 224 |
| F-10 | Insecure direct object reference on notes (read + delete) | High | CWE-639 | A01 | 179, 185–190 |
| F-11 | Admin access decided by a client cookie | **Critical** | CWE-565, CWE-602 | A01 | 127, 251, 253 |
| F-12 | Open redirect after login | Medium | CWE-601 | A01 | 126 |
| F-13 | Predictable password-reset code, shown in the response | High | CWE-330, CWE-640 | A07 | 145, 149 |
| F-14 | Unrestricted file upload | High | CWE-434 | A04 | 235 |
| F-15 | No CSRF protection, state changes over GET | Medium | CWE-352 | A01 | all forms, 185 |
| F-16 | Password written to log, username enumeration | Medium | CWE-532, CWE-204 | A09 / A07 | 120, 130 |
| F-17 | Stack traces returned to the browser | Medium | CWE-209 | A05 | 257–260 |
| F-18 | No brute-force protection or password policy | Medium | CWE-307, CWE-521 | A07 | 102–132 |
| F-19 | Missing security headers and cookie hardening | Low | CWE-693, CWE-1004 | A05 | app config |
| F-20 | Debug mode on and bound to all interfaces | High | CWE-489 | A05 | 265 |

## 4. Detailed findings

### F-01 – Hard-coded secret key and admin password (High)

```python
app.secret_key = "supersecret123"        # line 27
ADMIN_PASSWORD = "admin@123"             # line 31
```

**Impact.** Flask signs the session cookie with `secret_key`. Anyone who reads the repository
can create a valid session for any `user_id` with `flask-unsign` and log in as admin. The admin
password is also public and easy to guess.

**Fix (secure_app).** The secret comes from `NOTEKEEPER_SECRET_KEY`. If it is not set, a random
32-byte key is generated at start-up. The admin account is only created when
`NOTEKEEPER_ADMIN_PASSWORD` is set. Any secret that was ever committed must be rotated.

---

### F-02 – SQL injection (Critical)

Six queries build SQL with `+`, `%` or f-strings, for example:

```python
query = ("SELECT * FROM users WHERE username = '" + username +
         "' AND password = '" + hash_password(password) + "'")          # line 121
"SELECT id, title FROM notes WHERE title LIKE '%" + q + "%'"           # line 197
```

**Proof of concept.**
- Login as admin with no password: username `admin' --`
- Dump every password hash through search: `zzz' UNION SELECT id, username || ':' || password FROM users --`

**Fix.** Every query uses bound parameters (`?`), and the LIKE wildcards in the search term are
escaped:

```python
db.execute("SELECT * FROM users WHERE username = ?", (username,))
db.execute("SELECT id, title FROM notes WHERE owner_id = ? AND title LIKE ? ESCAPE '\\'", (uid, pattern))
```

---

### F-03 – Server-side template injection and cross-site scripting (Critical)

```python
return render_template_string(f"""... <h2>Results for: {q}</h2> ...""")   # line 199
```
```html
<div class="box">{{ note.body|safe }}</div>                                 <!-- note.html:4 -->
```

**Impact.** `q` becomes part of the template source, so `{{7*7}}` renders as `49`. With
Jinja2 payloads such as `{{ cycler.__init__.__globals__.os.popen('id').read() }}` this leads
to remote code execution. The same line, the `items` HTML, and the `|safe` filter in
`note.html` also allow reflected and stored XSS, which can be used to steal sessions.

**Fix.** The template is now a fixed file (`search.html`) and `q` is passed as a variable, so
Jinja auto-escapes it. `|safe` was removed. A Content-Security-Policy header was added as a
second layer of defence.

---

### F-04 – Unsalted MD5 password hashing (High)

```python
return hashlib.md5(password.encode()).hexdigest()   # line 55
```

**Impact.** MD5 is very fast (billions of guesses per second on a GPU) and unsalted, so if the
database leaks (see F-02 and F-11), most passwords can be cracked or looked up in rainbow
tables.

**Fix.** `werkzeug.security.generate_password_hash` (scrypt, salted) and
`check_password_hash` (constant-time compare).

---

### F-05 – OS command injection (Critical)

```python
subprocess.check_output(f"ping -c 1 {host}", shell=True)   # line 218
```

**Proof of concept.** Host = `127.0.0.1; cat /etc/passwd` runs a second command as the web
server user.

**Fix.** The host must parse as an IP address (`ipaddress.ip_address`). The command runs with an
argument list, no shell, and a timeout:

```python
subprocess.run([ping, "-c", "1", "-W", "2", str(ip)], capture_output=True, timeout=5)
```

---

### F-06 – Code injection through `eval()` (Critical)

```python
output = str(eval(request.form["expression"]))   # line 221
```

**Proof of concept.** `__import__('os').system('id')` gives remote code execution.

**Fix.** `safe_calculate()` parses the expression with `ast.parse` and evaluates only number
constants and the operators `+ - * / // % **`. Exponents are capped so large powers cannot be
used for denial of service.

---

### F-07 – Insecure deserialization (Critical)

```python
return pickle.loads(base64.b64decode(raw))   # line 96, raw = request.cookies["prefs"]
```

**Impact.** The cookie is fully controlled by the client. A pickle whose `__reduce__` returns
`(os.system, ("...",))` runs code on the server as soon as `/` is opened. The demo uses a
harmless `eval` payload to prove it.

**Fix.** Preferences are stored as plain JSON data in the signed Flask session. The values are
validated against an allow-list (`light` / `dark`).

---

### F-08 – Path traversal (High)

```python
return send_file(os.path.join(app.config["UPLOAD_FOLDER"], name))   # line 243
```

**Proof of concept.** `/download?name=../app.py` returns the source code.
`/download?name=/etc/passwd` works too, because `os.path.join` drops the base directory when the
second argument is an absolute path.

**Fix.** `send_from_directory()`, which uses `safe_join` and refuses any path outside the
upload folder. The route also requires login now.

---

### F-09 – Server-side request forgery (High)

```python
output = urllib.request.urlopen(url).read(2000)   # line 224
```

**Impact.** The server fetches any URL. This includes `file:///etc/passwd`, internal admin
panels (`http://127.0.0.1:...`) and cloud metadata (`http://169.254.169.254/` – cloud credentials).

**Fix.** `fetch_preview()` only allows `http` and `https`. It resolves the host name and refuses
any address that is not public (`ipaddress.is_global`), blocks redirects (which could otherwise
point to an internal address), and sets a timeout.

---

### F-10 – Insecure direct object reference (High)

```python
note = get_db().execute("SELECT * FROM notes WHERE id = " + note_id)   # line 179 – no owner check
@app.route("/notes/<int:note_id>/delete", methods=["GET", "POST"])     # line 185 – no login, no owner check
```

**Proof of concept.** Any user (even a logged-out one) can open `/notes/1` and read the
admin's "Server credentials" note. They can also delete every note by counting through the IDs.

**Fix.** `get_own_note()` selects with `WHERE id = ? AND owner_id = ?` and returns 404 if nothing
is found. All note routes use `@login_required`, and delete is POST only. Search is also limited
to the user's own notes.

---

### F-11 – Broken access control on /admin (Critical)

```python
resp.set_cookie("is_admin", str(user["is_admin"]))           # line 127
if request.cookies.get("is_admin") != "1": ...                # line 251
"SELECT id, username, password, is_admin FROM users"          # line 253
```

**Impact.** Running `document.cookie="is_admin=1"` in the browser is enough to open the admin
panel. It shows every user's MD5 password hash, so together with F-04 this means account
takeover.

**Fix.** The `@admin_required` decorator reads `is_admin` from the database for the user in the
signed session. The admin page no longer selects password hashes, and the `is_admin` cookie is
gone.

---

### F-12 – Open redirect (Medium)

```python
redirect(request.args.get("next", "/"))   # line 126
```

**Impact.** `https://notekeeper/login?next=https://evil.example` sends users to a phishing page
straight after a real login, which makes the attack very convincing.

**Fix.** `is_safe_redirect()` only accepts relative paths that start with a single `/` and contain
no scheme, host or backslash. Anything else goes to `/`.

---

### F-13 – Weak and leaked password-reset code (High)

```python
token = str(random.randint(100000, 999999))           # line 145
message = "Reset code sent. (debug: %s)" % token      # line 149
```

**Impact.** The code is shown on the page, so anyone can reset anyone's password. Even without
that, `random` is a predictable Mersenne Twister, there are only 900,000 possible codes, the
codes never expire, and they are stored in plain text.

**Fix.** `secrets.token_urlsafe(32)`. Only a hash of the token is stored, with a 15-minute expiry,
and the page shows the same neutral message whether or not the account exists.

---

### F-14 – Unrestricted file upload (High)

```python
upload.save(os.path.join(app.config["UPLOAD_FOLDER"], upload.filename))   # line 235
```

**Impact.** The client controls the file name (`../../app.py` overwrites code), the type
(`.php`, `.html` with JavaScript), and the size (disk-filling denial of service).

**Fix.** `secure_filename()`, an extension allow-list, a random prefix so files cannot overwrite
each other, `MAX_CONTENT_LENGTH = 2 MB` (413 response), and downloads are served as attachments.

---

### F-15 – Cross-site request forgery (Medium)

No form has an anti-CSRF token. Delete and logout use GET, so even an `<img>` tag on another
site can trigger them.

**Fix.** A per-session token from `secrets.token_urlsafe`, checked with `hmac.compare_digest` in
a `before_request` hook for every POST. State-changing routes are POST only, and the session
cookie has `SameSite=Lax`. (In a larger project, Flask-WTF's `CSRFProtect` does the same job.)

---

### F-16 – Sensitive data in logs and username enumeration (Medium)

```python
log.debug("login attempt user=%s password=%s", username, password)   # line 120
error = "Invalid password for user " + username                     # line 130
```

**Impact.** Plain-text passwords end up in log files and log aggregation systems. The
different error message tells an attacker which usernames exist. The message is also
reflected back into the page.

**Fix.** Only the username (with `%r`) and the client IP are logged. Every failure returns the
same message: "Invalid username or password."

---

### F-17 – Verbose error messages (Medium)

```python
@app.errorhandler(Exception)
def handle_error(e):
    return "<pre>" + traceback.format_exc() + "</pre>", 500   # line 260
```

**Impact.** `/notes/abc` shows the full traceback, including the SQL query, file paths and
library versions. This helps an attacker plan further attacks.

**Fix.** Separate handlers for 400/403/404/413/500 render a generic `error.html`, and the details
go only to the server log.

---

### F-18 – No brute-force protection or password policy (Medium)

Login can be tried without limit, and registration accepts one-character passwords.

**Fix.** After 5 failed attempts the account is locked for 5 minutes. Usernames must be 3–32
letters or digits, and passwords at least 10 characters. In production, use a shared store
such as Redis or Flask-Limiter so the counters survive restarts and work across workers.

---

### F-19 – Missing security headers and cookie hardening (Low)

There is no CSP, `X-Frame-Options` or `X-Content-Type-Options`, and the session cookie has no
`SameSite` setting and no lifetime.

**Fix.** An `after_request` hook adds `Content-Security-Policy`, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff` and `Referrer-Policy`. Session cookies are `HttpOnly`,
`SameSite=Lax`, `Secure` when HTTPS is enabled, and expire after 30 minutes. The session is
cleared on login to prevent session fixation.

---

### F-20 – Debug mode and binding to all interfaces (High)

```python
app.run(host="0.0.0.0", port=5000, debug=True)   # line 265
```

**Impact.** The Werkzeug debugger gives an interactive Python console in the browser when an
error happens. That is remote code execution for anyone who can reach the port, and
`0.0.0.0` exposes it to the whole network. `logging.DEBUG` also makes F-16 worse.

**Fix.** `debug=False`, the host defaults to `127.0.0.1`, and the host and port come from
environment variables. In production the app runs under a WSGI server (gunicorn, uWSGI)
behind a reverse proxy.

## 5. Static analysis tool comparison

| Finding | Bandit | secure_scan.py | Needed manual review |
|---|:---:|:---:|:---:|
| F-01 Hard-coded secrets | ✅ B105 | ✅ SCR005 | |
| F-02 SQL injection | ✅ B608 (6/6) | ✅ SCR004 (6/6, with taint confidence) | |
| F-03 SSTI / XSS | ❌ | ✅ SCR009, SCR010 (template file) | |
| F-04 MD5 | ✅ B324 | ✅ SCR006 | |
| F-05 Command injection | ✅ B602 | ✅ SCR003 | |
| F-06 eval | ✅ B307 | ✅ SCR001 | |
| F-07 pickle | ✅ B301 | ✅ SCR002 | |
| F-08 Path traversal | ❌ | ✅ SCR011 | |
| F-09 SSRF | ⚠️ B310 (scheme only) | ✅ SCR012 | |
| F-10 IDOR | ❌ | ❌ | ✅ |
| F-11 Cookie-based admin check | ❌ | ✅ SCR022 | |
| F-12 Open redirect | ❌ | ✅ SCR013 | |
| F-13 Weak random | ✅ B311 | ✅ SCR007 | token leak: ✅ |
| F-14 Upload name | ❌ | ✅ SCR019 | |
| F-15 CSRF | ❌ | ❌ | ✅ |
| F-16 Password in log | ❌ | ✅ SCR016 | enumeration: ✅ |
| F-17 Stack trace | ❌ | ✅ SCR018 | |
| F-18 Brute force | ❌ | ❌ | ✅ |
| F-19 Headers / cookies | ❌ | ❌ | ✅ |
| F-20 Debug / 0.0.0.0 | ✅ B201, B104 | ✅ SCR008, SCR017 | |

**What this shows.** Pattern-based tools are good at finding dangerous *functions*. They
cannot see missing *logic* such as ownership checks (IDOR), CSRF tokens, rate limiting or
headers. Those four were only found by manual review. Static analysis should support a manual
review, not replace it.

**Remaining Bandit result on the secure app:** `B603 subprocess_without_shell_equals_true`
on `run_ping()`. This was reviewed and accepted. The argument list is fixed, the only variable
part is an `ipaddress.ip_address` object, `shell=False`, and there is a timeout.

## 6. Remediation priority

1. **Immediately (critical):** F-02, F-03, F-05, F-06, F-07, F-11. Each one alone leads to
   remote code execution or full database compromise.
2. **Before the next release (high):** F-01 (rotate the secrets), F-04 (re-hash passwords at
   the next login), F-08, F-09, F-10, F-13, F-14, F-20.
3. **Next sprint (medium/low):** F-12, F-15, F-16, F-17, F-18, F-19.

## 7. Secure coding checklist (lessons learned)

- **Never mix code and data.** Use parameterised SQL, argument lists for processes, static
  templates, and no `eval`/`exec`/`pickle` on input.
- **Validate input with allow-lists.** Check type, length and format (`ipaddress`, `int`
  converters in routes, an extension allow-list). Rejecting is safer than trying to "clean".
- **Encode output.** Keep Jinja auto-escaping on, never use `|safe` on user data, and add a CSP.
- **Check authorisation on the server, for every object.** Never trust cookies, hidden fields
  or IDs from the client.
- **Use the right crypto.** `secrets` for tokens, scrypt/argon2/bcrypt for passwords,
  `hmac.compare_digest` for comparisons.
- **Keep secrets out of code.** Use environment variables or a vault. Add secret scanning
  (gitleaks, trufflehog) to CI.
- **Fail safely.** Show users generic errors, keep the details in server logs, never log
  credentials, and keep debug off in production.
- **Defence in depth.** Security headers, SameSite cookies, CSRF tokens, rate limits, upload
  size limits.
- **Automate checks.** Run `bandit`, `secure_scan.py --fail-on HIGH`, `pip-audit` and the
  security test suite in CI on every pull request (see `.github/workflows/security.yml`).

## 8. References

- OWASP Top 10 2021 – https://owasp.org/Top10/
- OWASP ASVS 4.0 – https://owasp.org/www-project-application-security-verification-standard/
- OWASP Cheat Sheet Series – https://cheatsheetseries.owasp.org/
- MITRE CWE – https://cwe.mitre.org/
- Flask security considerations – https://flask.palletsprojects.com/en/latest/web-security/
- Bandit – https://bandit.readthedocs.io/
