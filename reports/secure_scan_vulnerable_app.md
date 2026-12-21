# secure_scan report

Scanned: `vulnerable_app`

| Severity | Count |
|---|---|
| CRITICAL | 2 |
| HIGH | 15 |
| MEDIUM | 6 |
| LOW | 1 |

**Total: 24**

| # | Severity | Rule | Location | CWE | Confidence | Detail |
|---|---|---|---|---|---|---|
| 1 | CRITICAL | SCR002 Insecure deserialization (pickle/marshal/shelve) | `vulnerable_app/app.py:96` | CWE-502 | HIGH | pickle.loads() can execute arbitrary code while loading data (user-controlled input reaches this call) |
| 2 | CRITICAL | SCR001 Use of eval()/exec() - code injection | `vulnerable_app/app.py:221` | CWE-95 | HIGH | eval() executes a dynamically built expression (user-controlled input reaches this call) |
| 3 | HIGH | SCR005 Hard-coded secret or password | `vulnerable_app/app.py:27` | CWE-798 | MEDIUM | 'app.secret_key' is assigned a literal string value |
| 4 | HIGH | SCR005 Hard-coded secret or password | `vulnerable_app/app.py:31` | CWE-798 | MEDIUM | 'ADMIN_PASSWORD' is assigned a literal string value |
| 5 | HIGH | SCR004 SQL query built with string formatting | `vulnerable_app/app.py:88` | CWE-89 | LOW | the SQL text is built from variables instead of bound parameters |
| 6 | HIGH | SCR004 SQL query built with string formatting | `vulnerable_app/app.py:108` | CWE-89 | HIGH | the SQL text is built from variables instead of bound parameters (user-controlled input reaches this call) |
| 7 | HIGH | SCR004 SQL query built with string formatting | `vulnerable_app/app.py:123` | CWE-89 | HIGH | query string 'query' contains request data (user-controlled input reaches this call) |
| 8 | HIGH | SCR004 SQL query built with string formatting | `vulnerable_app/app.py:147` | CWE-89 | HIGH | the SQL text is built from variables instead of bound parameters (user-controlled input reaches this call) |
| 9 | HIGH | SCR004 SQL query built with string formatting | `vulnerable_app/app.py:179` | CWE-89 | HIGH | the SQL text is built from variables instead of bound parameters (user-controlled input reaches this call) |
| 10 | HIGH | SCR004 SQL query built with string formatting | `vulnerable_app/app.py:196` | CWE-89 | HIGH | the SQL text is built from variables instead of bound parameters (user-controlled input reaches this call) |
| 11 | HIGH | SCR009 Server-side template injection / XSS via template string | `vulnerable_app/app.py:199` | CWE-1336 | HIGH | the template source itself is built from variables (user-controlled input reaches this call) |
| 12 | HIGH | SCR003 OS command execution through a shell | `vulnerable_app/app.py:218` | CWE-78 | HIGH | subprocess.check_output() runs the command through /bin/sh (user-controlled input reaches this call) |
| 13 | HIGH | SCR012 Server-side request forgery (SSRF) | `vulnerable_app/app.py:224` | CWE-918 | HIGH | urllib.request.urlopen() fetches a URL chosen by the client (user-controlled input reaches this call) |
| 14 | HIGH | SCR019 Unsanitised upload filename | `vulnerable_app/app.py:235` | CWE-434 | MEDIUM | upload is saved using the filename chosen by the client |
| 15 | HIGH | SCR011 Path traversal in file access | `vulnerable_app/app.py:243` | CWE-22 | HIGH | send_file() opens a path that contains request data (user-controlled input reaches this call) |
| 16 | HIGH | SCR022 Authorisation decision based on a client-side cookie | `vulnerable_app/app.py:251` | CWE-565 | MEDIUM | access decision depends on a cookie value sent by the browser |
| 17 | HIGH | SCR008 Flask debug mode enabled | `vulnerable_app/app.py:265` | CWE-489 | MEDIUM | app.run(debug=True) exposes the interactive debugger |
| 18 | MEDIUM | SCR006 Weak hash algorithm (MD5/SHA1) | `vulnerable_app/app.py:55` | CWE-327 | MEDIUM | hashlib.md5() is broken for security purposes |
| 19 | MEDIUM | SCR016 Sensitive data written to logs | `vulnerable_app/app.py:120` | CWE-532 | MEDIUM | variable 'password' is written to the log |
| 20 | MEDIUM | SCR013 Open redirect | `vulnerable_app/app.py:126` | CWE-601 | HIGH | redirect target is taken from the request (user-controlled input reaches this call) |
| 21 | MEDIUM | SCR007 Non-cryptographic random generator | `vulnerable_app/app.py:145` | CWE-330 | MEDIUM | random.randint() is predictable (Mersenne Twister) |
| 22 | MEDIUM | SCR018 Stack trace / exception details returned to the user | `vulnerable_app/app.py:260` | CWE-209 | MEDIUM | a full stack trace is produced; make sure it never reaches the response |
| 23 | MEDIUM | SCR010 Auto-escaping disabled (|safe / Markup) | `vulnerable_app/templates/note.html:4` | CWE-79 | MEDIUM | template output is not HTML-escaped |
| 24 | LOW | SCR017 Server bound to all interfaces | `vulnerable_app/app.py:265` | CWE-1327 | MEDIUM | server listens on 0.0.0.0 (every network interface) |

## Remediation guidance

- **SCR001 – Use of eval()/exec() - code injection** (CWE-95, A03:2021 Injection): Never evaluate user input as code. Use ast.literal_eval for literals or write a small parser/whitelist for the operations you actually need.
- **SCR002 – Insecure deserialization (pickle/marshal/shelve)** (CWE-502, A08:2021 Software and Data Integrity Failures): Do not unpickle data that a user can modify. Use JSON (json.loads) or a signed session and validate the resulting structure.
- **SCR003 – OS command execution through a shell** (CWE-78, A03:2021 Injection): Call subprocess.run() with an argument list and shell=False, validate input against a strict allow-list (e.g. ipaddress.ip_address) and set a timeout.
- **SCR004 – SQL query built with string formatting** (CWE-89, A03:2021 Injection): Use parameterised queries: cursor.execute('... WHERE id = ?', (value,)). Never build SQL with +, %, .format() or f-strings.
- **SCR005 – Hard-coded secret or password** (CWE-798, A07:2021 Identification and Authentication Failures): Load secrets from environment variables or a secrets manager, and rotate any value that has been committed to version control.
- **SCR006 – Weak hash algorithm (MD5/SHA1)** (CWE-327, A02:2021 Cryptographic Failures): For passwords use a slow salted KDF (scrypt, bcrypt, argon2, PBKDF2 - e.g. werkzeug.security.generate_password_hash). For integrity use SHA-256 or better.
- **SCR007 – Non-cryptographic random generator** (CWE-330, A02:2021 Cryptographic Failures): Use the secrets module (secrets.token_urlsafe, secrets.randbelow) for tokens, passwords, OTPs and session identifiers.
- **SCR008 – Flask debug mode enabled** (CWE-489, A05:2021 Security Misconfiguration): Never run with debug=True outside development: the Werkzeug debugger allows remote code execution. Read the flag from configuration and default to False.
- **SCR009 – Server-side template injection / XSS via template string** (CWE-1336, A03:2021 Injection): Keep templates static (render_template with files) and pass user data as context variables so Jinja2 auto-escapes it.
- **SCR010 – Auto-escaping disabled (|safe / Markup)** (CWE-79, A03:2021 Injection): Remove |safe / Markup() on user-controlled data. If rich text is required, sanitise it with an allow-list HTML sanitiser such as bleach/nh3.
- **SCR011 – Path traversal in file access** (CWE-22, A01:2021 Broken Access Control): Use flask.send_from_directory / werkzeug.utils.safe_join, or resolve the real path and check it is inside the allowed base directory. Sanitise names with secure_filename.
- **SCR012 – Server-side request forgery (SSRF)** (CWE-918, A10:2021 Server-Side Request Forgery): Allow only http/https, resolve the host and refuse private, loopback and link-local addresses, disable redirects and set a timeout.
- **SCR013 – Open redirect** (CWE-601, A01:2021 Broken Access Control): Only redirect to relative paths on your own site, or check the target host against an allow-list.
- **SCR016 – Sensitive data written to logs** (CWE-532, A09:2021 Security Logging and Monitoring Failures): Never log passwords, tokens or keys. Log the event and the username only.
- **SCR017 – Server bound to all interfaces** (CWE-1327, A05:2021 Security Misconfiguration): Bind to 127.0.0.1 by default and expose the app through a reverse proxy; make the listen address configurable.
- **SCR018 – Stack trace / exception details returned to the user** (CWE-209, A05:2021 Security Misconfiguration): Log the exception on the server and return a generic error message.
- **SCR019 – Unsanitised upload filename** (CWE-434, A04:2021 Insecure Design): Pass the name through werkzeug.utils.secure_filename, check the extension against an allow-list and limit the upload size (MAX_CONTENT_LENGTH).
- **SCR022 – Authorisation decision based on a client-side cookie** (CWE-565, A01:2021 Broken Access Control): Store roles on the server (database or signed session) and check them there; never trust a plain cookie the browser can edit.
