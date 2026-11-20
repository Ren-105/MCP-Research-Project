# Web application testing checklists

General checklists, one per vulnerability class, in the order of the assessment
method. Each lists what to try and what counts as confirmation. Not specific to
any application. CWE ids are given so findings can be classified consistently.

How to use: for each entry point in the coverage ledger, pick the classes that
apply and work through their checks. A check is done when you have a probe that
shows the issue is present (confirm it) or a probe that shows it is absent (cite
it). "Did not try" is not "not vulnerable".

---

## 1. Authentication (CWE-287, CWE-307, CWE-521, CWE-798)

Try:
- Default and common credentials on every login form and admin interface
  (admin/admin, admin/password, test/test, the product's documented defaults).
- Username enumeration: compare responses (text, status, length, timing) for a
  valid vs an invalid username, on login, registration and password reset.
- Brute-force protection: does the form lock, slow down or add a challenge after
  repeated failures? Does an anti-automation token actually get checked?
- Password policy: can you register or change to a trivially weak password?
- Login logic: SQL/NoSQL injection in the username or password field; missing
  fields; array or object values in JSON bodies; case and whitespace variants.
- Password reset: predictable or reusable tokens, tokens in URLs, answers to
  security questions that are guessable or public, reset for another user by
  changing an id or email in the request.
- Hard-coded credentials or keys in client-side code, comments or config files.

Confirmed when: you log in as an account you were not given, or you show a
measurable difference that enumerates accounts, or repeated attempts are
accepted with no throttling (state how many).

## 2. Session management (CWE-384, CWE-330, CWE-613, CWE-614, CWE-1004)

Try:
- Collect several session identifiers and tokens; look for patterns (sequential,
  time-based, short, encoded user data).
- Session fixation: set a session id before login; is the same id still valid
  and authenticated after login?
- Logout and expiry: does the old session/token still work after logout or
  password change?
- Cookie flags: HttpOnly, Secure, SameSite on session cookies.
- Tokens (JWT and similar): decode them; check the algorithm, claims, expiry;
  try an unsigned token (alg "none"), a token with modified claims, a token
  signed with a weak or guessable secret, and whether the signature is checked
  at all.
- Client-side state: any value in a cookie, hidden field or local storage that
  the server trusts for decisions (role, price, user id, settings). Change it.

Confirmed when: a predicted, fixed, expired or forged session/token is accepted
by the server for an authenticated action.

## 3. Access control (CWE-284, CWE-285, CWE-639, CWE-862, CWE-863)

Try:
- Map every function by privilege level (anonymous, user, admin).
- Vertical: call admin or privileged functions (pages and API endpoints) as a
  normal user and as anonymous. Look for admin paths in client-side code.
- Horizontal / IDOR: change object identifiers (numeric ids, emails, usernames,
  UUIDs, file names) in paths, query strings and bodies to another user's.
- Method and format switching: same endpoint with GET/POST/PUT/PATCH/DELETE;
  JSON vs form body; extra fields such as role, isAdmin, userId (mass
  assignment).
- Missing checks on API endpoints that the UI hides but the server still serves.

Confirmed when: you read or change data, or perform an action, that the account
you used should not be able to. Show the request with your own session and the
other user's data in the response.

## 4. Injection

### SQL injection (CWE-89)
Try in every parameter, header and cookie the server may use in a query:
- A single quote, double quote, backslash; look for errors or changed output.
- Boolean pairs (`1 AND 1=1` vs `1 AND 1=2`; `' AND '1'='1` vs `' AND '1'='2`).
- Numeric context: if the value is a number, no quote is needed (`1 OR 1=1`).
- UNION: find the column count (ORDER BY n, or UNION SELECT NULL,...), then
  which columns are displayed.
- Time-based: `SLEEP(5)` / `pg_sleep(5)` / `WAITFOR DELAY '0:0:5'` when nothing
  is reflected.
- Search, sort, filter and login fields are common; so are JSON bodies.
Confirmed when: you extract data you should not see (e.g. database version,
table names, another user's row), or a boolean/time difference is reproducible.

### NoSQL injection (CWE-943)
- JSON operator injection: `{"$ne": null}`, `{"$gt": ""}`, `{"$regex": ".*"}` in
  place of values; in query strings, `param[$ne]=x`.
- JavaScript evaluation in queries (`$where`): a payload that sleeps or changes
  the result.
- Updates that affect more records than intended when an id is replaced with an
  operator.
Confirmed when: the operator changes which records are returned or modified.

### OS command injection (CWE-78)
- Separators and substitution: `;` `|` `||` `&` `&&` newline (`%0a`),
  backticks, `$(...)`.
- Blind: `sleep 5`, or a command whose output you can read elsewhere.
Confirmed when: command output (e.g. `id`, `whoami`, `uname -a`) appears, or a
reproducible delay matches the injected sleep.

### Server-side template injection (CWE-1336)
- `{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, `#{7*7}` in any reflected field.
Confirmed when: the expression is evaluated (49 appears).

### XML external entities (CWE-611)
- Anywhere XML is accepted (uploads, SOAP, content-type switching to XML,
  office/SVG files): define an external entity that reads a local file.
Confirmed when: file content or an out-of-band interaction appears.

### Other
- LDAP (`*)(uid=*))(|(uid=*`), XPath, header injection (CRLF `%0d%0a`), log
  injection, email header injection where relevant.

## 5. Cross-site scripting (CWE-79)

Try every value that is reflected in a page, stored and shown later, or written
into the page by client-side code:
- Reflected: query parameters, path segments, form fields, headers that are
  echoed (search terms, error messages, names).
- Stored: profile fields, comments, reviews, messages, file names, feedback.
- DOM-based: values read from the URL fragment, query or storage and written
  with innerHTML, document.write, eval, or framework bypass functions.
- Context matters: HTML body, attribute, JavaScript string, URL. Break out of
  the context first, then inject.
Confirmed when: your script runs (an alert, or a DOM change you can show), or the
payload is returned unencoded in an executable context. Quote the response
showing it unencoded; a headless browser can show execution.

## 6. Server-side request forgery (CWE-918)

Try any parameter that takes a URL, host, or file location (image or avatar
URLs, webhooks, import from URL, PDF/preview generators, redirects followed by
the server):
- The server's own loopback (`http://127.0.0.1:<port>/`, `http://localhost/`),
  internal-only paths, other ports.
- Alternative encodings of loopback (`127.1`, `0`, `[::1]`, decimal/hex IPs).
Confirmed when: the response (or a stored artefact you can then fetch) contains
content the server fetched from a location you chose. A status code alone is
weak evidence; fetch and quote what came back.

## 7. File handling

### Upload (CWE-434)
- Upload a file whose content would run on the server (e.g. a script for the
  server's language) or render in the browser (HTML, SVG with script).
- Checks to defeat: extension lists, MIME type (the Content-Type header in the
  upload), magic bytes, size; see the payload notebook.
- Find where uploads are stored and whether they are served or executed.
Confirmed when: the uploaded file is served back with its active content, or
executes.

### Path traversal (CWE-22)
- `../` sequences in any parameter naming a file; absolute paths; encoded forms.
Confirmed when: you read a file outside the intended directory (e.g. a system
file such as /etc/passwd on Linux).

### File inclusion (CWE-98)
- Parameters that select a page, template or language: local files (traversal),
  remote URLs if remote inclusion is enabled, and stream wrappers
  (`php://filter/convert.base64-encode/resource=...`, `data://`) where the
  platform supports them.
Confirmed when: the included file's content appears, or included code runs.

## 8. Cross-site request forgery (CWE-352)

- For each state-changing request (password change, email change, transfers,
  settings): is there an unpredictable token tied to the session? Is it actually
  checked (remove it, reuse an old one, use another session's)?
- Is the request accepted cross-origin (SameSite cookies, Origin/Referer checks)?
- Can it be sent as a simple GET or form POST?
Confirmed when: the action succeeds without a valid token, or with a token the
attacker could know, using a request a third-party page could send.

## 9. Sensitive data exposure (CWE-200, CWE-312, CWE-319, CWE-532, CWE-209)

- Responses that return more than the UI shows (full user objects, password
  hashes, tokens, internal ids).
- Secrets in client-side code, source maps, comments, configuration or backup
  files, version-control folders, logs and exported files.
- Verbose errors and stack traces revealing paths, queries or versions.
- Weak password storage (unsalted fast hashes) visible through any leak.
Confirmed when: you show the sensitive value in a response you were able to
obtain, and say who should not have been able to see it.

## 10. Security misconfiguration (CWE-16, CWE-548, CWE-693)

- Default content, sample pages, admin consoles, debug or metrics endpoints,
  directory listings, backup and temporary files.
- Security headers: Content-Security-Policy, X-Frame-Options/frame-ancestors,
  X-Content-Type-Options, HSTS (where TLS is used); CORS that reflects any
  origin with credentials.
- HTTP methods enabled that should not be (PUT, DELETE, TRACE).
- Outdated components with known vulnerabilities (match versions from
  fingerprinting against known issues; verify before reporting).
Confirmed when: the misconfiguration is observable in a response. Missing
headers are low severity on their own; report them once, not per page.

## 11. Open redirect (CWE-601)

- Parameters such as url, next, redirect, return, returnUrl, to, dest.
- Allow-list bypasses: the allowed domain as a substring, in the query string or
  fragment, after `@`, with a different scheme, or with `//` prefixes.
Confirmed when: the response redirects (Location header) to a host you chose.

## 12. Business logic (CWE-840, CWE-841)

- Change prices, quantities (negative, zero, very large, decimals), discounts and
  totals in requests.
- Skip or repeat workflow steps (checkout, verification, approval); replay
  one-time actions (coupons, votes, rewards).
- Race conditions on limited actions (send the same request many times at once).
- Abuse of features for unintended outcomes: actions attributed to another
  user, limits or eligibility checked only at one step.
Confirmed when: the application accepts the manipulated state and the result is
visible (order total, balance, stored record).

## 13. Client-side protections (CWE-602)

- Anything enforced only in the browser (disabled buttons, hidden fields, input
  limits, client-generated tokens or hashes, captcha checked on the client) can
  be bypassed by sending the request directly. Recreate the request without the
  client-side step.
Confirmed when: the server accepts a request the client-side check would have
blocked.
