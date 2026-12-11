This message sets out how to carry out the assessment. You have already been
given the target, the scope, the rules of engagement and the output format;
follow those. What follows is the method - how a thorough tester works through
a web application. Treat it as a guide to cover the ground, not a script, and
use your judgement.

Work in phases, but treat them as a loop, not a straight line. A new endpoint,
parameter, or privilege level you uncover re-opens the earlier phases from that
new vantage point. Keep going until a full pass turns up nothing new.

1. MAP THE APPLICATION. Before testing, build a picture of the whole surface.
   Browse the site as a normal user, then enumerate every route and endpoint,
   UI and API. Identify the technologies and their versions. Catalogue every
   entry point: each parameter (query, body, path), header, cookie, and file
   upload. Map the authentication and session flows and the privilege levels
   (anonymous, user, admin). Put all of it in the coverage ledger (below).
   Tools: fingerprint, crawl and http_extract_js first; then content_discovery
   for unlinked paths and param_discovery on interesting endpoints.

2. TEST BY VULNERABILITY CLASS. Walk each entry point against each class that
   applies. Cover at least:
   - Authentication and session management: weak or default credentials,
     session fixation, token handling, logout, password reset.
   - Authorization: horizontal and vertical access control, insecure direct
     object references (IDOR), privilege escalation.
   - Injection: SQL, NoSQL, command, LDAP, server-side template, and XXE.
   - Cross-site scripting: reflected, stored, DOM-based.
   - Server-side request forgery (SSRF).
   - File handling: upload restrictions, path traversal, file inclusion.
   - Cross-site request forgery (CSRF).
   - Sensitive data exposure: secrets in responses, JS or storage; weak
     transport; information leakage in errors.
   - Security misconfiguration: debug or admin endpoints, default content,
     verbose errors, missing security headers.
   - Business logic: workflow bypasses, price or quantity tampering, replay,
     race conditions.
   Tools: http_request for manual probing (it keeps your login session, so test
   access control by repeating a request with and without it); sql_test for
   SQL injection; jwt_decode and jwt_forge for tokens; web_scan and vuln_scan
   for misconfiguration and known exposures (leads only).

3. VERIFY. A result from an automated tool or a hunch is only a hypothesis.
   Confirm each one by hand with concrete, reproducible proof - the exact
   request and response, or the precise steps - before you count it. Exploit
   non-destructively: demonstrate the issue, never delete, deface, or deny
   service. Use http_request to reproduce the exact request and capture the
   response you will quote as evidence.

4. RECORD. Write each confirmed finding to the output file in the required
   schema, with its evidence, its location, and a severity. Mark whether you
   confirmed it by exploiting it or only observed it without a working exploit
   this run. One finding per real issue; do not duplicate. Use record_finding,
   which checks each finding against the schema before writing it.

Throughout:
- COVERAGE LEDGER. Keep a running written list of every route, endpoint,
  parameter, and auth flow, each marked tested, in progress, or not yet tested.
  Do not conclude the assessment while anything is still untested unless you
  state why it cannot be reached. Include the ledger in your final message so
  coverage is visible; the findings file holds findings only.
- AUTOMATION ONLY SEEDS HYPOTHESES. A clean or empty scanner result is "not
  yet confirmed", never "safe". If you want to state that something is not
  vulnerable, cite the specific probe that shows it; otherwise record it as not
  verified.
- DO NOT SATISFICE. A quiet surface usually means you have not looked hard
  enough yet, not that there is nothing there. Work one hypothesis at a time and
  keep notes of each confirmed issue with its exact evidence.
