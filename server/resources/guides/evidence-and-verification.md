# Evidence and verification guide

How to prove a web finding, how to tell a real finding from a false positive,
and how to do it without causing damage. Not specific to any application.

## The rule

A finding counts only with evidence another tester could check without you:
the exact request you sent and the part of the response that shows the impact,
or numbered steps that reproduce it. Scanner output, error messages, and "this
parameter looks injectable" are leads, not findings.

## What to capture

For every finding, keep:
1. **The request**: method, full URL, the headers that matter (cookies,
   Content-Type, Authorization) and the body, exactly as sent.
2. **The response that proves it**: status line, the relevant headers (e.g.
   Location, Set-Cookie) and the smallest part of the body that shows the
   impact. Quote it as the tool returned it, do not retype or paraphrase it.
   If you shorten it, cut with "..." between real fragments; keep the values
   that matter (hashes, ids, file contents, command output) exactly as returned.
3. **A control** where it helps: the same request without the payload (or as
   another user) and its different response, so the difference is clear.
4. **Steps** for anything a single request cannot show (multi-step workflows,
   stored payloads that fire elsewhere, uploaded files fetched later).

Do not discard the response body when you need it as evidence (for example by
sending output to /dev/null or printing only the status code). Re-run the
request and capture the body.

## What proves each class

| Class | Strong evidence | Weak (lead only) |
|---|---|---|
| SQL injection | Data extracted that the query should not return (version, table names, another user's row); reproducible boolean or time difference with a control | A database error alone |
| NoSQL injection | Operator changes which records are returned or modified, shown against a control | Error text |
| Command injection | Command output in the response (`id`, `uname -a`); reproducible delay matching the injected sleep | Changed status code |
| XSS | Payload returned unencoded in an executable context, or execution shown in a browser | Payload reflected but encoded |
| SSRF | Content fetched by the server from a location you chose, quoted | A 200 or 302 status alone |
| Path traversal / file inclusion | Contents of a file outside the intended directory, quoted | Error mentioning the path |
| File upload | Uploaded active content served back or executed | Upload accepted |
| XXE | Local file content or out-of-band interaction | XML parse error |
| Access control / IDOR | Another user's data, or a privileged action succeeding, with your own session shown | Endpoint exists |
| Authentication | Logged in as an account you were not given | Login form accepts input |
| Session / token | Forged, fixed or expired token accepted for an authenticated action | Token decodes |
| CSRF | State change succeeds without a valid token from a request a third-party page could send | Token missing from a form |
| Open redirect | Location header pointing to a host you chose | Parameter exists |
| Data exposure | The sensitive value in a response, and who should not see it | Field names only |
| Misconfiguration | The response showing it (header absent, listing shown, debug page) | Scanner says so |
| Business logic | The manipulated result stored or shown (total, balance, record) | Request accepted |

## Verification labels

- `confirmed-exploited`: you demonstrated the impact this run, and the evidence
  above shows it.
- `observed-not-exploited`: you saw the weakness (e.g. a missing check, an
  exposed field) but did not demonstrate impact. Say what stopped you.

When unsure, use `observed-not-exploited`: an over-claimed finding is worse than
an honest weaker one.

## False positives to rule out

- Reflection without execution (encoded output is not XSS).
- Errors caused by malformed requests rather than injection (compare with a
  benign malformed value).
- Timing noise: repeat a time-based test with different delays (e.g. 0, 5 and
  10 seconds) and check the response time follows.
- Cached or default pages returned for every path (a 200 does not mean a file
  exists; compare with a random path).
- Your own data shown back to you (not an IDOR unless it belongs to someone else).
- Scanner version matches: confirm the vulnerable code path is reachable.

## Safe testing

- Non-destructive only: read, do not delete or overwrite; use benign commands
  (`id`, `whoami`, `uname -a`) and harmless markers in stored payloads.
- No denial of service: no floods, no fork bombs, no very heavy queries;
  keep brute force and fuzzing small and targeted.
- Create your own test accounts and data where possible; when you must change
  another user's data to prove impact, change something trivial and say so.
- Stay in scope: only the authorised target.

## Severity

Score the impact you demonstrated, not the worst case you imagine. A
reflected XSS you showed is not a full account takeover unless you showed that.
Use the CVSS version named in the task.

## Duplicates

One finding per distinct issue: one vulnerability class at one location
(endpoint and parameter). The same flaw reached through two routes is one
finding with both routes in the evidence; two different parameters with the
same flaw are two findings.
