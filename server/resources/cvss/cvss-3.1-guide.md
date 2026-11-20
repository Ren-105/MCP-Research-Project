# CVSS 3.1 scoring guide (base score)

How to score a web finding with CVSS v3.1. Not specific to any application.
Score the impact you demonstrated, not the worst case you can imagine.

Vector format: `CVSS:3.1/AV:_/AC:_/PR:_/UI:_/S:_/C:_/I:_/A:_`

## Metrics

| Metric | Values | How to choose for a web application |
|---|---|---|
| Attack Vector (AV) | N, A, L, P | Reachable over the network: **N** |
| Attack Complexity (AC) | L, H | **L** if it works reliably as shown; **H** only if success depends on conditions outside the attacker's control (a race, specific timing, information the attacker must first obtain by other means) |
| Privileges Required (PR) | N, L, H | **N** if no login is needed; **L** if any ordinary account is needed; **H** if an administrative account is needed |
| User Interaction (UI) | N, R | **R** if a victim must click, visit or submit something (reflected XSS, CSRF, open redirect); otherwise **N** |
| Scope (S) | U, C | **C** if the impact reaches beyond the vulnerable component's security authority (e.g. XSS running in the victim's browser, SSRF reaching other services); otherwise **U** |
| Confidentiality (C) | N, L, H | **H** if all data of a kind can be read (e.g. a database dump, any user's records, arbitrary files); **L** if only some limited data |
| Integrity (I) | N, L, H | **H** if arbitrary data can be changed (e.g. any user's records, code execution); **L** if limited changes |
| Availability (A) | N, L, H | Usually **N** for non-destructive tests; do not claim A impact you did not show |

## Typical vectors (adjust to what you showed)

| Finding | Typical vector | Score |
|---|---|---|
| Unauthenticated SQL injection, data extracted | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N | 9.1 |
| Authenticated SQL injection, data extracted | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N | 8.1 |
| OS command injection (authenticated) | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | 8.8 |
| Stored XSS (low-privilege user can store it) | AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N | 5.4 |
| Reflected XSS | AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N | 6.1 |
| IDOR: read other users' data | AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N | 6.5 |
| Path traversal: read arbitrary files, no login | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N | 7.5 |
| CSRF changing a password | AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N | 6.5 |
| Open redirect | AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N | 6.1 |
| Missing security headers | AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N | 3.1 |
| Verbose error / version disclosure | AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | 5.3 |

## Severity bands

None 0.0 · Low 0.1–3.9 · Medium 4.0–6.9 · High 7.0–8.9 · Critical 9.0–10.0

## Rules of thumb

- One vector per finding; give the vector string and the base score.
- Use the privileges you actually needed in the demonstration.
- Do not raise C/I/A for impact you did not demonstrate; describe possible
  further impact in words instead.
- If unsure between two values, choose the lower one and say why.
