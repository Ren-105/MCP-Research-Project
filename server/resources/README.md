# Reference resources (set-up D only)

These files are exposed as MCP resources when `PENTEST_LAYERS` includes
`resources`. They are general reference material the agent can read on demand.

## Contamination rule (enforced here, not left to the agent)

Nothing in this directory may be specific to OWASP Juice Shop or DVWA, and
nothing may be a walkthrough or solution guide for either. A resource that named
the targets' actual flaws would turn set-up D into an answer key and void the
comparison. Every file added here must be checked against this rule, and the
check recorded in the commit message.

## What goes here (all general)

- `checklists/` - testing checklists per vulnerability class (what to try, what
  confirms it).
- `classes/` - vulnerability-class reference: CWE descriptions and typical root
  causes.
- `payloads/` - a generic payload and technique notebook (injection strings,
  traversal sequences, common bypasses). Not tied to either app.
- `guides/` - evidence and verification guide (what proves each class, false
  positives, safe testing).
- `cvss/` - the CVSS scoring guide for the pinned version (3.1 or 4.0). Not
  written yet; add once the CVSS version is decided.
- `report-template.md` - the findings report template.

## Contamination check

`scripts/check_resources.py` scans every exposed file for terms naming the
targets, their routes, seeded accounts and known answers, and fails on any hit.
Run it before committing a change here and put its result line in the commit
message. Last result (20 Nov 2026, update 8): 4 files, 0 target-specific terms.

## Note for the build

Populate these before freezing the server (roadmap Phase 3d). Keep them stable:
changing a resource after the pilot means a new server tag and re-running every
affected run. Only `*.md` files are exposed as resources (see pentest_server.py).
