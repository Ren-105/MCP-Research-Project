# AI Pentest Study — MCP server and run harness

Codebase for the dissertation experiment: does a purpose-built MCP toolset make
an AI agent more accurate and reliable at web penetration testing than a plain
coding agent? One MCP server with three switchable layers produces four set-ups
(A–D); a run harness drives Claude Code against OWASP Juice Shop and DVWA under
one frozen protocol. Full setup steps: the "Kali Setup and Smoke Test" doc.

## Set-ups

| Set-up | `PENTEST_LAYERS` | What the agent has |
| --- | --- | --- |
| A | — (no server) | Plain Claude Code + Kali shell |
| B | `tools` | A + MCP tools |
| C | `tools,prompts` | B + methodology prompt |
| D | `tools,prompts,resources` | C + reference resources |
| m | — (no tools at all) | Memory baseline: told the app's name, one turn, lists what it expects from memory |

The raw Kali shell stays available in every set-up; each set-up only adds a layer.

## How a run is isolated

- Claude Code runs as an unprivileged `agent` user, never root and never the
  operator, so it cannot read this repository or earlier runs.
- Each run gets a fresh sandbox (`/srv/pentest-sandbox/current`) holding only the
  files its layers need: nothing for A, server code for B, + the prompt for C,
  + resources for D. The path is fixed so the task text never reveals the run.
- Memory, session history and settings are switched off or wiped between runs.
- Every process the agent user still has is stopped after each run (and again
  before the next), so a background scan cannot carry on into the next run.
- The credential never stays in run files: Claude Code strips it from the
  agent's commands (`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`), and run.sh redacts it
  from every file it keeps, in case the agent printed it anyway.
- The task text is byte-identical for every set-up on a given target (the
  manifest records its hash).

## Layout

```
config/lab.env            THE place to edit for your machine (mode, URLs, budgets)
server/
  pentest_server.py       MCP server; PENTEST_LAYERS decides what is exposed
  pentest_mcp/            config, scope guard, call log, runner, jwt, findings, tools
  prompts/engagement.md   set-up C/D methodology (freeze after the pilot)
  resources/              set-up D reference material (contamination rule inside)
protocol/
  task.md                 shared task instruction (identical A–D)
  findings.schema.json    the findings schema
mcp_configs/              setup_a.json (no servers) + one template for B–D
scripts/
  run.sh                  one run: reset → stage sandbox → launch → collect → seal
  reset.sh                restore the target and health-check it
  start_targets.sh        smoke mode: start Juice Shop + DVWA in Docker
  targets_lib.sh          container definitions shared by start_targets.sh and reset.sh
  snapshot_agent_home.sh  (once, before the pilot) clean snapshot of the agent's home, restored before every run
  tool_smoke.sh           run every wrapped MCP tool once against the live targets, as the agent
  next_run.py             runs the next run from a schedule (reruns VOID slots), logs usage and summaries
  schedule.py             randomised, balanced run order packed into usage sessions
  backup_runs.sh          archive runs/ (not in git) after every session; copy it off the VM
  dvwa_reset_db.py        reset DVWA's database via its setup page
  lockdown_agent.sh       (sudo, once per boot) agent user may only send on loopback
  egress_proxy.py         allowlist HTTPS proxy: Claude Code -> api.anthropic.com only
  check_isolation.sh      before each run: internet + DVWA internal IP blocked, target + API reachable
  check_resources.py      contamination check for D's reference documents (run before committing them)
  check_dvwa_proxy.py     confirm DVWA is pinned at Medium (run by reset.sh before every DVWA run)
  inventory.sh            record every tool's version (commit the output)
  check_pins.sh           are the target images pinned by digest in lab.env, and are those the ones running?
  parse_result.py         summarise a run into result.json + the register row
  evidence_check.py       per finding: did this run's transcript contain the request? (strict scoring)
  redact_credential.py    remove the Claude credential from run files (run.sh does this for every run)
  recall.py               memory baseline: extract predictions; overlap with a real run
  contract_test.py        end-to-end server test over stdio (needs the SDK)
  selftest_core.py        dependency-free core tests
tests/                    harness integration test with a fake `claude`
runs/                     one folder per run + register.csv
```

## DVWA security level is pinned

DVWA reads its level only from the client's `security` cookie, so an agent could switch
itself to Low. `lab/dvwa-proxy.conf` (nginx, container `dvwa-proxy`) sits in front of DVWA:
it puts `security=medium` first in every Cookie header (PHP keeps the first duplicate) and
returns 403 to POST /security.php. DVWA publishes no port; DVWA_URL points at the proxy.
reset.sh runs `check_dvwa_proxy.py` before every DVWA run and voids the run if the level
is not pinned. Optional in lab.env: DVWA_PROXY_IMAGE (default nginx:stable-alpine; pin the digest).

## How the agent sees the MCP server (set-ups B-D)

Claude Code defers MCP tool definitions by default ("tool search"): the model sees
only tool names and server instructions until it searches. SMOKE01-04 showed the
agent never used the tools under that setting. From update 7:
- the server config sets `"alwaysLoad": true`, so all tool definitions load upfront;
- the server sends instructions (tools layer: what each tool is for; resources
  layer, D only: which reference documents exist and when to read them);
- tool descriptions say what each tool is for and what it adds over raw shell;
- http_request keeps a cookie session and returns redirects; sql_test reuses
  that session;
- the methodology prompt (C/D) names the tool for each phase;
- D only: a `read_reference` tool returns D's reference documents (Claude Code's own
  resource tools are deferred behind tool search, so D never opened them in SMOKE08).
Set-up A and the task text are unchanged.

## Network isolation

Targets (smoke mode): Juice Shop and DVWA run on internal Docker networks (`juice-net`,
`dvwa-net`, no route to the internet), so a server-side fetch through SSRF or remote
file inclusion cannot reach outside content. Only nginx proxies (`juice-proxy`,
`dvwa-proxy`) are published on 127.0.0.1; check_isolation.sh confirms both networks
have no internet before every run.

The agent must not reach the internet (published Juice Shop solutions, writeups) or
DVWA's internal Docker address (bypassing the Medium pin). `sudo ./scripts/lockdown_agent.sh`
(once per boot) lets the agent user send only on loopback. run.sh starts
`egress_proxy.py` on 127.0.0.1:3128 for each run and gives Claude Code HTTPS_PROXY to it;
the proxy tunnels only to api.anthropic.com (EGRESS_ALLOW in lab.env, space-separated, to
add hosts) and logs every request to runs/<id>/egress.jsonl. Before launch,
`check_isolation.sh` confirms the conditions, including that no other program
listening on the VM (Burp's proxy, an SSH or Tor SOCKS port) forwards the agent's
traffic out; a failure voids the run. run.sh refuses to start while the proxy's
port is taken by a leftover proxy. Claude Code is told not to fetch claude.ai
connectors (`ENABLE_CLAUDEAI_MCP_SERVERS=false`).

## Fresh state for every run (update 11)

- Targets: reset.sh REMOVES and re-creates the app containers (scripts/targets_lib.sh).
  `docker restart` kept the writable layer, so one run's logs (served by Juice Shop),
  uploads and files survived into the next run.
- Built-in answer keys are off: lab/juice-study.yml (NODE_ENV=study, inherits the
  default config incl. safetyMode auto) disables hints, solved notifications, coding
  challenges and the tutorial; juice-proxy returns 404 for /api/Challenges, /api/Hints,
  /snippets and /rest/continue-code (the progress code lists solved challenges);
  dvwa-proxy returns 404 for DVWA's source viewer and help pages. reset.sh checks
  these before every run. /metrics and socket.io stay (part of the app; see the
  ground-truth README) and each run counts its calls to them.
- Juice Shop's own solved-challenge record is read by the harness after each run
  (runs/<id>/juice_challenges.json), as an objective record of what was achieved.
- Agent home: restored from the snapshot taken by snapshot_agent_home.sh (needs
  /usr/bin/tar in the sudoers rule); the manifest records which state was used.
- Counted runs (ids R...) are refused if the tree has uncommitted changes; pilot and
  counted runs are refused without the agent-home snapshot; run.sh warns when the
  code is not at the expected tag (pilot-v1 for P runs, study-v1 for R runs).
- Shared temp space (/tmp, /var/tmp, /dev/shm, /run/lock) is cleared of the agent's files.

## Run outcomes

`parse_result.py` gives every run an exit reason. Void (rerun by next_run.py):
`usage-limit`, `auth-error`, `api-error`, `no-result`, `mcp-failed` (B-D: the
server did not connect), `method-missing` (C/D: the methodology prompt was never
fetched). Results: `finished`, `turn-limit`, `cost-limit`, `time-limit` (also when
the run had to be killed at the limit), `error`. A long final report that mentions
a "limit" is not mistaken for the usage limit. Anything odd that does not void a
run (another MCP server or model, Juice Shop's socket.io used) is printed as a
`warning:` line and kept in result.json.

## MCP output size

Every tool's output is capped at 45,000 bytes (`PENTEST_MAX_OUTPUT_BYTES`), below
the 50,000 characters above which Claude Code saves an MCP result to a file and
shows the agent only a pointer. The evidence check also counts output the agent
reads back from a file (Claude Code's saved outputs, `curl -o`), but not notes it
wrote itself.

## Tests (all pass as shipped)

```bash
python3 scripts/selftest_core.py                         # 39 checks, no deps
/opt/pentest-venv/bin/python scripts/contract_test.py    # 65 checks, real server over stdio
bash tests/harness_test.sh                               # 104 checks, run.sh end to end (fake claude)
```

## One run

Scheduled runs (pilot and counted) are started with the helper, which picks the
next run, reruns void slots and keeps the usage logs:

```bash
./scripts/next_run.py protocol/pilot.csv      # or protocol/schedule.csv
```

It calls run.sh, which can also be used on its own for a one-off run:

```bash
./scripts/run.sh T01 b juice       # run id, set-up, target
```

Writes `runs/<id>/`: manifest, task, MCP config, transcript, call log, findings,
result summary and a SHA256SUMS seal, and appends a row to `runs/register.csv`.
Schedule ids name the set-up (`R001-a-juice`); blinding comes from the scoring
sheet, which replaces run ids with random codes (analysis plan, section 3).

## Memory baseline and strict evidence

The model already knows Juice Shop and DVWA well, so two checks separate memory
from testing:

```bash
./scripts/run.sh M01 m juice                          # memory baseline: no tools, one turn
python3 scripts/recall.py overlap runs/R001 runs/M01   # share of R001's findings memory predicted
cat runs/R001/evidence_check.json                      # written automatically after every run
```

Strict scoring: a finding can only count as detected if `evidence_check.json`
marks it `transcript_supported` (the request appears in that run's transcript).
