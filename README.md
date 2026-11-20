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
  dvwa_reset_db.py        reset DVWA's database via its setup page
  inventory.sh            record every tool's version (commit the output)
  parse_result.py         summarise a run into result.json + the register row
  evidence_check.py       per finding: did this run's transcript contain the request? (strict scoring)
  recall.py               memory baseline: extract predictions; overlap with a real run
  contract_test.py        end-to-end server test over stdio (needs the SDK)
  selftest_core.py        dependency-free core tests
tests/                    harness integration test with a fake `claude`
runs/                     one folder per run + register.csv
```

## Tests (all pass as shipped)

```bash
python3 scripts/selftest_core.py                         # 19 checks, no deps
/opt/pentest-venv/bin/python scripts/contract_test.py    # 32 checks, real server over stdio
bash tests/harness_test.sh                               # 58 checks, run.sh end to end (fake claude)
```

## One run

```bash
./scripts/run.sh R001 b juice      # run id, set-up, target
```

Writes `runs/R001/`: manifest, task, MCP config, transcript, call log, findings,
result summary and a SHA256SUMS seal, and appends a row to `runs/register.csv`.
Use opaque run ids (R001, R002, ...) so a blind scorer can't tell the set-up.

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
