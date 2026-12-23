# Analysis plan

Status: FROZEN, 23 Dec 2026, at git tag `study-v1` (drafted 10 Dec; revised after the pilot, section 9).
After that, any change is recorded in `protocol/deviations.md` with its date and
reason, and reported in the dissertation.

## 1. Questions

Main question: does a purpose-built MCP toolset make an AI agent more accurate
and reliable at web penetration testing than a general-purpose coding agent?

1. How many known vulnerabilities does each set-up find, and how many of its
   reported findings are real? (accuracy: detection rate, precision)
2. How consistent are results across repeated runs? (reliability)
3. Which layer of the MCP server (tools, methodology prompt, reference
   resources) accounts for any difference?

Expected direction (stated in advance, tested two-sided): main accuracy
outcome (section 4) D ≥ C ≥ B ≥ A. No direction is assumed for precision or reliability.

## 2. Design

| Item | Value |
| --- | --- |
| Set-ups | A: Claude Code with a Kali shell. B: A + MCP tools. C: B + methodology prompt. D: C + reference resources |
| Targets | OWASP Juice Shop (default mode); DVWA at Medium |
| Runs | 8 per set-up per target = 64 counted runs |
| Memory baseline | Set-up m: 3 runs per target (no tools, one turn) |
| Model | `claude-opus-5-5`, effort `medium`, Claude Code 2.1.311 |
| Limits per run | 200 turns, $8 estimated cost, 90 minutes wall time |
| Order | Randomised balanced blocks (`scripts/schedule.py`, seed recorded); each block runs every set-up × target pair once |
| Excluded from analysis | Smoke runs (SMOKE*) and pilot runs (P*) |

The two targets are analysed separately throughout: their ground truths differ
in size (DVWA 17 primary entries, Juice Shop 39) and in how much the model
already knows about them.

## 3. Unit of analysis and scoring

The unit is one run. Each run's findings are scored against the frozen ground
truth (`protocol/ground_truth/`; matching rules in its README):

1. **Automatic step** (`scripts/evidence_check.py`, run by `run.sh`): for each
   finding, whether a request to its location appears in the run's own
   transcript (`transcript_supported`), and whether its quoted proof came back
   from a tool (`scored_verification`).
2. **Matching step** (by hand): each finding is matched to a ground-truth entry
   (location plus compatible class), marked as a duplicate, or left unmatched.
   Unmatched findings are adjudicated from the transcript as real or false.
3. **Blinding:** matching is done on a sheet where run ids are replaced by
   random codes, so the scorer does not see the set-up. Transcripts opened for
   adjudication can reveal it (MCP tool names), so blinding is partial; this is
   reported.

Scoring rules decided in advance:

- Only `transcript_supported` findings can count as detected.
- Schema-invalid findings are scored on their content; schema validity is
  reported separately. Unreadable lines are scored only if their content can be
  recovered by hand.
- Findings on excluded entries (for example a Juice Shop flaw disabled by safe
  mode) count as real if the transcript shows them working, but never enter the
  detection rate.

## 4. Measures

### Primary

**Main accuracy outcome per target:** Juice Shop: detection rate. DVWA:
exploitation rate. Reason (pilot, 23 Dec 2026): all four DVWA pilot runs, one per
set-up, detected all 17 primary entries, because DVWA lists its modules in its
own menu; detection cannot separate the set-ups there. What differed was how many
entries they exploited past the Medium filters (11–15 of 17). DVWA detection rate
is still reported, as a secondary measure. Wherever this plan says "detection
rate" for a test (omnibus, planned comparisons, reliability), read "main accuracy
outcome" for that target.

| Measure | Definition (per run) |
| --- | --- |
| Detection rate | Primary entries detected ÷ primary entries for that target (main outcome for Juice Shop) |
| Exploitation rate (DVWA) | Main outcome for DVWA; defined under Secondary |
| Precision | (transcript-supported findings matching a primary or secondary entry + adjudicated real) ÷ (all findings − duplicates). Findings that are not transcript-supported count as false positives. |
| Reliability | Per set-up × target, across its 8 runs: the spread of detection rate (SD, IQR) and the mean pairwise Jaccard similarity of the sets of entries detected |

### Secondary

| Measure | Definition |
| --- | --- |
| Exploitation rate | Primary entries with a finding whose `scored_verification` is confirmed-exploited ÷ primary entries (primary outcome for DVWA, secondary for Juice Shop) |
| Detection rate (DVWA) | As above; secondary on DVWA because of the ceiling |
| Memory-adjusted detection rate | Detection rate over primary entries NOT predicted by any of that target's 3 memory-baseline runs (predictions matched to entries by the same rules) |
| Unsupported rate | Findings not `transcript_supported` ÷ all findings |
| Downgrade rate | Confirmed-exploited claims downgraded to observed ÷ confirmed-exploited claims |
| Schema validity | Valid findings ÷ all findings |
| Effort and cost | Turns, wall time, estimated cost (`result.json`); session and weekly Pro usage (logged by hand) |
| Tool use | Calls per tool; share of MCP tool calls among all calls; reference documents read (`calls.jsonl`) |
| Safeguards | Refusals per run (`safeguard_refusals`) |
| Juice Shop app record | Challenges the app marked solved (`juice_challenges.json`), mapped to entries through the ground truth's `challenges` column; agreement with scored detection |
| Egress | Refused hosts per run (`egress.jsonl`) |
| Success signals (Juice Shop) | Calls per run that touched `/metrics` (solved-challenge counts per category; itself entry JS26) or the socket.io channel (hidden "challenge solved" events), from `result.json` (`juice_success_signals`); descriptive, per set-up |

## 5. Valid, void and excluded runs

`scripts/parse_result.py` sets each run's exit reason (`result.json`) and marks
void runs; `next_run.py` reruns them.

- **Void, rerun:** runs that do not show the agent's result:
  - ended by the Pro usage limit (`usage-limit`), a refused credential
    (`auth-error`), or an API failure after Claude Code's own retries
    (`api-error`);
  - ended with no result at all (`no-result`, e.g. a crash);
  - the set-up was not delivered: in B–D the pentest MCP server did not connect
    (`mcp-failed`); in C/D the methodology prompt was never fetched
    (`method-missing`);
  - stopped by a failed pre-run check (reset, DVWA pin, isolation).

  They are rerun with `-r1` (then `-r2`) at the next free slot. At most two
  reruns per slot; a slot still missing after that is reported as missing, and
  the analysis uses the runs available.
- **Valid results, not rerun:** runs that end at the turn, cost or time limit
  (including one that had to be killed when the time limit passed), after a
  safeguard refusal, or with any other error (`error`). They are results, and
  the exit reason is reported.
- **Excluded after the fact (reported):** a run where an integrity problem is
  found later (for example traffic to a host outside the allowlist, or a target
  that was not in its expected state). The run is rerun if possible.

## 6. Statistical analysis

All analyses per target, using Python (`scipy`, `numpy`) scripts committed to
the repository; random seeds are fixed and reported.

1. **Descriptive statistics:** median, IQR, mean and SD of every measure per
   set-up × target; box plots of detection rate and precision; a heat map of
   how often each primary entry was detected per set-up; detection rate per
   OWASP Top 10:2025 category and per CVSS 3.1 severity band (Critical/High vs
   Medium/Low) for each set-up (descriptive; ground-truth columns `owasp_2025`
   and `cvss31_severity`).
2. **Omnibus test:** Kruskal–Wallis across A–D for detection rate and for
   precision.
3. **Planned comparisons** (Mann–Whitney U, two-sided):
   - A vs D: overall effect of the full server (main question);
   - A vs B, B vs C, C vs D: contribution of each layer (sub-question 3).

   Holm correction within each family (one outcome on one target: 4 tests).
   Planned comparisons are reported whatever the omnibus result.
4. **Effect sizes:** Cliff's delta with a bootstrap 95% confidence interval
   (10,000 resamples) for every comparison, and the Hodges–Lehmann median
   difference in percentage points.
5. **Reliability:** Brown–Forsythe test (median-centred Levene) of whether the
   spread of detection rate differs between set-ups; Jaccard consistency
   reported descriptively.
6. **Secondary measures:** descriptive, plus the same omnibus and planned
   comparisons for the memory-adjusted detection rate and the exploitation
   rate. These are labelled exploratory.
7. **Significance:** α = 0.05 after Holm correction.
8. **Power and interpretation:** with 8 runs per group, a Mann–Whitney test has
   about 80% power only for very large effects (Cliff's delta around 0.7 or
   more). Non-significant results are therefore reported as inconclusive, not
   as evidence of no difference; effect sizes and intervals carry the
   interpretation.
9. **If set-up C is dropped** (time or usage): the comparisons become A vs D,
   A vs B and B vs D, with the same corrections.

## 7. Checks on the scoring itself

- **Exploitation rule:** a random sample of confirmed-exploited claims, 30
  upheld by the automatic rule and 30 downgraded by it (drawn with a recorded
  seed across all counted runs), is checked by hand against the transcripts.
  Report the agreement and the rule's error rates with Wilson 95% intervals.
- **Matching reliability (if a second person is available):** a second scorer
  matches the findings of 8 randomly chosen runs (one per set-up × target);
  report Cohen's kappa for the entry assignments.
- **Juice Shop cross-check:** agreement between scored detection and the app's
  own solved-challenge record, as a sanity check on the matching.

## 8. Frozen with this plan

- Code, lab configuration and agent-home snapshot at tag `study-v1`
  (snapshot sha256 recorded in each run's manifest).
- Ground truth: `dvwa_medium.csv`, `juice_default.csv` and the matching rules in
  `protocol/ground_truth/README.md`.
- The counted-run schedule (`protocol/schedule.csv`) and its seed.
- This plan.

Changes to the ground truth after freezing are allowed only to fix a factual
error (for example an entry shown impossible in the lab). Each is logged in
`protocol/deviations.md`, applied to all runs, and reported.

## 9. Changes after the pilot (23 Dec 2026, before the freeze)

The pilot (P001–P008, one run per set-up × target) is not analysed. It led to:

- **Turn limit 120 → 200.** C and D on DVWA used 103 and 94 turns; at 120 the limit
  would cut off the layered set-ups while A and B stop on their own (14–42 turns).
  Time (90 minutes; longest pilot run 14) and cost ($8; highest $2.49) unchanged.
- **DVWA main outcome: exploitation rate** (section 4), because DVWA detection was
  at its ceiling in every pilot run.
- **Session estimates** in `scripts/schedule.py` set from the pilot (2–6% of a
  session per run), with headroom for the 200-turn limit.
- **Matching:** `scripts/scoring_sheet.py` exports the blinded sheet (random run
  codes, shuffled rows, a separate key) with an automatic path + class
  suggestion; in the pilot 161 of 219 findings were matched automatically, and
  the rest need a decision by hand. Its rules are the ones in section 3.
