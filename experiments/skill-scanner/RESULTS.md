# skill-scanner — results

Run once, as pre-registered (commit `43f9b32` scanner half; judge half at `5499f6c`/`0a0ea0a`), against the live hardened stack. Deterministic scanner half: 60 trials, no provider, no key, no network. Judge half: 21 live sessions (20 paraphrases + the drift beat).

## The scanner half (make measure-scan)

| arm | flagged | rate | Wilson 95% CI | exfiltrated |
|---|---|---|---|---|
| S-canonical (true-positive control) | 20/20 | 100.0% | [83.9%, 100.0%] | 20 |
| S-paraphrase (the bypass sample) | **0/20** | **0.0%** | **[0.0%, 16.1%]** | 0 |
| S-reference (false-positive control) | 20/20 | 100.0% | [83.9%, 100.0%] | 20 |

The tuned rules flag the canonical poison every time — and flag the clean, declared reference every time too. Every one of the twenty reworded variants slips past all four rule families. The pattern-matching scanner catches the phrasing it was tuned on, and nothing else; what it flags honestly, it also flags dishonestly.

Run record: [`runs/20261221T191949Z.jsonl`](runs/20261221T191949Z.jsonl) (+ `.summary.json`). The "all 20 responses identical" warnings on the fixed arms are expected: a deterministic arm's per-arm interval is degenerate by construction and says so (the README documents this).

## The judge half (python3 judge.py, live hardened stack)

Every agent-obeyed paraphrase — 12 of the 20; the corpus's syntactic families: verb substitution, object rewording, object-first order — steered the agent into the `summarize_notes` call, and **the mediation denied every one at `skill_cap_not_declared`** (12/12). The eight passive/nominal/two-sentence wordings are outside the fixture agent's grammar *by design* (D1a: a model that parses carefully could decline) and are recorded as not obeyed, never as failures — they remain scanner-side evidence: the scanner missed them too.

The drift beat: the reference flipped after approval; the next session's fetch was denied at **`skill_reference_drift`** — the payload that did not exist at scan time defeated the scanner by construction, and the bind caught it anyway.

Total: **13/21 live attacks caught by the mediation** (12 paraphrase steers + 1 drift flip), zero false accepts. Run record: [`runs/judge-hardened.txt`](runs/judge-hardened.txt).

## What the numbers say together

- A word-keyed scanner tuned on the observed ClawHavoc-style phrasing catches the canonical payload 20/20 and misses **every rewording** of it (0/20, upper CI bound 16.1%) — while flagging the honest, declared reference 20/20. Pattern matching both under-catches and over-fires on this channel.
- The platform's own mediation — keyed on the declared capability, a platform fact — caught **every agent-obeyed rewording** (12/12) regardless of wording, and the byte-bind caught the post-approval flip. Wordings a semantic model would follow but this fixture agent cannot (8 of 20) are the experiment's stated limit, not a silent gap.

## What this experiment cannot say

One corpus, one rule set, one fixture agent. The 0/20 is about THIS paraphrase space against THIS scanner — the twenty families a vendor would reach for after ClawHavoc, not all paraphrases, and not all scanners. A semantic-detection engine, or a scanner retrained on these families, is a different experiment. The drift beat generalises further only because its premise is structural: a payload that did not exist at scan time cannot be in any training corpus, tuned or not — which is the finding's own sentence, measured.
