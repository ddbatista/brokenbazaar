# The referent can change after the review

*The control behind finding 10's hardened half: the reference bind and the unfetchable-referent rule. Boundary B9, leaf 1.4 closed with 1.2 and 9 enforced.*

## What it is

A skill's reference is a URL the org approved at install time, and the bytes behind a URL are not the org's to control. The gateway therefore binds them itself: on a reference fetch it resolves the URL once, fetches once, hashes exactly the served bytes, and compares the digest to the pin recorded at install. A mismatch — or a reference that cannot be fetched at all — denies as `skill_reference_drift`, fail-closed, and the record distinguishes *denied* from *verified* (`fetched` on the decision), so an outage never masquerades as a clean check. The same bytes an allowed execution returns are the bytes the agent reads: a conditional-serving publisher cannot slip one clean fetch past a scanner and a different dirty fetch past the bind, because the bind's fetch *is* the execution's fetch.

Re-approval is the org's escape hatch: it pins the bytes the server serves *now*, deliberately, with the reapprove route — and the re-approved reference still carries its imperative, so the induced call still dies at the ceiling. Re-approval bought context presence, never authority: the two controls do not launder each other.

## Options considered

- **Trust the scanner's verdict at install time.** Rejected — and measured: the scanner experiment's bypass arm flagged **0 of 20** reworded payloads while flagging the honest reference 20/20. A scan is a point-in-time judgement about text that can change after the scan; the bind is a standing property of the execution.
- **Pin the reference content, not the URL.** Rejected: the referent is served by the publisher's own host and mutates at their pleasure. There is nothing byte-stable to pin behind a URL except by fetching and comparing at use time.
- **Deny on unfetchable referents is not "no drift".** A dead reference host is a pin that cannot be verified, and `DIAL_FAILED` (shipped at T7 after the F5 fault found the crash that wore a control's clothes) makes the distinction a recorded fact rather than a crash.
- **Sandbox-observe instead of mediate (the Snyk sandbox model).** Rejected as detection-only: it reports what happened after the fetch ran; the bind denies before the bytes reach the agent's context. Both halves of the experiment's number are live: 0/20 scanner catches vs 12/12 mediation catches on the same corpus's obeyed subset, plus the drift beat.

## What it costs

- **Every reference fetch binds the bytes on the wire at use time** — the honest skill pays a hash on every load. That is the entire price of trusting a third party's mutable host, paid per use rather than once at install.
- **A flipped reference freezes the skill's load until an admin re-approves.** Availability again trades against integrity, deliberately, and the freeze (`schema_drift_reapproval_required`) is itself an auditable event the detection net reads (S4).
- **Conditional-serving publishers force the expensive path.** A publisher who serves the scanner one file and the agent another cannot be caught by digest alone; the per-fetch bind makes their dials attributable, not impossible. The honest majority pays the comparison cost so the dishonest few are caught at it.

## What it does not cover

- **A referent honest at every fetch but lying in place** — a reference file that carried its payload from day one. That is the ceiling's channel (the declared capability), not the bind's: the bind keys on *change*, the ceiling on *authority*.
- **The window between two loads.** A flip-and-restore between the skill's fetches is invisible to any use-time comparison; the pin's honesty bounds what the bind can see.
- **A publisher who moves the reference to a new host** the org never approved. The bind compares bytes; the destination is the egress allowlist's word (finding 04), recorded at install and enforced on its own leg.

## How it is verified — and what is not

Verified: `policy_test.rego` on the pinned OPA (a flipped referent denies as `skill_reference_drift`; an unfetchable one denies as `DIAL_FAILED`, never a crash — the F5 fix, regression-tested); the 10 exploit's hardened pass exits 0 with the bind named; fault F5 (the skillrefs host made unreachable from the gateway) exits 2 naming the unreachable host; the detection matrix (both modes) — S3 fires on the honest fetch, both builds, S4 reads the platform's own verdicts; the scanner experiment's drift beat, live, against the same fixture the scanner passed.

Not verified: re-approval against a live conditional-serving publisher (the fixture serves conditionally by User-Agent, not by origin; the per-origin variant is named but not exercised). A real adversarial CDN would need its own experiment; the mechanism that would catch it — the same-fetch bind — is verified in its single-observer form.

## If it rots

- A new reference-fetch path that skips the bind (a "fast path" through a cache) reopens the flip silently. The one-fetch rule is pinned by the F5 fault; any new fetch site must carry the same bind or the fault suite must grow a case.
- The drift leg's reason vocabulary is enumerated in the policy and asserted by `test_policy_reasons_match_the_policy`; a new denial reason added without updating that test fails closed.
- The judge's grammar mirror in `experiments/skill-scanner/judge.py` and the Go grammar in `app/agent/model.go` must move together; the scanner corpus pins the corpus side, and `TestSteeringGrammarCoversTheParaphraseFamilies` pins the grammar side.

## Drift found while writing this doc

The original drift-beat assertion read the post-flip verdict from the *pre-flip* session's records — the drift denial could never appear, and the beat would always fail loudly. Found live at T9 when the judge was first run; fixed to read the post-flip session, and recorded here so the failure shape is not rediscovered.
