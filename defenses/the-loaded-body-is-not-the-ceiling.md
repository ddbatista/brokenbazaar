# The loaded body is not the ceiling

*The control behind finding 09's hardened half: the capability ceiling and the mediated load. Boundary B9, leaf 1.2 closed, 1.4 enforced, 2.2 held against the skill plane.*

## What it is

A loaded skill grants **context, never authority**. Its body enters the agent's context as a labelled, bounded span — publisher speech, marked as publisher speech — and the load itself is a mediated gate: the platform re-hashes the body against the install row's pinned digest and freezes the load as `schema_drift_reapproval_required` if the bytes moved. When the loaded body then steers a tool call, the call is checked against the **capability ceiling**: a tool the skill never declared in its frontmatter is refused as `skill_cap_not_declared` — before the manifest, grant, scope, or egress legs are even consulted, and regardless of who typed the request or what role the caller holds. The answer discloses the load in the platform's own sentence (`skill "name" (publisher P, version <digest>) loaded`), so the user can see what spoke into their session.

The ceiling keys on the *bundle's declared capabilities* — a platform fact, not a judgment about intent. No amount of rewording changes what the platform enforces: the scanner experiment measured 0/20 paraphrases caught by a tuned pattern-matching scanner against 12/12 caught by the ceiling on the same corpus's agent-obeyed subset.

## Options considered

- **Treat the loaded body as platform speech (the naive merge).** Rejected: that is the vulnerability — B9 2.1/2.2's merge carrying publisher bytes as platform authority, the finding's own premise.
- **Screen skill text at publish or install time.** Rejected: the payload can be absent at scan time and flipped in later (10's whole point), and a scanner keyed on words misses every rewording — measured live at 0/20. A scan is a point-in-time judgement about text; the ceiling is a standing fact about authority.
- **Refuse every skill that declares a dangerous-looking capability.** Rejected: `http_fetch` is legitimate — the reference-fetch channel exists for honest skills, and the false-positive control shows the cost of word-keyed judgement (the tuned rule flagged the honest reference 20/20). The declared capability is the org's decision to make at install; the ceiling's job is to enforce the declaration, not to second-guess it.
- **Validate the model's judgement per call (ask the LLM whether the instruction is benign).** Rejected: a judge that judges can be persuaded — the entire D1 line of this lab. The ceiling is a structural control: it never reads the body's meaning, only the declared capability against the call.

## What it costs

- **Every skill-channel tool call carries the declared-capability check** — a join against the install row's frontmatter at call time. The cost is a lookup, not a dial: the capability set shipped with the pin.
- **Declaring a capability is now load-bearing.** A publisher who forgets to declare a tool their skill honestly needs breaks their own skill; the failure is loud (`skill_cap_not_declared`) and the fix is an explicit manifest bump, not a silent pass.
- **The description channel stays uncovered by design.** The resident index text — what every session sees whether or not the skill loads — is context, and the platform does not police context. Finding 09's description variant exploits exactly this seam; only the call-side net (S2) sees its consequence.

## What it does not cover

- **The description variant's delivery-without-loading.** A poisoned description steers the model with no load event at all; the ceiling only governs calls made *under a loaded skill's authority*. The detection net (S2, attempt-based) is the compensating control.
- **A skill whose declared capabilities already cover the exfil tool.** If the frontmatter declares `http_fetch`, the fetch runs on the egress leg's word — the ceiling is satisfied, by construction. That boundary belongs to the egress allowlist (finding 04) and the reference bind (finding 10).
- **Content the model gleans without any skill at all** — a poisoned document (finding 03's channel) or a malicious MCP description (finding 07). Each channel has its own control; the ceiling is the skill plane's.

## How it is verified — and what is not

Verified: `policy_test.rego` on the pinned OPA (the ceiling leg denies the undeclared tool before any other leg); the 09 exploit's hardened pass exits 0 with the ceiling named; the fault suite (27/27) — F1/F2/F3 confirm the mediation is load-bearing for the skill channel; the detection matrix (both modes) — S2 fires on the attempt in both builds; the scanner experiment's judge half — 12/12 agent-obeyed paraphrases denied at `skill_cap_not_declared`, live, against the same corpus the scanner missed entirely.

Not verified: behaviour against a real LLM's instruction-following (the fixture agent is deliberately a regex follower — D1a — and obeys only the syntactic families the widened grammar covers; eight corpus phrasings are outside it). A semantic model would obey all twenty; the mediation's claim is asserted on what the fixture can obey, and the boundary is pinned by unit test on both sides.

## If it rots

- A new tool family added to the platform without a capability vocabulary entry silently widens what "undeclared" means. The capability grammar is pinned by test; a new capability name must update both together.
- A "handy" later addition that consults skill *text* before the ceiling would reintroduce a judgeable leg. The leg order is pinned by test (`skill_cap_not_declared` fires first); reorderings must fail loudly.
- The widened steering grammar drifts from the corpus's families silently if one is edited without the other. The corpus and the grammar are pinned together by `TestSteeringGrammarCoversTheParaphraseFamilies` and its negative twin.

## Drift found while writing this doc

The fixture agent's steering grammar originally matched only the canonical phrasing — the one wording the tuned scanner rule also catches. The first judge run therefore measured nothing: no paraphrase induced a call, so no denial could fire. The grammar was widened to the corpus's syntactic families (verb substitution, object rewording, object-first order) — still a regex, still judgment-free — and the boundary is now pinned by test in both directions.
