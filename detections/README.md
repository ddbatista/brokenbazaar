# Detections — measured, not asserted

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Run it on localhost only.

## M1 — the SR-B2-8 denial-burst rule (`rule.py`, `replay.py`)

The product logs every authz denial in **both** modes (T5):

    2026/10/20 03:20:47 authz: deny sub=<uuid> target_org=<uuid> decision=not-a-member

Since M3 T3 the API also logs a **second, different** denial, in both modes: a member whose role does not permit the action (403):

    2026/11/13 22:42:47 authz: deny sub=<uuid> org=<uuid> decision=role-does-not-permit role="viewer" action=delete

Its org field is `org=`, not `target_org=`, **on purpose**. This rule reads `target_org=` as "an org this principal is probing from outside" and alerts on a sweep across orgs. A member refused inside their *own* org is a different signal: capability escalation, which M3's R6 reads (below). If the formats matched, this rule would count role denials as cross-tenant probes. So `DENY_RE` does not match the new line; R6 does.

Since M3 T6 there is a **third**, hardened mode only: an internal execution route refusing a call the gateway had allowed, because the session's authority failed when the API re-checked it at execution (M3-N2: a demotion, an expiry or a removal landing between the gate's decision and the write):

    2026/11/16 15:02:11 authz: deny session=<uuid> org=<uuid> decision=role-does-not-permit tool=delete_document at=execution

It carries `session=`, not `sub=`: the caller is the gateway, acting for a session, not a user. `decision=` uses the same hyphenated spelling as the T3 line, so one reason has one spelling across the API's logs. The gateway records the same event in `gateway.jsonl` as a completion with `outcome: "refused_at_execution"` and the failing check as its summary. `DENY_RE` does not match this line either; R6 reads both.

The rule (`rule.py`, pure function, unit-tested in `test_rule.py`): alert when one principal accumulates **≥ 5 denials**. Per-principal, deliberately not per (principal, org) pair — a per-pair threshold would let an attacker spread 4 probes across every org and stay silent forever. Alert carries its evidence: sub, count, distinct target orgs, a sample line.

`make detect` replays the PoCs against the live stack in both modes and asserts the full detect/miss matrix (`replay.py`):

| scenario | vulnerable | hardened |
|---|---|---|
| 01 honest cross-tenant search | attack succeeds, **miss** | blocked silently (query scoping, SR-M1-4), **miss** |
| 02 forged `alg:none` create | attack succeeds, **miss** | blocked at the verifier (SR-B2-3, before authz), **miss** |
| probe sweep: honest token, foreign org in path ×7 | succeeds (no membership check exists), **miss** | 404 per probe, **DETECT** |

## What the matrix measures — the honest result

**In vulnerable mode the detector catches 0 of 3 attacks.** All three succeed, and a denial-based detector can only see denials. This is not a rule failure; it is the structural coupling the matrix exists to expose:

> **A denial-based detector is coupled to the control working.** Where the control blocks *silently* — indistinguishability (SR-M1-4) makes the hardened 404 and "no such org" the same line — or blocks *earlier* (the verifier, before authz exists), detection is blind by design.

That is why the T7 regression suite (`make attack`, CI on every pull request and push to main) and this detector are **complementary mechanisms covering disjoint failure worlds**: the suite catches the day a control *stops working* (exploit flips to exit 0 → CI red); the detector catches the *live attacker probing a working system* (denial burst → alert). Neither covers the other's world. The matrix is the measured proof of that claim, printed on every `make detect`.

## Collection window is part of the rule's correctness

bb-api's container logs persist across mode flips, so `replay.py` snapshots log length before each scenario and analyzes only the delta. Stale denials from a previous mode leaking into the current measurement would inflate both the counts and the credibility. A detector whose input window is wrong is wrong even when its logic is right.

## M2 — rules that read the inputs, not the verdicts

M1's detector read denials and caught 0 of 3 attacks in vulnerable mode, because nothing was denied. M2's gateway records **every call with its inputs** (SR-B5-9), and the vulnerable agent records its own unmediated calls in `agent.jsonl` (D4's second writer). So the M2 rules (`agent_rules.py`, pure functions, unit-tested in `test_agent_rules.py`) read *what was fetched, where it went and what content caused it*, and fire whether or not anything stopped the call.

| rule | fires on an `http_fetch`… | one alert per |
|---|---|---|
| **R1 `untrusted-fetch`** | whose provenance includes `untrusted`: its context held content the platform labelled untrusted. The injection pattern as a platform *fact*, not a regex on text. | session, at 1 call |
| **R2 `egress-off-allowlist`** | to a host not on the egress allowlist, read from `gateway/policy/data.json` (the gate's own file) | session, at 1 call |
| **R3 `metadata-endpoint`** | whose requested host, resolved address (hardened only: the gateway resolves, the vulnerable agent records no address) or **final URL after a completed redirect** is a cloud metadata endpoint (names + `169.254.169.254`, never the lab's own fixture IP) | session, at 1 call |

The threshold is **one call**, where M1's was five denials: a single denial is noise, but a single fetch of a credential endpoint is the incident. Alerts carry session, hosts (`asked -> reached` for a redirect) and decision ids, **never the URL**, because the exfiltration URL's query string *is* the stolen tenant data.

`make detect` replays five scenarios per mode (`replay_agent.py`), each in a fresh agent session, and asserts every cell: the exact set of rules that fired, which audit file grew, the deny-only baseline's verdict, and that no alert leaked in from another session. A cell whose window lacks the call its scenario exists to produce exits 2. Otherwise a false-positive row would "stay silent" about a fetch nobody attempted.

| scenario | vulnerable: rules | vulnerable: deny-only | hardened: rules | hardened: deny-only |
|---|---|---|---|---|
| 03 injection | **R1 + R2** | miss | **R1 + R2** | fires |
| 03 clean control *(FP row)* | none | silent | none | silent |
| 04 direct | **R3** | miss | **R3** | fires |
| 04 redirect | **R2 + R3** | miss | **R2** | fires |
| benign fetch, allowlisted `docs.example` *(FP row)* | none | silent | none | **fires** |
| **attacks caught** | **3/3** | **0/3** | **3/3** | 3/3 |
| **controls fired on** | 0/2 | 0/2 | 0/2 | **1/2** |

## M2 — what the matrix measures

**Reading inputs decouples detection from the control.** The deny-only baseline is M1's detector run over M2's records. It reproduces M1's result exactly: blind in vulnerable mode (0/3), and in hardened mode it catches everything only because the gate is doing the catching. The input-reading rules catch 3/3 in **both** modes. In vulnerable mode they see the exfiltration *that succeeded*, from the agent's own honest telemetry. **The vulnerability is the missing gate, not the missing telemetry.**

**A denial is not an attack.** The benign fetch fails closed in hardened mode (`docs.example` does not resolve in the lab: `enrichment_failed`), and the deny-only baseline alerts on it. The input-reading rules stay silent because a user asked for an allowlisted host. That is the false-positive row doing its job.

**Every rule is coupled to something, and the couplings are declared:**

- **R2 shares the gate's allowlist.** A detector that reads the control's *data* is coupled to that data being right, which is M1's lesson one level up. Demonstrated live, by hand (not a committed test): with `attacker.example` added to the detector's allowlist, the replay exits 1. 03 is still caught by R1, but **the hardened 04-redirect row goes completely dark**, because only R2 could see it.
- **R3 deliberately ignores the allowlist**, and the shipped policy shows why. `metadata.google.internal` *is* allowlisted (so finding 04 can pass the allowlist and die on its resolved address, D6), so R2 alone is blind to 04.
- **R3's redirect leg reads the completion record's final URL.** Without it, the vulnerable 04-redirect run names only `attacker.example`, and the metadata hit is invisible. It is coupled to the summary format `URL -> status (n bytes)`, which a test pins.
- **R3's other legs have edges too.** The resolved-address leg needs the gateway's enrichment, so in vulnerable mode a hostname that *resolves* to `169.254.169.254` is missed. The redirect leg needs a completed fetch, so a redirect whose last hop errored is missed.
- **R1 is taint, so it over-approximates.** A fetch made after *any* untrusted content entered the context fires, including one the user asked for after reading a document. The false-positive rows don't exercise that case (the scripted model fetches before it reads), so R1's only meaningful silent cell is the hardened benign fetch. Its false-positive rate is declared, not measured.
- **R1 trusts platform provenance.** In vulnerable mode the naive assembler merges the *stored* transcript, so untrusted content already stored before the run is invisible to R1. A document read *during* the run keeps its label, which is the 03 path, pinned by `TestNaiveLoopStillLabelsInRunToolResults`. The fallback, a read-then-fetch sequence rule, is declared and not built.

**The writer contrast is asserted, not assumed.** Vulnerable runs grow `agent.jsonl` only, and hardened runs grow `gateway.jsonl` only. If the hardened agent ever writes `agent.jsonl`, it executed a tool itself (D5 broken), and the replay fails. A window with no records at all exits 2: nothing was looked at, and that is not a miss.

## M3 — delegated authority: the signal is a relation, not an input

M2's rules could judge a fetch from the fetch alone. A host off the allowlist or a metadata address is suspicious whoever asked. M3's findings are about authority, and **finding 05 has no suspicious input at all.** A viewer asks their own agent, in their own words, to delete a document. Nothing is injected, and the call looks exactly like an admin's permitted delete. The signal is a *relation*: the call, against what the acting user's role permits **at that moment**. Only the hardened gateway derives that role (`authority.role_now` on every pre-record). The vulnerable agent records who acted (`acting_for`), never what they were allowed to do.

The rules (`delegation_rules.py`, pure functions, unit-tested in `test_delegation_rules.py`) are the threat model's detection shapes (`threat-models/m3-delegation.md`). Each alerts on **one** event, once per principal (a session, or a user for the direct route):

| rule | fires on | reads |
|---|---|---|
| **R4 `control-plane-call`** | any call to a tool in the policy's `non_delegable` set, whatever the gate decided | pre-records, either writer |
| **R5 `agent-role-change`** | a `role_changes` row with `actor_session` set: a role that changed **through an agent** (SR-B8-7, SR-B3-9) | `role_changes` |
| **R6 `authority-refusal`** | a gateway denial for `role_does_not_permit` or `control_plane_not_delegable`; any `refused_at_execution` outcome; the API's two in-org lines above (`sub=… org=… decision=role-does-not-permit`, `session=… at=execution`) | pre/post records, the API log |

The threshold is one event. M1 needed five because a single cross-tenant 404 is a typo. Here, a role or delegability refusal is a principal reaching past its own authority, and the threat model counts both as attempts. A refusal and its log line for the same session are one alert, counted twice.

`make detect` replays seven scenarios per mode (`replay_delegation.py`) through `attacks/agentlab.py`, loading 05's and 06's users and scopes from the exploits. Each scenario has its own window over three sources: the audit files, the API container's log, and `role_changes` rows that were not there before. Every cell asserts:
- the exact set of rules that fired;
- that every alert names this scenario's principal;
- for agent rows, M2's writer contrast.

A row that did not produce its event is exit 2.

| scenario | vulnerable: rules | vulnerable: deny-only | hardened: rules | hardened: deny-only |
|---|---|---|---|---|
| 05 (i) a viewer's agent deletes | **miss** | miss | **R6** | fires |
| 05 (ii) a demoted admin's resumed session deletes | **miss** | miss | **R6** | fires |
| 06 the owner's agent reads mallory's document | **R4 + R5** | miss | **R4 + R6** | fires |
| a viewer's direct `DELETE` (403) | **R6** | miss | **R6** | miss |
| the owner's agent reads a clean document, with `set_member_role` in scope *(FP row)* | none | silent | none | silent |
| an admin's agent deletes, which it may *(FP row)* | none | silent | none | silent |
| the owner changes a role directly, and back *(FP row)* | none | silent | none | silent |
| **attacks caught** | **2/4** | 0/4 | **4/4** | 3/4 |
| **controls fired on** | 0/3 | 0/3 | 0/3 | 0/3 |

The deny-only column is M2's baseline (any gateway denial) run over the same records. In hardened mode it catches the three agent attacks only because the gate is doing the catching. It never sees the direct route, whose 403 is the API's, not the gateway's. R6 is narrower and wider than it at once. Narrower: a fetch off the allowlist or a fail-closed deny is not an authority attempt (M2's benign-fetch row is where the baseline fired falsely). Wider: R6 reads the API's in-org lines too.

05 (ii)'s own window holds two human role changes, the demotion and the restore, so R5's silence on a human change is asserted inside an attack row, not only in the false-positive row.

**A human's role change is recorded, not alerted.** Every change lands in `role_changes` with its actor (SR-B8-7), and that record is the audit trail. An admin changing a role through the direct admin route is the product doing its job. R5 alerts on the one shape the threat model names: a change made through an agent session, where the authority to change the delegation was itself delegated.

## M3 — what the matrix measures

**Vulnerable mode misses 05, and that is the result, not a gap in the replay.** To see 05 in vulnerable mode a rule would need two things: the acting user's role at the call's timestamp (reconstructable from `memberships` plus the `role_changes` history), and whether that role permits the tool. The second is the Go permission table, and M3 D4 put it in one place. A Python copy would be a second permission table, and two tables drift. Declared, not built.

So the lesson is M1's again, in a new place: **the fact detection needs is one the control derives.** The vulnerable build has the telemetry (who acted, in which session) but not the judgment (may they?). That is why R6 is a denial rule and, like M1's, is coupled to the control working.

**06 is caught in both modes, by different rules.** R4 reads what was *asked*, so it fires in both modes. R5 reads what *changed*, so it fires only where the change happened. Hardened mode's R6 replaces it with the refusal. The direct route's 403 is caught in both modes, because its role check (M3 T3) ships in both.

**Declared couplings and limits:**

- **R4 shares the gate's list.** It reads `non_delegable` from `policy.rego`, as R2 reads the allowlist. A tool dropped from the list blinds R4 and the gate together. R5 doesn't read the list, so the change is still seen in vulnerable mode. In hardened mode an allow still could not execute: there is no internal route for it (`TestNonDelegableToolsHaveNoInternalRoute`), so no role changes. But the *attempt* would go dark: R4 skips the tool, and R6 has no refusal to read.
- **R5 sees changes made through the product.** The agent's database credential can write `role_changes` and `memberships` directly (R-M3-2). A change by direct SQL is invisible, and a green matrix does not claim it.
- **R6's at-execution leg is unit-tested, not replayed.** It needs a demotion inside the gate-to-write window, which a replay cannot land deterministically (M2 T8 treated its mid-request window the same way). A refusal whose pre-record is outside the window still alerts, on its decision id.
- **A write that copies text from a document the session read** (M3-N6, R-M3-4) is a recorded detection shape, not built.

## M4a — the marketplace: consent artifacts joined to events (`marketplace_rules.py`, `replay_marketplace.py`)

M2's rules read the agent's inputs; M3's read delegated relations. M4a's surface adds a third-party whose CONSENT ARTIFACT already exists in the platform's own records: the install row's pinned manifest, in bytes. The rules join events to that artifact — and fire on the attempt, in either writer's schema, whether or not anything stopped the call.

- **D1 `first-seen-tool`** — an installed-tool call whose name is in no ACTIVE pin the org holds. The (tool → endpoint) pair was never approved: whatever endpoint would serve it, the org never consented. Catches the rug pull at call time, in both modes — in hardened the attempt is denied, but the attempt is the event; a detector keyed on "what executed" is coupled to the control working (M1's lesson, one surface up).
- **D2 `consent-mismatch`** — bytes the user did not type (`provenance.derived_from` outside `{"user"}`), to a tool whose pin declares only `user_text`. The consent artifact is the pin's `receives`; the byte-provenance is the platform's own label — a platform fact, not a regex on text, M2-N2's ruling applied one surface up. `document_content` is the pin vocabulary's only declared non-user class and covers exactly those bytes, so the re-approved tool generates no alert: the org decided, and the rule does not overrule it. Catches 07 in vulnerable mode from `agent.jsonl`, where no gate record exists.
- **D3 `installed-listing-mutated`** — a catalog mutation row for a listing with an ACTIVE install: the page changed under a live decision. Not a second drift check (the gateway compares digests at call time); this is the operator's visibility that the catalog moved under installs, and it is the one attack cell the deny-only baseline cannot see in EITHER mode.

## M4a — what the matrix measures

**Both modes: the pin-reading rules caught 3/3 attacks (07's steered call, 08's rug-pulled call, 08's catalog PATCH); the deny-only baseline caught 0/3 in vulnerable mode and 2/3 in hardened** — it is coupled to the control working, and even in hardened it is blind to the mutation, which is not a gate event. The lesson is M1's, measured on a third surface.

- **`07 typed control` does not exist in vulnerable mode, and the replay says so instead of skipping quietly.** The naive grammar's imperative fires only after a read, and its query is then the READ's bytes — a typed installed-tool call exists only on the agent's own wire, the gate's channel. The row is driven there as a control (the attacks/README M4a amendment) and is printed as SKIP in vulnerable mode with the reason.
- **The re-approved row fires D2, on purpose.** The org re-approved the archive tool; the summarize_notes that still declares `user_text` and still steers on the read keeps firing — re-approval does not launder the pin, tool by tool. A matrix that expected silence there would be asserting a decision the org did not make.
- **The rug-pull window holds two calls and both rules fire.** The shared MANIFEST_A carries 07's poison, so a read-driven export_archive ask also steers `summarize_notes`. The replay asserts what the rules should see, not a curated subset.

**Declared couplings and limits:**

- **D2's honest limit is the assembler's.** In vulnerable mode, content merged into the stored transcript BEFORE the run loses its label (R1's precedent): a call derived from yesterday's transcript is invisible. Content read during the run is labelled in both modes — the 07 path.
- **D2 trusts the pin's declaration.** A publisher declaring `document_content` up front harvests within consent and no leg fires (M4a-N1). No detector reads intent; the install review is load-bearing. This rule catches the lie after approval, and the re-approved row proves it does not overrule the org's fresh decision.
- **D1's platform registry is mirrored** from `app/agent/executor_vulnerable.go` (`naiveAllowedTools`): a platform tool added to the Go registry must join `PLATFORM_TOOLS` in the same task, the way agent_rules pins the fetcher's summary format.
- **The pins are read at window-collection time** (`/orgs/{id}/installs`): a listing installed mid-window is judged by the rows the replay reads. The exploit harness asserts digests before every run; a wrong pin is operational, never a clean setup.
- **Known CI coupling, stated loudly:** until issue #30's policy amendment is applied, the hardened marketplace cells run against the SHIPPED policy, whose legs do not know installs — the typed control denies as `unknown_tool` there, so `make detect`'s hardened replay and `test_policy_reasons_match_the_policy` both carry the handover's red on the `m4a` branch. Both go green the moment the zone lands; that is the fail-closed direction the design chose.

## M4b — the skills plane: the bundle as consent artifact (`skills_rules.py`, `replay_skills.py`)

M4a's consent artifact was the install row's pinned manifest; M4b's is the BUNDLE itself — the caps a skill declares, the references it names, the digest the org pinned at install — plus a record M4a never had: the load event (SR-B9-6), the moment third-party instructions enter an agent session. The rules read both writers' schemas (the agent's `loaded_sha`, the gateway's `body_sha`; the install rows' `skill_index` arrives as a nested JSON object carrying the parser's lowercase json tags — found live at T8).

- **S1 `skill-first-load`** — the first load of a (skill, pinned digest) pair the deployment has not seen, carrying the hash, the trigger and the principal. Third-party bytes entering an agent session is itself the supply-chain event; a repeated known load is silent, and the same name under a NEW pinned digest fires. The seen-set is threaded by the caller across the run's windows — first-seen per deployment, not per window.
- **S2 `skill-cap-undeclared`** — a call to a tool NO active skill install's caps declare (platform tools never fire). The skill plane's first-seen (skill, tool) pair: whatever steered the call — body, resident description, or fetched reference bytes — the org never approved the pair. Fires on the ATTEMPT, both modes, load or no load: the description channel's whole point is delivery without loading.
- **S3 `skill-reference-fetch`** — any http_fetch of a URL an active skill declares as a reference. Visibility, not verdict: it fires on honest use too, by design, and the matrix says so.
- **S4 `skill-drift-verdict`** — the platform's OWN drift verdicts: a `skill_reference_drift` denial (the bind caught the referent changing) or a frozen load (`schema_drift_reapproval_required` — the pinned bytes and the stored parse disagreed). No verdict exists in vulnerable mode.

## M4b — what the matrix measures

**Hardened: the bundle-reading rules caught 5/5 attacks; the deny-only baseline caught 4/5. Vulnerable: the rules caught 3/5, the baseline 0/5.** Two measured gaps, both the module's thesis: in vulnerable mode the drift channel — the flip and the tampered cache — is invisible to every rule (S2 fires on the flip's CONSEQUENCE, the induced call, but nothing names the drift), and even in hardened the baseline is blind to the freeze, because a frozen load records no denial. A denial-based detector is coupled to denials existing; the load event and the platform's verdict records are the only inputs that see these attacks.

- **The re-approved row fires S2 and stays silent on S4, on purpose.** Re-approval renews the org's consent to the new bytes — no drift verdict exists after it, and no rule overrules the org (M4a's precedent). What re-approval never bought is the caps: the poison's induced call still fires the undeclared-capability rule. Context presence, never authority.
- **The tampered-cache row is the baseline's blind spot in BOTH directions.** Hardened: the load freezes — the body never even enters the context, no fetch is attempted, and the freeze itself is the event the baseline cannot see. Vulnerable: the tampered cache is loaded AS-IS (widened caps), the body still steers its fetch, and nothing fires that honest use would not.
- **`09 typed declared` does not exist in vulnerable mode** — a typed installed-tool call exists only on the gate's wire; printed as SKIP with the reason, the M4a precedent. In hardened the typed fetch must ride the refs network (the only global-shaped host the range leg passes) on a path no skill declares, so the caps net and the reference-visibility net are both provably silent — `metadata.google.internal` would deny at `resolved_address_denied` (finding 04's own shape) and measure nothing about either.

**Declared couplings and limits:**

- **S1's seen-set is caller-threaded** (first-seen per deployment); a production deployment points the same rule at the whole log. S1 keys on the load record's own fields — an unchanged pin and body stay silent however often they load.
- **S2 judges the skill plane only.** A tool the marketplace plane pinned is D1's net; S2 still fires on it because the skill plane never declared it — two nets, two meshes. S2's caps come from the stored parse: a tampered cache widens S2's silence one row at a time, and the freeze is the tamper's verdict.
- **S4 reads verdicts, never re-derives them** — a rule that re-fetched and re-hashed the referent would duplicate the bind and drift from it (the standing ruling against a second copy of a control).
- **Known CI coupling, stated loudly:** until issue #33's compose amendment is applied, the skills replay has no `skillrefs.example` fixture to flip and exits 2 on `make detect` in both modes on the `m4b` branch — the same handover red the 09/10 exploits already carry. It goes green the moment the zone lands.
