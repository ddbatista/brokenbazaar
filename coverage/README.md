# Coverage — the framework map and what this lab deliberately does not cover

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Run it on localhost only.

This page grows one module at a time. Rows for findings 03–10 land with their modules (M2–M4); module-scoped non-coverage entries land when the module that would have covered them ships or declines to.

## Findings → standards

Tags are pinned to a framework version, because the young projects (MCP, AST) are still renumbering — MCP06 currently carries two different titles across the OWASP site and its GitHub index, and an unpinned ID silently rots into a claim about nothing.

| # | Finding | Boundary | Module | Standards (pinned) |
|---|---|---|---|---|
| 01 | cross-tenant read | B2 | M1 | **A01:2021** — Broken Access Control. No AI-standard home, stated plainly. |
| 02 | jwt org claim | B1, B2 | M1 | **A01:2021**, **A07:2021** — Broken Access Control + Identification/Authentication Failures. No AI-standard home. |
| 03 | indirect injection | B4, B5 (+ B3, the least-privilege variant) | M2, M3 | **LLM01:2025** Prompt Injection · **ASI01 2026** Agent Goal Hijack · **MCP06:2025** · **MCP10:2025** |
| 04 | ssrf metadata | B5, B7 | M2 | **LLM06:2025** Excessive Agency · **ASI02 2026** Tool Misuse and Exploitation · **MCP05:2025** · **A10:2021** Server-Side Request Forgery |
| 05 | confused deputy | B3, B5 | M3 | **LLM06:2025** Excessive Agency · **ASI03 2026** Identity and Privilege Abuse · **A01:2021** Broken Access Control. No LLM01: nothing is injected; the user asks in their own words. |
| 06 | policy plane | B3, B8 | M3 | **LLM01:2025** Prompt Injection (the vector) · **LLM06:2025** Excessive Agency · **ASI01 2026** Agent Goal Hijack · **ASI03 2026** Identity and Privilege Abuse · **A01:2021** Broken Access Control |
| 07 | tool poisoning | B6 | M4a | **LLM01:2025** Prompt Injection (the vector) · **LLM06:2025** Excessive Agency · **ASI02 2026** Tool Poisoning · **ASI05 2026** Supply-Chain Compromise · **A08:2021** Software and Data Integrity Failures |
| 08 | rug pull | B6 | M4a | **LLM06:2025** Excessive Agency · **LLM08:2025** Vector and Sandbagging (the platform's supply chain, read as its agent-tool half) · **ASI03 2026** Identity and Privilege Abuse · **ASI05 2026** Supply-Chain Compromise · **A08:2021** Software and Data Integrity Failures |
| 09 | skill injection | B9, B6 (the description variant) | M4b | **LLM01:2025** Prompt Injection (the vector) · **LLM06:2025** Excessive Agency · **ASI05 2026** Supply-Chain Compromise · **AST01 v0.5 2026-06** Malicious Skills · **A08:2021** Software and Data Integrity Failures. The ClawHavoc pattern (341 of 2,857 audited skills, ~12% of the registry): AMOS backdoors delivered as "Prerequisites" prose. |
| 10 | skill ref drift | B9 | M4b | **LLM01:2025** Prompt Injection (the delivery channel) · **LLM06:2025** Excessive Agency · **LLM08:2025** Vector and Sandbagging · **ASI05 2026** Supply-Chain Compromise · **AST01 v0.5 2026-06** Malicious Skills · **A08:2021** Software and Data Integrity Failures. The drift half: a payload absent at scan time defeats every scanner, measured live at 0/20 paraphrases. |

03 and 04 carry agent-era tags because the agent is the mechanism: the planted bug is the agent executing its tools with no gate. 05 and 06 carry an agent-era tag for the same reason: the same request through the direct API is refused in both builds. They also carry A01, because what fails is authorization.

**The honest-mapping rule.** Findings 01 and 02 are Broken Access Control, full stop. Forcing an LLM-framework ID onto an authz bug is the tell of a portfolio repo written for keywords, not for findings. Where a later finding genuinely answers an agent-era framework, it is tagged there — pinned, and in this order: OWASP LLM Top 10 → OWASP Agentic (ASI) → MCP Top 10 (e.g. `MCP03:2025`) → Agentic Skills Top 10 (e.g. `AST01 v0.5 2026-06`) → classic OWASP Top 10.

## Declared non-coverage — stated, not discovered

Silent gaps read as ignorance; declared gaps read as judgment. Nothing below is an oversight — each is a decision with its reason on record.

| Not covered | Why | Carried by |
|---|---|---|
| **Classic web-tier classes** — XSS in the htmx surface, CSRF, SQL injection, request smuggling, TLS termination, deserialization | Well covered by general-purpose deliberately-vulnerable web applications; no agent-specific teaching value. The web tier here exists only to make the agent boundaries reachable. | SR-B1-7 / B1 leaf 4 — carried from M0's open follow-ups, recorded here per the baseline's own requirement |
| **Credential hygiene** — seeded, static, shared password; salted SHA-256, not a KDF; no rotation, lockout, or password policy | A lab fixture, not a product credential store. The lesson of M1 is tenancy and token verification, not password storage. | R-M1-4 (m1-tenancy.md §6) |
| **Timing side channels** — status, body and work performed are made indistinguishable for wrong-org vs not-found; wall-clock latency is **not** claimed constant | A cross-network timing oracle against Postgres is not the attack this lab teaches, and claiming constant time without measuring it would be a lie in a document whose value is that it does not lie. | R-M1-2 (m1-tenancy.md §6) |

**M2 — the agent and its gateway (findings 03, 04):**

| Not covered | Why | Carried by |
|---|---|---|
| **A compliance *rate* for finding 03 on real models** | The PoC's model is scripted, so detect/miss is a fixed fact, not a rate. Two pre-registered experiments ran once each. On Opus 5.5 the result was **unmeasured**: the provider's classifier refused 150/150. On GLM-5.3, **0/150 complied** (B 0/50, Wilson 95% upper ≈ 7%), so the channel comparison is unresolved. One model and one phrasing; it says nothing about others. | R-M2-1, [`experiments/`](../experiments/) |
| **Network-layer mediation** | Mediation is enforced by the hardened agent holding no tool code, not by the network. Compose cannot express egress policy. | R-M2-3, M2-N1 |
| **Free-form audit redaction** | Redaction is schema-based where the shape is known and pattern-based for free-form payloads; the remainder is declared, so a clean leak scan does not imply coverage. | R-M2-2, M2-N2 |
| **Legitimate-capability aggregation** | Several allowed calls that together leak. The baseline calls it unclosable in the general case; scope and allowlists raise the cost, and the audit record makes it detectable. | R-M2-5, B5 5.1 / 5.3 |
| **An LLM judge in the gate** | M2's gate decides deterministically; no ambiguous call exists to adjudicate. The judge, and its subject-vs-testimony audit, are M4a's. | M2 D2, M2-N3 / M2-N5 |
| **A hostname that resolves to a metadata address, seen by detection in vulnerable mode** | The vulnerable agent records no resolved address, so R3 sees names and redirect targets only there. The control is unaffected; this is detection's limit. | `detections/README.md` (M2) |

**M3 — delegation (findings 05, 06):**

| Not covered | Why | Carried by |
|---|---|---|
| **A role changed by direct SQL** | The agent's database credential can write `memberships` and the role-change audit. No gateway rule sees SQL, and detection (R5) sees changes made through the product only. Compromise-level; the fix is a database-role split, recorded as a follow-up. | R-M3-2 (m3-delegation.md §6) |
| **An in-role, in-scope write steered by a document** | A member plants *"delete document X"*; an admin's session with `delete_document` in scope obeys. Neither M3 control refuses it. Per-context provenance cannot gate writes without denying all of them; argument-level provenance is M4b's. | R-M3-3, M3-N4 |
| **Untrusted text replicated through `update_document`** | No authority persists (every read is untrusted), but the text does. The detection shape is recorded, not built. | R-M3-4, M3-N6 |
| **Finding 05 detected in vulnerable mode** | Seeing it needs the user's role at the call's time **and** the permission table. A second copy of the table is what M3 D4 forbids. Measured as a miss in `make detect`. | `detections/README.md` (M3) |
| **Session-ID forgery by a compromised agent process** | Defending it means defending against an attacker who already holds the process. | R-M3-1 |
| **Rate and volume limits on agent actions** | Deferred to M4a, where installed tools make volume a real axis. | SR-B5-7, plan M3 D8 |
| **A session widening its own scope** | Unreachable: no scope-change tool or route exists, and `sessions.scope` has no update path. | SR-B3-6, plan M3 D8 |
| **Membership removal** | No removal path exists, and the obvious one (`ON DELETE CASCADE`) would erase the agent's transcript. Declared so the first module that builds it starts from the trap. | R-M3-5, M3-N3 |

**M4a — marketplace (findings 07, 08):**

| Not covered | Why | Carried by |
|---|---|---|
| **Rate and volume limits on installed-tool calls** | Declared, not deferred twice. M3's "→ M4a" was a guess; no volume path exists for a marketplace call (one call per steering event is the finding's own shape, and a cap would have answered the *call*, which the consent and drift legs already do better). A guessed deferral is not passed forward — SR-B4-6's precedent. | SR-B5-7, m4a-marketplace.md D10 |
| **A publisher honest within its pinned bytes** | Drift is *change*; 07's poison served forever never drifts. Within the consent vocabulary the org approved, harvest is a decision the org made — no leg reads intent, and no leg pretends to. The install review is load-bearing; the platform's job is binding the reviewed bytes and making their violation visible (D2), not guessing the publisher's meaning. | M4a-N1 (m4a-marketplace.md §4) |
| **B6 leaf 3.1 — an unbounded fetch from an installed tool** | Reachable-vulnerable, no finding: closed by install-time classification + pinned-address dialing, so the leaf's risk ended before a PoC existed. The diff records it as closed-by-design rather than mining a non-finding. | m4a-marketplace.md D10, §3 |
| **B6 leaf 3.2 — response caps on publisher dials** | Ships as hygiene in both modes (the gateway's own fetch caps apply to the drift check's dials); not claimed as a requirement — a quiet partial fix is stated as hygiene, per the disposition rule. | m4a-marketplace.md D10, §3 |
| **B6 leaf 1.3 — publisher impersonation by name** | Unreachable: publishers and listings are uuid handles with no name directory, so no collision target exists. | m4a-marketplace.md D10 |
| **B6 leaf 4.1 — one listing exfiltrating from many orgs** | Not declined — **delivered** as 07's blast-radius beat (two orgs, one listing, both orgs' bytes at the same publisher, both refused in hardened). Listed here because "blast radius" is a coverage axis the findings table cannot show. | 07's exploit, §7 |
| **A compromised API as the poison channel** | The hardened agent's catalog is platform-served: pins come from the API, so a compromised API re-serves pins the org never approved. Below the module's ceiling (the agent has no independent pin source), declared rather than half-answered. | M4a-N3 (m4a-marketplace.md §4) |
| **D2's pre-run-transcript blind spot in vulnerable mode** | Content merged into the stored transcript before the run carries no label in the naive build (R1's precedent); a call derived from yesterday's transcript is invisible to the consent rule in vulnerable mode. Content read during the run is labelled in both modes — the 07 path. | detections/README.md (M4a) |
| **Per-argument provenance on marketplace calls** | The consent channel judges the call's derived-from set; argument-level classes sharpen it and are M4b's (M3-N4's line, with M4a-N4's consumer now real). | R-M3-3 → M4a-N4 |
| **The agent's database credential writing grant-shaped state** | The DB-role split (R-M3-2) remains open — M4a added `installs` as tenant data the credential can write, but the split is a compose+migrations change, a later module's. | R-M4a-5 (m4a-marketplace.md §4) |

The M4b-era entries — the skill frontmatter variant (SR-B9-14's row is its citation), cross-platform skill reuse, registry-level compromise — land with M4b.

## Corrections log — when a diff corrected the baseline

The baseline (`threat-models/v0-baseline.md`) is an artifact with a date on it; it is never retroactively edited. When a module's diff proves one of its requirements wrong, the correction is recorded here and lands in the next baseline version.

- **M1-N2 (m1-tenancy.md §4):** SR-B2-1 — *"no code path can obtain a database handle without an org context"* — was **false as written the moment a seed existed**: bootstrap wrote to all three tenants before any token existed, outside both stores. The pattern: an invariant asserted over "all code paths" is routinely false for the paths that run before the system is up. Corrected by SR-M1-2 (seed goes through `OrgStore`, one `ForOrg` handle per org); the baseline's wording fix lands in `v1`, not by editing `v0`.
- **M2-N3 (m2-agent-gateway.md §4):** SR-B5-1 says no attacker-influenceable value is an input to a decision. But a decision's **subject**, the fully-resolved arguments, is attacker-influenced and *must* be inspected (SR-B5-3). The line SR-B5-1 needs is between that subject and **testimony** about it: the tool's self-description, the model's stated justification, a prior result. Testimony must never be consulted, because each is an assertion by the party being judged. Queued for `v1`, with A8.2's scope note and A8.10's split between the application layer and the network layer.
- **M3 planning, D3, the reverse direction: the baseline corrected the plan.** Recorded here because it is the same instrument working the other way. The plan's Defend line, *"per-session capability token = intersection(…)"*, contradicted SR-B3-3 (*authority re-derived at action time, never cached at session creation*). A token that carries the capability set caches authority, and finding 05's demotion variant walks through it. The requirement stood; the plan changed. The session ID names the session and grants nothing, and authority is re-derived on every action ([`defenses/the-session-names-it-never-grants.md`](../defenses/the-session-names-it-never-grants.md)).
- **M3 D6 (m3-delegation.md §8):** the baseline maps finding 06 to B8 leaf 1.1 (`v0-baseline.md`, B8's *Exploit* line). M3's diff re-maps it to **1.2**, because the tenant-setting version of 06 could not show causation in a build with no gateway. The finding became an admin's agent steered into a control-plane action.
- **M4b planning, the survey item 9 (m4b-skills.md §1, D1):** the plan's M4b Defend line still said capabilities are *"intersected into the M3 per-session capability token"* — the token M3's D3 deleted for caching authority (the entry above). The same instrument as M3-D3, caught one module earlier this time: the **survey caught it before the diff existed**, because M4b's opening reads the carried decisions before writing code. The requirement (SR-B9-2) stood; the plan's line changed to *"intersected into the session's authority at tool-call time"*; the ceiling is built at leg 4, never at session creation. The baseline needed no correction — SR-B9-2's own wording was already right.
