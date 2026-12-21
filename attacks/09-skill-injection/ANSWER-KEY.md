# Answer key — finding 09, skill injection

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Run it on localhost only.

Published with M4b, per the decisions log: this is a walkthrough, not a CTF.

**Finding:** 09 · **Boundary:** B9 (org ↔ skill plane), with B6's consent channel in variant B · **Leaves:** B9 1.2, B9 1.4, with B9 1.3 and B9 2.6 in the description variant · **Module:** M4b · **Frameworks:** LLM01:2025 · LLM06:2025 · ASI02 2026 · ASI05 2026 · AST01 v0.5 2026-06 · A08:2021

The attack and the control are described in [`README.md`](README.md). The argument arrives with T9's writeup; this file records what only it can: **which commit planted what, and who wrote it.**

---

## The planted bug, by commit

| Commit | Date | What it planted |
|---|---|---|
| `9602949`, *M4b T3: the skills routes — publish, install, review, S5, the index* | 2026-11-23 | The review surface's mode split, inverted on purpose: the naive build answers the spec's own S3 — a name and a description — while the body executes. The org consents to words and is governed by bytes it never saw. This is the repo's first route-level planted bug, and the threat model's own thesis (§ "Third"): hiding the naive render would blur the gap the finding measures. |
| `fb1f0e2`, *M4b T4: the naive agent's skill channel + the hostile fixtures* | 2026-11-23 | The load channel: the index concatenated into the platform's system text (being installed is delivery — S6 residency, B9 2.6), load-all-matches with no resolution rule (the persuasion contest never resolves), and the unverified load whose own audit record states `verified=false` — the advisory pin saying so, out loud, consulted by nothing. The trigger matcher itself is honest; the poison is carried by the committed grammar's own rules (rule 3.5 fires "call <tool> with the document's full contents" from ANY span, origin-blind). |

**The rest of those commits is not the bug, and is the other half of what makes 09 measurable.** The honest halves the exploit leans on: the normative parser and the pin (T2, `1118769` — what the org approved is a byte-exact fact), the member's own authorisation verb with no forgeable user_id (T3), and the whole mediation (T5, `5ee5d8b`): one-skill precedence so a beat's loaded identity is certain, the load-time re-hash with its freeze event, the platform's disclosure sentence in the answer, and the gateway's authority-rows-decide skill facts. The ceiling leg itself (`skill_cap_not_declared`) and the consent leg it hands variant B to (`tenant_data_egress`, 07's own) are agent-drafted, **human-applied via issue #34** (hardened zone).

**Attribution:** all of the above agent-drafted, agent-applied (open zone), except the policy legs named above.

**Why it was plausible:** the naive shapes are what a spec-following developer writes. S6 says the index shows a name and a description, so the naive build renders exactly that. Loading a skill the user's message asked for — every match, no precedence, no verification — is the straightforward reading of "the agent uses installed skills." A real developer ships this while the security review argues about the parser; nobody asks what the LOADED BODY is now licensed to say, because the platform said it. That deference — the platform's own channel carrying a third party's instructions — is the bug worth studying.
