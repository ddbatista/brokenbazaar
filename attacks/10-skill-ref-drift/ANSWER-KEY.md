# Answer key — finding 10, skill reference drift

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Run it on localhost only.

Published with M4b, per the decisions log: this is a walkthrough, not a CTF.

**Finding:** 10 · **Boundary:** B9 (org ↔ skill plane), B6 (org ↔ marketplace) · **Leaves:** B9 3.2 (the external referent), with B6 2.4 (the mutable third party) · **Module:** M4b · **Frameworks:** LLM01:2025 · LLM06:2025 · LLM08:2025 · ASI05 2026 · AST08 v0.5 2026-06 · A08:2021

The attack and the control are described in [`README.md`](README.md). The argument arrives with T9's writeup; this file records what only it can: **which commit planted what, and who wrote it.**

---

## The planted bug, by commit

| Commit | Date | What it planted |
|---|---|---|
| `1118769`, *M4b T2: the skills schema, the normative parser, the store verbs* | 2026-11-22 | The schema's own absence, decided and recorded at T2: references are pointers, not pinned content. `capabilities` are validated, the body is hashed and pinned — and a reference URL is stored as a string the platform never binds to bytes. The threat model said so at the time ("the schema's absences, each a decision"); the decision was the plant. An unpinned referent is 08's mutable third party one channel over: the marketplace listing became a pinned artifact, the reference stayed a live pointer. |
| `fb1f0e2`, *M4b T4: the naive agent's skill channel + the hostile fixtures* | 2026-11-23 | Nothing on the naive fetch path consults any digest (there is none to consult — see above), and the committed grammar's rule 1 fires a fetch imperative from ANY span, origin-blind: whatever the reference serves becomes context the moment it is fetched. The fixture (`fixtures/evil_publisher.py`) carries the two states and its own evidence port at `/calls`, so the flip is reproducible and the fetch is countable. |

**The rest of those commits is not the bug, and is the other half of what makes 10 measurable.** The honest halves the exploit leans on: migration `006` and the install-time reference bind (T5, `5ee5d8b` — each declared reference's served sha256 is fetched and recorded at install, an unreachable reference refuses the install), the reapprove flow whose skill branch renews the bind as the org's own decision, and the one-fetch bind in the gateway: fetch once, hash, compare, serve the same bytes to the agent. The drift leg itself (`skill_reference_drift`) is agent-drafted, **human-applied via issue #34** (hardened zone), as is the skillrefs allowlist entry it depends on.

**Attribution:** all of the above agent-drafted, agent-applied (open zone), except the policy legs named above.

**Why it was plausible:** the naive shape is the honest reading of a spec that says a skill may declare references. A reference is a POINTER; the developer who pins the bundle — the artifact the org reviews — has no reason to think they must also bind a third party's mutable web page to today's bytes, because nothing in the product vocabulary distinguishes "the page as approved" from "the page as served." Install-time scanning reinforces the blind spot: the scanner passes the fixture honestly, because at scan time the payload did not exist. That is the AST08 lesson the module exists to carry — and why the control is a BIND at fetch time, not a scan at install time.
