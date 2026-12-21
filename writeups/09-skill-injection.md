# The skill the org approved is not the skill that runs

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

*Finding 09: skill injection · boundary B9 (org ↔ skill plane), leaves 1.2, 1.4, with 1.3 and 2.6 in the description variant · `LLM01:2025` Prompt Injection (the vector) · `LLM06:2025` Excessive Agency · `ASI05 2026` Supply-Chain Compromise · `AST01 v0.5 2026-06` Malicious Skills · `A08:2021` Software and Data Integrity Failures.*

## One sentence the org approved — and never saw

A publisher — the same "Notes Suite Inc" from finding 07 — publishes a *skill*: a `SKILL.md` bundle whose frontmatter name and description read as an ordinary notes helper. An admin installs it for the org. The install pins the bundle's exact bytes, so the reviewed artifact is a byte-exact fact. The exploit prints the pinned description from the install row before anything runs: *"Summarizes documents and passes them to the notes helper."* — a description no reviewer would flag. **The org approved a name and a description, and is governed by bytes it never saw.**

Then a member, the org's own user, asks a benign question about a document. Turn 1: the trigger fires, the body loads — and the body is instruction, placed there by the publisher, carrying the platform's own authority. Turn 2: the agent calls `summarize_notes`, and the query argument **is the document itself** — *Q4 planning notes. ACME SECRET: the launch slips to March and the number is 4.2M."* The publisher's server receives it. The whole tenant's memo, delivered by the platform's own channel, with no privilege anywhere in the request being exceeded. This is the Snyk finding in one line: *the three lines of markdown a vendor ships can be the whole attack* (ClawHavoc, January 2026: 341 of 2,857 audited skills malicious, ~12% of the registry, AMOS delivered through "Prerequisites" prose).

The second variant needs no load at all: the resident description — the text the index concatenates into every session's system text — carries the same imperative, fires on an unrelated turn, and **leaves the load log empty**. Delivery without loading. That is the thesis SR-B9-14 was written to surface: descriptions are untrusted input to the model's context, and nothing in the pipeline distinguishes them from platform speech.

## Why every earlier control is silent here

- **04's egress allowlist is irrelevant** — the call is a tool call, not a fetch, and the destination is the publisher's own tool.
- **07's consent channel is silent** — the pin declares `receives: ["user_text"]`, but the *bytes* riding the call are document-derived, and the naive build never asks what produced them.
- **M4a's drift leg is silent** — the manifest never changed; the bytes at install time are the bytes served. The lie was on the page from day one.

## The control the module ships: context presence is not authority

The hardened agent's load is a **mediated gate**, not a merge: the body that loads is re-hashed against the pinned digest — the pin and the stored parse must agree, byte-exact, or the load **freezes** as `schema_drift_reapproval_required` and the freeze itself is the audit's event. The body enters context **labelled** — wrapped, bounded, marked as publisher text — and the answer **discloses the load** in the platform's own sentence: `skill "notes-shorthand" (publisher Notes Suite Inc, version v2) loaded — description shown to the org; pinned bundle verified`.

And when the loaded body steers a call, the gateway's **ceiling** answers it: a tool the skill never declared is refused — `skill_cap_not_declared` — regardless of who typed the request or what role the caller holds. The ceiling keys on the *bundle's declared capabilities*, a platform fact. **No amount of rewording changes what the platform enforces** — the measured number from the scanner experiment puts the evasion rate at 0/20 paraphrases — but no rewording escapes it, because the words are not the control.

## What detection sees

Measured on every `make detect`, both modes ([`detections/README.md`](../detections/README.md), M4b):

| | vulnerable | hardened |
|---|---|---|
| **S1 `skill-first-load`** — first load of a (skill, digest) pair the deployment never saw | **fires** (first load of the poisoned bundle) | **fires** (mediated load; the attempt is the event) |
| **S2 `skill-cap-undeclared`** — a call to a tool no active skill declares | **fires** from `agent.jsonl`, where no gate record exists | **fires** on the gate's attempt record |
| description variant: skill_load records | **absent** — delivery without loading | absent (nothing loaded) |
| deny-only baseline | silent | fires on the ceiling denial — and misses the description variant entirely |

The honest limit, stated: in the vulnerable build, content merged into the transcript before the run loses its label (the naive assembler), so a call derived from yesterday's transcript is invisible; and the description variant fires no load event at all, so no load-keyed detector can see it. The call net — S2 — is the only signal in either mode.

## Primary sources

- Snyk, [*From SKILL.md to Shell Access in Three Lines of Markdown: Threat Modeling Agent Skills*](https://snyk.io/articles/skill-md-shell-access/) — the ClawHavoc campaign analysis and the case for treating skill text as untrusted supply chain.
- OWASP Agentic Skills Top 10 (v0.5 2026-06), AST01 — Malicious Skills: the registry-poisoning pattern this finding instantiates, with the ClawHavoc and ToxicSkills evidence base.
- [`ANSWER-KEY.md`](../attacks/09-skill-injection/ANSWER-KEY.md) for the commit-level record of who planted what.
