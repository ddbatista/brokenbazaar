# BrokenBazaar

[![ci](https://github.com/ddbatista/brokenbazaar/actions/workflows/ci.yml/badge.svg)](https://github.com/ddbatista/brokenbazaar/actions/workflows/ci.yml)

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only — never deploy it to a public network, never point it at real credentials or data, and never reuse its code in a production system. BrokenBazaar is fictional and unaffiliated with any company or product of a similar name.

A multi-tenant **AI agent marketplace**: orgs install third-party agent tools (MCP servers) and skill bundles, and an agent acts on their behalf. It is built to be broken, then fixed, on purpose.

This repo demonstrates the full **Product Security lifecycle** on one product, one module at a time:

```
threat model → build → attack → defend → regression test → detect → publish
```

## What this is not

**This is not a breadth catalogue of web vulnerabilities.** If you want a wide inventory of injection, XSS, CSRF and access-control exercises to drill against, use a general-purpose deliberately-vulnerable web application — that ground is already well covered, and this project does not try to compete there.

BrokenBazaar makes the opposite trade: **few vulnerabilities, complete lifecycles.** Ten findings total, each one carried from threat model → PoC → control → regression test → measured detection → written rationale for *why that control*. Depth per finding is the product; count is not.

The surface that matters here is the **agent**: delegation, tool capability, the context supply chain, and the marketplace that feeds both. The web tier exists only far enough to make those reachable.

## Status

| Module | Boundary | Threat model | Status |
|---|---|---|---|
| M0 Foundation | all | [`v0-baseline.md`](threat-models/v0-baseline.md) | ✅ complete |
| M1 Tenancy & Identity | B1, B2 | [`m1-tenancy.md`](threat-models/m1-tenancy.md) | ✅ complete — [01](attacks/01-cross-tenant-read/) · [02](attacks/02-jwt-org-claim/) |
| M2 Agent & Tool Gateway | B4, B5, B7 | [`m2-agent-gateway.md`](threat-models/m2-agent-gateway.md) | ✅ complete — [03](attacks/03-indirect-injection/) · [04](attacks/04-ssrf-metadata/) · real-model [experiments](experiments/) |
| M3 Delegation & Confused Deputy | B3, B5, B8 | [`m3-delegation.md`](threat-models/m3-delegation.md) | ✅ complete — [05](attacks/05-confused-deputy/) · [06](attacks/06-policy-plane/) |
| M4a Marketplace (MCP) | B6 | [`m4a-marketplace.md`](threat-models/m4a-marketplace.md) | ✅ complete — [07](attacks/07-tool-poisoning/) · [08](attacks/08-rug-pull/) |
| M4b Skills (SKILL.md) | B9 | [`m4b-skills.md`](threat-models/m4b-skills.md) | ✅ complete — [09](attacks/09-skill-injection/) · [10](attacks/10-skill-ref-drift/) · [skill-scanner](experiments/skill-scanner/) |
| M6 Publish & Program | — | — | ⬜ not started |

Each threat model is committed **before** the feature code it covers. M0's is the baseline for all
nine boundaries; every later module adds a diff against it rather than a new document.

## Trust boundaries

Every finding names the boundary it crosses.

| | Boundary |
|---|---|
| **B1** | Internet → API |
| **B2** | Tenant ↔ Tenant |
| **B3** | User → Agent (privilege escalation via prompt) |
| **B4** | Agent ↔ untrusted content (documents/web are data, never instructions) |
| **B5** | Agent → Tools (the capability boundary; the gateway) |
| **B6** | Platform ↔ Publisher (marketplace supply chain) |
| **B7** | App → Cloud (SA identity, metadata, egress) |
| **B8** | Control plane ↔ data plane (who can change policy) |
| **B9** | Platform ↔ context supply chain (who may place *instructions* in the agent's context) |

**Why B9 is its own boundary.** B5 is mediated by the gateway: every tool call passes a deterministic policy. (M2 D2 once deferred an LLM judge to M4a; the M4a diff closed that deferral by citation — the baseline's `SR-B5-1` forbids a gate that consults a tool's self-description, so every M4a decision point is deterministic and behaviour-vs-declaration belongs to detection. See `threat-models/m4a-marketplace.md` D9.) B4 says untrusted content is wrapped and marked as data, never concatenated as instructions. A poisoned *skill* defeats both by construction — it never crosses B5 (it enters at context-assembly time, before any tool call exists), and B4's rule is inapplicable because a skill *is* instructions the agent is meant to obey.

## Learn it

To work through the modules as a course, with guided labs, three paths by experience and a completion checklist, start at [`learn/`](learn/README.md).

## Run it

Requires Docker only.

```bash
make up          # start the stack
curl localhost:8080/healthz
make down        # stop and remove volumes
```

Every defense is behind a `HARDENED` flag, so the same PoC can be shown working, then failing:

```bash
make up                                                 # vulnerable — attacks exit 0
JWT_SECRET=<secret> TOOLS_SECRET=<secret> make harden   # hardened — the same attacks exit non-zero
```

Hardened mode refuses to start without the two secrets. Each can be any value of at least 8 characters, such as the output of `openssl rand -hex 16`. Give them on the command line of the command that needs them, as here. **Never `export` them or put them in a `.env` file.** Either way they reach the vulnerable build at its next `make up`, which then stops falling back to its committed development secret, so one of M1's planted weaknesses (M1-N1) quietly disappears. [`learn/README.md`](learn/README.md#what-you-need-today) has the details.

The lifecycle is runnable end to end, asserted, in both modes:

```bash
JWT_SECRET=<secret> TOOLS_SECRET=<secret> make attack   # every PoC × both modes, asserted (regression suite)
JWT_SECRET=<secret> TOOLS_SECRET=<secret> make detect   # replays + probe sweep; measured detect-vs-miss matrices
make faults   # a broken gate must never read as "control held" (hardened)
```

## Layout

| Path | Contents |
|---|---|
| `app/` | Go: API, agent loop, store, tools |
| `gateway/` | Python: tool mediation + policy. The LLM judge from [jev-lab](https://github.com/ddbatista/jev-lab) is **deferred to M4a** — M2's gate has no ambiguous calls to adjudicate (`threat-models/m2-agent-gateway.md`, D2) |
| `attacks/` | One dir per finding: `exploit.py`, `README.md`, `expected.json`, `ANSWER-KEY.md` |
| `defenses/` | Control design docs — *why* this control, not just what |
| `detections/` | Detection rules + replay harness + coverage report |
| `fixtures/` | Attacker-controlled artifacts as first-class test data. M2 adds two Compose fixtures from one image: `collector` (`attacker.example`, the exfiltration sink finding 03 asserts against — **a layout amendment**: it was not in the M0 reservations, see `threat-models/m2-agent-gateway.md` D6) and `mock-metadata` (`metadata.google.internal`, finding 04). `evil-mcp/` (M4a) and `evil-skill/` (M4b) follow |
| `threat-models/` | v0 baseline + one diff per module, committed *before* the feature |
| `experiments/` | Pre-registered real-model measurements, each run once, outside CI (M2 D1b/D1c — **a layout amendment**, recorded in `threat-models/m2-agent-gateway.md` §8). `make measure` reads the key from `MODEL_API_KEY` only |
| `coverage/` | Framework map + **declared non-coverage** |
| `writeups/` | Blog-grade, one per finding |
| `learn/` | The guided track: one guide per module, written for a learner rather than a reviewer, with paths, challenges and knowledge checks. Guides change no product code and quote only facts CI asserts (**a layout amendment**: it was not in the M0 reservations; recorded in [`learn/README.md`](learn/README.md), added after M4b to make the finished modules teach). |
| `infra/` | Reserved — deployment topology is out of scope for now |
| `spvs/` | Pipeline self-assessment (M6) |

## Frameworks

Findings are tagged in this order — OWASP LLM Top 10 → OWASP Agentic (ASI) → [MCP Top 10](https://owasp.org/www-project-mcp-top-10/) → [Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/) → classic OWASP Top 10 where it genuinely applies — with the framework version pinned in the tag, because the MCP and AST projects are young and still renumbering.

Where a finding has no AI-standard home it is tagged classic and says so. `coverage/` also lists what this lab **deliberately does not cover**, and why.

## License

MIT — see [LICENSE](LICENSE). Security policy and safe-use terms: [SECURITY.md](SECURITY.md).
