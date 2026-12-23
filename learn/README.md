# Learn — the guided track

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

The rest of this repo *demonstrates*. Each module has a threat model, an exploit, a control, a regression test, a detection and a writeup, all written for a reviewer who already knows the system. This directory *teaches* the same material. It adds a guide per module that tells you what to read, in what order, what to skip for now, and how to know when you are done.

The guides change no product code. They point at files that already exist and that CI already checks. Where a guide quotes a fact, it is a fact the suite asserts on every run, such as an `expected.json` marker or a gateway denial reason. So when the code changes, the suite fails instead of the guide quietly going stale.

## What you will be able to do

Every module is built around four outcomes. They are the course's whole philosophy:

| Verb | You can… | Evidence |
|---|---|---|
| **Explain** | say which trust boundary the vulnerability crosses, which assumption it breaks, and why it exists | the module's knowledge check |
| **Exploit** | run the attack against the vulnerable build and point to the output line that proves it | the exploit exits **0** in vulnerable mode |
| **Defend** | show the same attack failing against the hardened build, name the control that stopped it, and say why that control sits at that layer | the exploit exits **1** in hardened mode, and you name the control that denied it and the reason it gave |
| **Recognise** | find the same problem in code or a design you have never seen | an independent challenge of kind (a) |

*Recognise* is the outcome the rest exist for. A lab that teaches you one bug in one codebase and nothing transferable has failed, however cleanly the exploit runs.

## Units

- **Module:** one trust-boundary chapter (M0–M5) and the course unit: one guide, one set of objectives, one knowledge check.
- **Lab:** one finding, worked through in both modes. A module contains zero or more labs.
- **Control demo:** a control with no finding of its own, shown working. An example is the audit redaction in M2 (MCP01).

## Three paths, one guide

The audience is security practitioners, so no path assumes you are new to security. Paths differ by **experience with agent security**. Every path uses the same guides, and each section is tagged with the paths it belongs to: **`[B]`** Beginner, **`[I]`** Intermediate, **`[A]`** Advanced.

| Path | Who it is for | What you do in each module |
|---|---|---|
| **Beginner** | You know web AppSec and are new to LLM agents | Sections 1–6 (objectives, prerequisites, architecture, then for each lab: exploit, defend, regression) and the knowledge check |
| **Intermediate** | You have shipped or reviewed LLM features | Everything in Beginner, plus section 7 (the detection exercise) and **at least one kind (a) challenge** |
| **Advanced** | You build or red-team agent platforms | Everything in Intermediate, plus every challenge, `make faults`, the module's threat-model diff, its experiments where it has any, and a capstone: a threat-model diff for a hypothetical module, written with M0's method |

**The course's success criterion is the Intermediate path.** Someone who has never seen this repo should finish M2 on it able to explain, exploit, defend and recognise.

### The three kinds of challenge

- **(a) Recognise.** A short excerpt, written in the shape of a public pattern. You name the boundary, the threat-tree leaf, the missing control and the evidence that would prove it.
- **(b) Extend the defence.** Write a detection rule or a policy test against data an existing finding already recorded. A checker script grades it.
- **(c) Vary the attack.** Reach a bug that is already planted through a different input.

No challenge plants anything new in the product. **If you find a way past the hardened build, that is a bug: report it as an issue, not as a solved puzzle.**

## Every module stands alone

You do not have to go in order. Each guide's Prerequisites section covers the earlier concepts it relies on, with a glossary link and one sentence each. It never says "complete M1 first".

The suggested order follows the trust boundaries outward from the API to the agent's supply chain:

| Module | Boundaries | Labs | Guide |
|---|---|---|---|
| M0 Foundation | all nine | none (guided threat modelling) | not yet written |
| M1 Tenancy & Identity | B1, B2 | [01](../attacks/01-cross-tenant-read/) · [02](../attacks/02-jwt-org-claim/) | not yet written |
| M2 Agent & Tool Gateway | B3, B4, B5 | [03](../attacks/03-indirect-injection/) · [04](../attacks/04-ssrf-metadata/) · MCP01 control demo | **the reference guide, written first** |
| M3 Delegation & Confused Deputy | B3, B5, B8 | [05](../attacks/05-confused-deputy/) · [06](../attacks/06-policy-plane/) | not yet written |
| M4a Marketplace (MCP) | B6 | [07](../attacks/07-tool-poisoning/) · [08](../attacks/08-rug-pull/) | not yet written |
| M4b Skills (SKILL.md) | B9 | [09](../attacks/09-skill-injection/) · [10](../attacks/10-skill-ref-drift/) | not yet written |

The boundaries themselves are defined in the [top-level README](../README.md#trust-boundaries).

## Where to start

**Start with M2** if you are on the Intermediate path or unsure which path fits. It is the reference guide, the first one written and the one the track is tested against. **Start with M1** if agents are new to you and you would rather begin on familiar web ground. **Start with M0** if you are on the Advanced path and want the method before the findings.

Until a module's guide exists, its lab links above go to the raw material, which is written for reviewers. Its finding READMEs contain later modules' variants, which are spoilers.

### What you need today

- **Docker** with **Compose v2**.
- **Python ≥ 3.12** on the host, because the exploits run there. On macOS, `/usr/bin/python3` is 3.9: install a newer one and make sure it comes first on your `PATH`.
- **Go 1.25** on the host, for now, because `make migrate` and `make seed` run `go run` there. A later change moves them into a container and makes Go optional.

```bash
make up && make migrate && make seed     # the vulnerable build: exploits exit 0

export JWT_SECRET=<any-value> TOOLS_SECRET=<any-value>
make harden                              # the hardened build: the same exploits exit 1
```

Run `make migrate` and `make seed` once per fresh stack. `make harden` keeps the database, and `make down` removes it. Running either command a second time against the same database fails today; a later change makes both safe to repeat.

Do **not** put those secrets in a `.env` file. Compose loads `.env` in both modes, so it would quietly replace the vulnerable build's fallback secret and erase one of M1's planted weaknesses. Export them in your shell instead.

No lab needs a model API key or an account anywhere. The agent in every lab runs a deterministic scripted model.

## Completion

Completion is **self-declared from evidence**. Nobody grades you, and there is no score to submit. Each guide ends with this checklist, filled in for its own labs:

- [ ] **Exploit.** Every lab's exploit exits **0** against the vulnerable build, and I can point to the output line that proves it. Exit **2** is an operational error and never counts.
- [ ] **Defend.** Every lab's exploit exits **1** against the hardened build. I can name the control that denied it and the reason it gave (for an agent lab, the gateway leg and denial reason in `gateway.jsonl`), and I can answer the guide's *why this control, at this layer* question.
- [ ] **Explain.** I scored **at least 80%** on the knowledge check, with **every core question correct**. Two of each module's objectives are marked *core*.
- [ ] **Recognise.** I answered at least one kind (a) challenge in all four parts: boundary, leaf, missing control and evidence.

Answers live in each module's `SOLUTIONS.md`, in a separate file so that you choose when to look. A solution explains why each wrong option is wrong. It does not restate how a bug was planted: that lives in the finding's `ANSWER-KEY.md`, which the solution links to.

## What this is not

This track is a set of Markdown guides and the `make` targets you already have. It has no web application, no LMS, no accounts, no scoreboard and no flags. Everything runs on your machine, and nothing you do here leaves it.
