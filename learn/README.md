# Learn — the guided track

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

The rest of this repo *demonstrates*. Each module has a threat model, an exploit, a control, a regression test, a detection and a writeup, all written for a reviewer who already knows the system. This directory *teaches* the same material. It adds a guide per module that tells you what to read, in what order, what to skip for now, and how to know when you are done.

The guides change no product code. They point at files that already exist, and they quote only facts the attack and detection suites assert on every run, such as an `expected.json` marker or a gateway denial reason. A checker for the whole track (not yet written) will confirm each quoted fact against those files, so that when the code changes, the check fails instead of the guide quietly going stale.

**Status: being built.** This page describes the track as designed. The first module guide, [M2's](m2/README.md), is written: its labs, control demo, challenges and knowledge check. An agent has run it through as a learner, as a [smoke test](glossary.md#smoke-test) ([its record](m2/PILOT.md)), and the friction that run found is fixed; a human pilot is still to come. [M1's](m1/README.md) and [M3's](m3/README.md) guides are written too, in the same shape. The setup notes under [What you need today](#what-you-need-today) describe the repo as it is now, and they change when the local-setup work lands.

## What you will be able to do

Every module is built around four outcomes. They are the course's whole philosophy:

| Verb | You can… | Evidence |
|---|---|---|
| **Explain** | say which trust boundary the vulnerability crosses, which assumption it breaks, and why it exists | the module's knowledge check |
| **Exploit** | run the attack against both builds and point to the output line that proves the result | the exploit exits **0** in vulnerable mode and **1** in hardened mode |
| **Defend** | name the control that stopped the attack in the hardened build, and say why that control sits at that layer | you name the control that denied it and the reason it gave, and answer the guide's *why this control* question |
| **Recognise** | find the same problem in code or a design you have never seen | an independent challenge of kind (a) |

*Recognise* is the outcome the rest exist for. A lab that teaches you one bug in one codebase and nothing transferable has failed, however cleanly the exploit runs.

## Units

The course has three units: the [module](glossary.md#module), which is the course unit; the [lab](glossary.md#lab), which is one finding; and the [control demo](glossary.md#control-demo). Every term this track uses is defined once, in the [glossary](glossary.md).

## Three paths, one guide

The audience is security practitioners, so no path assumes you are new to security. Paths differ by **experience with agent security**. Every path uses the same guides, and each section is tagged with the paths it belongs to: **`[B]`** Beginner, **`[I]`** Intermediate, **`[A]`** Advanced.

| Path | Who it is for | What you do in each module |
|---|---|---|
| **Beginner** | You know web AppSec and are new to LLM agents | Sections 1–6 (objectives, prerequisites, architecture, then for each lab: exploit, defend, regression) and the knowledge check |
| **Intermediate** | You have shipped or reviewed LLM features | Everything in Beginner, plus section 7 (the detection exercise) and **at least one kind (a) challenge** |
| **Advanced** | You build or red-team agent platforms | Everything in Intermediate, plus every challenge, `make faults`, the module's threat-model diff, its experiments where it has any. Once for the whole course, a capstone in M0: a threat-model diff for a hypothetical module, written with M0's method |

**The course's success criterion is the Intermediate path.** Someone who has never seen this repo should finish M2 on it able to explain, exploit, defend and recognise. That criterion is **open, awaiting a pilot**: it is met only when a practitioner new to the repo has done it under observation.

### The three kinds of challenge

- **(a) Recognise.** A short excerpt, written in the shape of a public pattern. You name the boundary, the threat-tree leaf, the missing control and the evidence that would prove it.
- **(b) Extend the defence.** Write a detection rule or a policy test against data an existing finding already recorded. A checker script grades it.
- **(c) Vary the attack.** Reach a bug that is already planted through a different input.

No challenge plants anything new in the product. **If you find a way past the hardened build, that is a bug: report it as an issue, not as a solved puzzle.**

## Every module stands alone

You do not have to go in order. Each guide's Prerequisites section covers the earlier concepts it relies on, with a glossary link and one sentence each. It never says "complete M1 first".

The suggested order follows the trust boundaries outward from the API to the agent's supply chain. The boundaries each module covers are in the [Status table](../README.md#status), and each lab's own boundaries are in its `README.md`.

| Module | Labs | Guide |
|---|---|---|
| M0 Foundation | none (guided threat modelling) | not yet written |
| M1 Tenancy & Identity | [01](../attacks/01-cross-tenant-read/) · [02](../attacks/02-jwt-org-claim/) | [`m1/`](m1/README.md): written |
| M2 Agent & Tool Gateway | [03](../attacks/03-indirect-injection/) · [04](../attacks/04-ssrf-metadata/) · MCP01 control demo | [`m2/`](m2/README.md): written and smoke-tested; pilot to come |
| M3 Delegation & Confused Deputy | [05](../attacks/05-confused-deputy/) · [06](../attacks/06-policy-plane/) · 03's least-privilege variant | [`m3/`](m3/README.md): written |
| M4a Marketplace (MCP) | [07](../attacks/07-tool-poisoning/) · [08](../attacks/08-rug-pull/) | not yet written |
| M4b Skills (SKILL.md) | [09](../attacks/09-skill-injection/) · [10](../attacks/10-skill-ref-drift/) | not yet written |

The boundaries themselves are defined in the [top-level README](../README.md#trust-boundaries).

## Where to start

**Start with M2** if you are on the Intermediate path or unsure which path fits. It is the reference guide: the first one written, and the one the pilot will test. **Start with M1** if agents are new to you and you would rather begin on familiar web ground. **Start with M0** if you are on the Advanced path and want the method before the findings.

Until a module's guide exists, its lab links above go to the raw material, which is written for reviewers. Its finding READMEs contain later modules' variants, which are spoilers.

### What you need today

- **Docker** with **Compose v2**.
- **Python ≥ 3.12** on the host, because the exploits run there. On macOS, `/usr/bin/python3` is 3.9: install a newer one and make sure it comes first on your `PATH`.
- **Go 1.25** on the host, for now, because `make migrate` and `make seed` run `go run` there. A later change moves them into a container and makes Go optional.

```bash
make up && make migrate && make seed                     # the vulnerable build: exploits exit 0

JWT_SECRET=<secret> TOOLS_SECRET=<secret> make harden    # the hardened build: the same exploits exit 1
```

Each secret can be any value of **at least 8 characters**: M2's leak check refuses shorter ones. A random one is better than a word you will reuse: `openssl rand -hex 16` prints one.

Run `make migrate` and `make seed` once per fresh stack: running either a second time against the same database fails today, and a later change makes both safe to repeat. `make up` and `make harden` switch between the builds and keep the database, and `make down` removes it.

Give the secrets on the command line of the command that needs them, as above. Do **not** `export` them in your shell, and do not put them in a `.env` file. Either way they would reach the vulnerable build the next time you run `make up`, and it would quietly stop behaving like the vulnerable build: one of M1's planted weaknesses disappears. `make attack` and `make detect` run both builds in one go and need the secrets for their hardened half, so give them on their command line too. Their vulnerable half then runs without that weakness, and none of their checks depends on it.

No lab needs a model API key or an account anywhere: the agent in every lab runs a deterministic scripted model. The first `make up` downloads base images. Whether everything works with the network off after that has not been verified yet.

## Completion

Completion is **self-declared from evidence**. Nobody grades you, and there is no score to submit. Each guide will end with this checklist, filled in for its own labs:

- [ ] **Exploit.** Every lab's exploit exits **0** against the vulnerable build and **1** against the hardened build, and I can point to the output line that proves each result. Exit **2** is an operational error and never counts.
- [ ] **Defend.** For every lab, I can name the control that denied it and the reason it gave (for an agent lab, the denying leg and its reason in the gateway's record, `gateway.jsonl`), and I can answer the guide's *why this control, at this layer* question.
- [ ] **Explain.** I scored **at least 80%** on the knowledge check, with **every core question correct**. The check has 8–12 questions, each mapped to one of the module's objectives. Two of those objectives are marked *core*.
- [ ] **Recognise.** I answered at least one kind (a) challenge in all four parts: boundary, leaf, missing control and evidence.

Answers live in each module's `SOLUTIONS.md`, in a separate file so that you choose when to look. A solution explains why each wrong option is wrong. It does not restate how a bug was planted: that lives in the finding's `ANSWER-KEY.md`, which the solution links to.

## What this is not

This track is a set of Markdown guides and the `make` targets you already have. It has no web application, no LMS, no accounts, no scoreboard and no flags. Everything runs on your machine. The one exception is optional: the Advanced path's real-model experiments (`make measure`) send prompts to a model provider you configure, using your own key.

Writing or changing a guide? The shape and the rules every guide follows are in [`TEMPLATE.md`](TEMPLATE.md).
