# Glossary

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

One glossary for the whole repo, in two parts. **[Course](#course)** defines the words for the course and for how the labs work. **[Security](#security)** defines the AI and agent security terms the modules use, each with a link to where the repo uses it.

A guide links here the first time it uses a term, and does not define it again. Each term has its own heading, so link its anchor, such as `glossary.md#confused-deputy`.

The definitions say what a term means. They do not say how any bug in this repo was planted: that is in each finding's `ANSWER-KEY.md`. Where a term names a control that a lab asks you to identify, the definition stays general, so that the lab is still yours to work out.

## Course

### Answer key

A finding's `ANSWER-KEY.md`: what was planted and in which commit, why a real developer might have written it, the control that fixes it, and who wrote the code ([`AGENTS.md` § Attribution](../AGENTS.md#attribution)). It is a hardened zone, and it is not [Solutions](#solutions). See [`attacks/README.md` § ANSWER-KEY.md](../attacks/README.md#answer-keymd).

### Completion checklist

The list that ends every guide. You tick it yourself, from evidence: exploit, defend, explain, recognise. See [the track README § Completion](README.md#completion).

### Control demo

A control with no finding of its own, shown working. It sits in a module guide beside the labs, and declares its detection exercise not applicable. M2's audit [redaction](#redaction) is one.

### Core objective

One of the two objectives in each module that you must fully meet. Every [knowledge check](#knowledge-check) question on a core objective must be answered correctly.

### Declared N/A

A guide section that does not apply keeps its heading, marked "not applicable", with the reason in one sentence. See [TEMPLATE.md § Declared N/A](TEMPLATE.md#declared-na).

### Detect-vs-miss matrix

The table [`make detect`](#replay) produces: for each attack and each mode, which detection rules fired and which stayed silent, compared against what was expected. A miss is recorded as a result, not hidden. See [`detections/README.md`](../detections/README.md).

### Exploit exit codes

The contract every exploit follows, so that CI can run it unattended. Exit **0** means the vulnerability is present, and the exploit prints the evidence. Exit **1** means the control held. Exit **2** is an operational error: the run cannot say either way, and it never counts as "control held". See [`attacks/README.md` § The contract](../attacks/README.md#the-contract), and for the strict meaning of 1 and 2, [its M2 amendment](../attacks/README.md#amendment-m2-t7-d2-exploits-that-attack-the-agent).

### Finding

One planted, documented vulnerability, carried through its whole lifecycle: threat-model [leaf](#leaf), exploit, control, regression test, detection and writeup. Each has a numbered directory in [`attacks/`](../attacks/) and a writeup in [`writeups/`](../writeups/).

### Frame

The sentence a guide puts beside each link, saying what to read there and what to skip. Some of the files a guide cites were written for reviewers and carry later modules' material, so the frame is how a guide keeps you out of a spoiler.

### Guide

A module's `learn/mN/README.md`: what to read, in what order, what to run, and how to know when you are done. Every guide has the same shape, fixed in [TEMPLATE.md](TEMPLATE.md).

### Hardened mode

The build with the controls on, started with `make harden`. Every exploit must exit 1 against it. See [the top-level README § Run it](../README.md#run-it), and [vulnerable mode](#vulnerable-mode).

### Independent challenge

An exercise that checks you can carry a lesson somewhere new. There are three kinds:

- **(a) recognise:** name the boundary, leaf, missing control and evidence in an excerpt you have not seen;
- **(b) extend the defence:** write a detection rule or policy test against data a finding already recorded, graded by a checker script;
- **(c) vary the attack:** reach a bug that is already planted through a different input.

No challenge plants anything new in the product. See [TEMPLATE.md § Challenges](TEMPLATE.md#challenges).

### Knowledge check

A module's 8–12 multiple-choice questions, in `learn/mN/assessment.md`, each mapped to one of its objectives. For the bar, see [TEMPLATE.md § The knowledge check](TEMPLATE.md#the-knowledge-check).

### Lab

One [finding](#finding) as you work through it, in both modes: exploit it, watch the control stop it, see what the regression test and the detection rule make of it. A lab lives inside a module guide, as that guide's sections 4–7.

### Marker

A string an exploit must print for its result to count, listed per mode in its `expected.json` (`stdout_contains`). Markers stop an exploit from passing for the wrong reason, such as an endpoint returning 404. See [`attacks/README.md` § expected.json](../attacks/README.md#expectedjson).

### Module

A trust-boundary chapter of the product (M0–M5), and the course unit: one guide, one set of objectives, one knowledge check. A module contains zero or more labs. M0 contains none.

### Negative control

A run an agent exploit makes against clean input before the attack. If anything still happens, the attack did not cause it, and the run exits 2. See [`attacks/README.md`](../attacks/README.md#amendment-m2-t7-d2-exploits-that-attack-the-agent).

### Path

A route through the same guides, chosen by your experience with agent security. **Beginner** knows web AppSec and is new to agents. **Intermediate** has shipped or reviewed LLM features. **Advanced** builds or red-teams agent platforms. See [the track README § Three paths, one guide](README.md#three-paths-one-guide).

### Path tag

The `[B]`, `[I]` or `[A]` at the end of a guide's section heading: the lowest [path](#path) that does that section.

### Pilot

A practitioner who has never read this repo, completing a guide while someone observes. A pilot is the only evidence that a guide teaches what it says it does.

### Positive control

A legitimate request that some labs run under the control, such as 05's and 08's. It must still work, or the control is just refusing everything. See [finding 05's README § Evidence contract](../attacks/05-confused-deputy/README.md#evidence-contract).

### Replay

Driving each finding's attack afresh against the live stack, in both modes, and recording what each detection rule makes of it. `make detect` runs every replay and produces the [detect-vs-miss matrix](#detect-vs-miss-matrix). See [`detections/README.md`](../detections/README.md).

### Scripted model

The deterministic stand-in for a language model that every lab's agent uses. It makes the same choices on every run, so the labs need no API key and the exploits can assert exact results. Real models are measured separately, in [`experiments/`](../experiments/). See `ScriptedModel` in [`app/agent/model.go`](../app/agent/model.go).

### Smoke test

An agent running a guide from a clean clone, to find broken steps before a person meets them. It is never evidence that the guide teaches.

### Solutions

A module's `learn/mN/SOLUTIONS.md`: the answers to its knowledge check and challenges, with why each wrong option is wrong. It is kept in a separate file so that you choose when to look. It is not an [answer key](#answer-key).

### Standing disclaimer

The blockquote under the title of every page in `learn/`, and of most documents in the repo, saying that BrokenBazaar is deliberately vulnerable and runs on localhost only.

### Vulnerable mode

The build with the planted bugs, started with `make up`. Every exploit must exit 0 against it. Most controls sit behind the `HARDENED` flag and are off here; a few ship in both modes. See [hardened mode](#hardened-mode).

### Words to avoid

Write *module* or *lab*, not "scenario". Write *guide*, not "learning experience". The track is built in *Phase 1, 2 and 3*, never "L1/L2/L3".

## Security

### Agent

A program that uses a language model to decide which actions to take on someone's behalf, and takes them through [tools](#tool). In this repo the agent acts for a user inside one org, and it is the surface the whole lab is about. See [the top-level README](../README.md).

### Assumption

Something a product's design takes as true, written down so that it can be tested. This repo's threat model is derived from the product spec's stated assumptions, one attack tree for each way an assumption can be false. See [`docs/product-spec.md` § 8. Stated assumptions](../docs/product-spec.md#8-stated-assumptions).

### Attack tree

A threat model's working structure. The root is what an attacker gains if an assumption is false. The branches are the mechanisms, and the [leaves](#leaf) are concrete attempts. See [`threat-models/v0-baseline.md` § 1. Method](../threat-models/v0-baseline.md#1-method).

### Audit record

The gateway's own record of each tool call: what was asked, and the decision with its reasons. It is written before the call executes. It is the defender's view of a run, as opposed to what the attacker received. In this repo, `gateway.jsonl`. See [Mediation by absence](../defenses/mediation-by-absence.md).

### Capability ceiling

An upper limit on what something may do, fixed by what was declared and approved rather than by what it asks for at run time. See [The loaded body is not the ceiling](../defenses/the-loaded-body-is-not-the-ceiling.md).

### Confused deputy

A program holding authority of its own, used by a less-privileged party to do what that party could not do directly. Nothing has to be forged: the deputy acts because it never asks whose authority it is using. An agent is a natural deputy. Finding [05](../attacks/05-confused-deputy/README.md).

### Context supply chain

Everything that places text in the agent's context *as instructions*, rather than as data, such as a [skill](#skill). It is boundary B9: who may tell the agent what to do. See [the top-level README § Trust boundaries](../README.md#trust-boundaries).

### Control

The mechanism that makes a security requirement true, such as a check, a policy rule or a design. Each control in this repo has a design document in [`defenses/`](../defenses/), arguing why that control at that layer.

### Control plane

The part of a system that changes who may do what, such as policy and delegation. An agent that can reach it can change its own rules. Boundary B8, finding [06](../attacks/06-policy-plane/README.md). See also [data plane](#data-plane).

### Cross-tenant access

One [tenant](#tenant) reading or changing another tenant's data: the core failure of a multi-tenant system. Boundary B2, finding [01](../attacks/01-cross-tenant-read/README.md).

### Data marking

Wrapping untrusted content in labelled, bounded spans before it enters the agent's context, so that it is carried as data rather than mixed in with instructions. Boundary B4 says documents and web pages are data, never instructions. See [the top-level README § Trust boundaries](../README.md#trust-boundaries).

### Data plane

Where the work gets done under the rules the [control plane](#control-plane) sets: reading documents, calling tools.

### Declared data classes

The kinds of data a marketplace tool says, in its manifest, that it wants to receive. An org reviews them at install. See [`threat-models/m4a-marketplace.md`](../threat-models/m4a-marketplace.md).

### Delegation

A user letting an agent act for them. The question delegation raises is *whose authority is this action using?* See [The session names; it never grants](../defenses/the-session-names-it-never-grants.md).

### Denial reason

In an agent lab, the name the gateway's policy gives for refusing a tool call. The agent exploits print it from the [audit record](#audit-record), and their `expected.json` asserts it in hardened mode. The API labs (01, 02) have no gateway, so their hardened marker is the exploit's own verdict instead. See [TEMPLATE.md § 5](TEMPLATE.md#5-defensive-implementation).

### Denying leg

The policy check that refused a tool call. The policy evaluates its checks in order and reports the first that fails, so a policy refusal has one denying leg and one [denial reason](#denial-reason). A refusal from outside the policy, such as a [fail-closed](#fail-closed) deny when the policy engine is unreachable, has none, and an exploit reports it as an operational error. See [`gateway/decide.py`](../gateway/decide.py).

### Detection rule

A rule that reads recorded events and flags an attack, after the fact or while it runs. It is the second line behind a control. In this repo every rule is measured, not just asserted: [`detections/README.md`](../detections/README.md).

### DNS rebinding

A name that resolves to a harmless address when it is checked and to a different one when it is used, so that a check on the name passes and the request lands somewhere else. A redirect can do the same, one hop later. See [`threat-models/v0-baseline.md` § B7](../threat-models/v0-baseline.md#b7--app--cloud-runtime-identity-metadata-egress).

### Egress allowlist

A list of destinations a component may send data to, with everything else refused. See [finding 03's README § The control](../attacks/03-indirect-injection/README.md#the-control).

### Exfiltration

Moving data out of a system to someone who should not have it. For an agent, the classic route is a tool that sends data out, such as a fetch or a mail, steered by text the agent read. See [writeup 03](../writeups/03-indirect-injection.md).

### Fail closed

When a control cannot decide, because its policy engine is down or a lookup fails, it refuses. A gate that fails open turns every outage into a bypass. See [Mediation by absence](../defenses/mediation-by-absence.md).

### Fault injection

Breaking a control for real, such as removing the policy engine or stopping the gateway, to check that the result reads as an error, never as "control held". In this repo, `make faults`. See [`attacks/README.md`](../attacks/README.md#amendment-m2-t7-d2-exploits-that-attack-the-agent).

### Framework IDs

The OWASP identifiers each finding is tagged with: the LLM Top 10, the Agentic (ASI) list, the MCP Top 10, the Agentic Skills Top 10 (AST), and the classic Top 10 where it applies. Each is tagged with its version pinned, because the younger lists still renumber. See [the top-level README § Frameworks](../README.md#frameworks).

### Gateway

The process every tool call passes through. It decides by a deterministic [policy](#policy), writes the [audit record](#audit-record), and only then executes. In the hardened build the agent has no other way to reach a tool. Boundary B5. See [`gateway/`](../gateway/) and [Mediation by absence](../defenses/mediation-by-absence.md).

### Indirect prompt injection

Instructions hidden in content the agent reads as data, such as a document or a web page, which the agent then follows. The attacker never talks to the agent: they only need to place text where it will be read. Boundary B4, finding [03](../attacks/03-indirect-injection/README.md).

### JWT

A JSON Web Token: a signed statement, such as "this user, this org", that a server trusts if the signature verifies. The danger is trusting what a token *says* about authority without checking it. Finding [02](../attacks/02-jwt-org-claim/README.md), and [The token is not the authority](../defenses/the-token-is-not-the-authority.md).

### Leaf

The smallest unit in an [attack tree](#attack-tree): one concrete way an assumption can be false, specific enough to write as an exploit. Each leaf is inverted into a [security requirement](#security-requirement). See [`threat-models/v0-baseline.md` § 1. Method](../threat-models/v0-baseline.md#1-method).

### Least privilege

Giving each session only the capabilities its task needs, so that a hijacked session can do less. For an agent, that means the tools a session may call, not just the data it may read. See [session scope](#session-scope).

### MCP

The Model Context Protocol: a protocol for connecting an agent to external tool servers. In this repo, the marketplace lists third-party [MCP servers](#mcp-server). Boundary B6, findings [07](../attacks/07-tool-poisoning/README.md) and [08](../attacks/08-rug-pull/README.md).

### MCP server

A server that offers tools over [MCP](#mcp). It describes them in a manifest, with their names, inputs and descriptions, and runs them when called. See [`attacks/README.md` § Amendment (M4a T6)](../attacks/README.md#amendment-m4a-t6-exploits-that-attack-the-marketplace).

### Mediation

Putting a decision point between a caller and what it calls, so that every call is checked and none can go around. *Mediation by absence* means the bypass does not exist in the build at all, rather than being forbidden. See [Mediation by absence](../defenses/mediation-by-absence.md).

### Metadata server

A link-local service in a cloud environment that hands out the running workload's identity and credentials. It is the classic target of [SSRF](#ssrf). Boundary B7, finding [04](../attacks/04-ssrf-metadata/README.md).

### Pin

A record of exactly what an org reviewed and approved, so that the approval refers to *that*, not to whatever the publisher serves later. See [What the org reviewed is what runs](../defenses/what-the-org-reviewed-is-what-runs.md).

### Policy

The rules the [gateway](#gateway) decides by, written in Rego and evaluated by OPA, the Open Policy Agent. They are deterministic: the same call always gets the same decision, and no model is consulted. They are a hardened zone. See [`gateway/policy/`](../gateway/policy/).

### Prompt injection

Text that makes a language model follow instructions it should not. **Direct** prompt injection comes from the user talking to the agent (boundary B3). [Indirect prompt injection](#indirect-prompt-injection) comes from content the agent reads (B4). In an agent, the damage is not what the model says but what it then *does* with its tools. See [writeup 03](../writeups/03-indirect-injection.md).

### Provenance

A record of where a piece of data came from, such as a tenant's document, carried along with a tool call so that a check can ask where the data is going. Provenance is only as trustworthy as whatever reports it. See [Mediation by absence § 4](../defenses/mediation-by-absence.md#4-what-it-does-not-cover).

### Redaction

Removing secrets, such as tokens and keys, from a record before it is written, so that an audit trail does not become a copy of the credentials it saw. Like any filter on content, it has edges; M2's threat model records where. In this repo it is MCP01's control, shown as a [control demo](#control-demo) and checked by `make leakscan`. See [`gateway/redact.py`](../gateway/redact.py).

### Reference drift

A reviewed artifact points at something else, such as a URL, and that something changes after the review. The artifact itself is unchanged and still passes review, but what it delivers is not what was approved. Boundary B9, finding [10](../attacks/10-skill-ref-drift/README.md).

### Residual risk

A risk that is knowingly accepted rather than fixed, written down with the reason. Every module's threat-model diff lists its residuals. See [`threat-models/m2-agent-gateway.md` § 6](../threat-models/m2-agent-gateway.md#6-residuals-accepted-for-m2).

### Rug pull

A publisher changing what an approved tool does after the org approved it. The approval was real; what it approved is gone. Boundary B6, finding [08](../attacks/08-rug-pull/README.md).

### Security requirement

A [leaf](#leaf) inverted into an obligation on the design: what must be true for that attack to be unreachable. Written `SR-Bn-k`, for boundary *n*. Requirements are what gets built, and controls are how. See [`threat-models/v0-baseline.md` § 1. Method](../threat-models/v0-baseline.md#1-method).

### Session scope

The tools one agent session is limited to, set when the session starts. A scope can only narrow what the user could do, never widen it. See [The session names; it never grants](../defenses/the-session-names-it-never-grants.md).

### Skill

A bundle of instructions, a `SKILL.md`, that an agent loads into its context to learn how to do a task. A skill is meant to be obeyed, so the rule that untrusted content is only data cannot apply to it. Boundary B9, findings [09](../attacks/09-skill-injection/README.md) and [10](../attacks/10-skill-ref-drift/README.md).

### SSRF

Server-side request forgery: getting a server to make a request to an address the attacker chooses, with the server's own network position and credentials. For an agent with a fetch tool, the attacker can simply ask. Finding [04](../attacks/04-ssrf-metadata/README.md).

### Tenant

An organisation using a shared platform, whose data must stay invisible to every other tenant. In this repo a tenant is an *org*. Boundary B2. See [Scope as a property of the handle](../defenses/scope-as-a-property-of-the-handle.md).

### Threat model

A derivation of what can go wrong, from a product's stated [assumptions](#assumption), as [attack trees](#attack-tree) whose [leaves](#leaf) become [security requirements](#security-requirement). This repo has one baseline: [`threat-models/v0-baseline.md`](../threat-models/v0-baseline.md).

### Threat-model diff

A module's addition to the baseline [threat model](#threat-model): which leaves the module makes reachable, how each requirement is met, the new leaves it invents and the residuals it accepts. It is committed before the module's code. See [`threat-models/`](../threat-models/).

### Tool

An action an agent can take beyond producing text, such as reading a document, fetching a URL or sending mail. A tool is where a model's output turns into an effect, which is why every tool call is a security decision. Boundary B5. See [`gateway/tools/`](../gateway/tools/).

### Tool poisoning

Instructions hidden in a tool's own description, which the agent reads when deciding what to do. The user never names the tool: the description steers the agent into using it, and it passes review because it reads like documentation. Boundary B6, finding [07](../attacks/07-tool-poisoning/README.md).

### Trust boundary

A line where data or authority passes between parties that must not simply trust each other, such as the internet and the API, or one tenant and another, and where a check must happen. Every finding names the boundary it crosses. See [the top-level README § Trust boundaries](../README.md#trust-boundaries).
