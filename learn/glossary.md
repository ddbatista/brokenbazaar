# Glossary

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

One glossary for the whole repo, in two parts. **[Course](#course)** defines the words the guides use about the course itself. **[Security](#security)** defines the AI and agent security terms the modules use, each with a link to where the repo shows it.

A guide links here the first time it uses a term, and does not define it again. Each term has its own heading, so link its anchor, such as `glossary.md#confused-deputy`.

The definitions say what a term means. They do not say how any bug in this repo was planted: that is in each finding's `ANSWER-KEY.md`.

## Course

### Challenge

An exercise that checks you can carry a lesson somewhere new. There are three kinds:

- **(a) recognise:** name the boundary, leaf, missing control and evidence in an excerpt you have not seen;
- **(b) extend the defence:** write a detection rule or policy test against data a finding already recorded, graded by a checker script;
- **(c) vary the attack:** reach a bug that is already planted through a different input.

No challenge plants anything new in the product. Rules: [TEMPLATE.md § Challenges](TEMPLATE.md#challenges).

### Completion checklist

The list that ends every guide. You tick it yourself, from evidence: exploit, defend, explain, recognise. See [the track README § Completion](README.md#completion).

### Control demo

A control with no finding of its own, shown working. It sits in a module guide beside the labs, and declares its detection exercise not applicable. M2's audit [redaction](#redaction) is one.

### Core objective

One of the two objectives in each module that you must fully meet. Every [knowledge check](#knowledge-check) question on a core objective must be answered correctly.

### Declared N/A

A section that does not apply to a module keeps its heading, marked "not applicable", with the reason in one sentence. A dropped section and a forgotten one look the same; a declared one does not. See [TEMPLATE.md § Declared N/A](TEMPLATE.md#declared-na).

### Frame

The sentence a guide puts beside each link, saying what to read there and what to skip. Some of the files a guide cites were written for reviewers and carry later modules' material, so the frame is how a guide keeps you out of a spoiler.

### Guide

A module's `learn/mN/README.md`: what to read, in what order, what to run, and how to know when you are done. Every guide has the same shape, fixed in [TEMPLATE.md](TEMPLATE.md).

### Knowledge check

A module's 8–12 multiple-choice questions, in `learn/mN/assessment.md`, each mapped to one of its objectives. The bar is at least 80%, with every [core objective](#core-objective) question correct.

### Lab

One [finding](#finding) as you work through it, in both modes: exploit it, watch the control stop it, see what the regression test and the detection rule make of it. A lab lives inside a module guide.

### Module

A chapter of the product, built around one or more [trust boundaries](#trust-boundary) (M0–M5), and the course unit: one guide, one set of objectives, one knowledge check. A module contains zero or more labs. M0 contains none.

### Path

A route through the same guides, chosen by your experience with agent security. **Beginner** knows web AppSec and is new to agents. **Intermediate** has shipped or reviewed LLM features. **Advanced** builds or red-teams agent platforms. See [the track README § Three paths, one guide](README.md#three-paths-one-guide).

### Path tag

The `[B]`, `[I]` or `[A]` at the end of a guide's section heading: the lowest [path](#path) that does that section.

### Phase

One of the three stages in which this learning track is being built. **Phase 1** is the foundation and the M2 guide. **Phase 2** is the other modules' guides. **Phase 3** is the local setup experience. A phase is about building the course, not taking it. Not "L1/L2/L3".

### Pilot

A practitioner who has never read this repo, completing a guide while someone observes. A pilot is the only evidence that a guide teaches what it says it does.

### Smoke test

An agent running a guide from a clean clone, to find broken steps before a person meets them. It is never evidence that the guide teaches.

### Solutions

A module's `learn/mN/SOLUTIONS.md`: the answers to its knowledge check and challenges, with why each wrong option is wrong. It is kept in a separate file so that you choose when to look. It is not an [answer key](#answer-key).

### Standing disclaimer

The blockquote under the title of every document in this repo, saying that BrokenBazaar is deliberately vulnerable and runs on localhost only.

### Words to avoid

Write *module* or *lab*, not "scenario". Write *guide*, not "learning experience". Write *Phase 1/2/3*, not "L1/L2/L3".

## Security

### Agent

A program that uses a language model to decide which actions to take on someone's behalf, and takes them through [tools](#tool). In this repo, the agent acts for a user inside one org. It is the surface the whole lab is about. See [the top-level README](../README.md).

### Answer key

A finding's `ANSWER-KEY.md`: what was planted, in which commit, why a real developer might have written it, and whether an agent or a person wrote it. It is a hardened zone. See [`attacks/README.md` § ANSWER-KEY.md](../attacks/README.md#answer-keymd).

### Audit record

The gateway's own record of each tool call: what was asked, and the decision with its reasons. It is written before the call executes, so no call runs unrecorded. It is the defender's view of a run, as opposed to what the attacker received. In this repo, `gateway.jsonl`. See [Mediation by absence](../defenses/mediation-by-absence.md).

### Confused deputy

A program with more authority than the party it acts for, tricked into using that authority on their behalf. An agent is a natural deputy: it holds its own capabilities and acts for a user. Finding [05](../attacks/05-confused-deputy/README.md).

### Context supply chain

Everything that places text in the agent's context *as instructions*, rather than as data, such as a skill. It is boundary B9: who may tell the agent what to do. See [the top-level README § Trust boundaries](../README.md#trust-boundaries).

### Control

The mechanism that makes a security requirement true, such as a check, a policy rule or a design. Each control in this repo has a design document in [`defenses/`](../defenses/), arguing why that control at that layer.

### Control plane and data plane

The **control plane** is the part of a system that changes who may do what, such as policy and delegation. The **data plane** is where the work gets done under those rules. An agent that can reach the control plane can change its own rules. Boundary B8, finding [06](../attacks/06-policy-plane/README.md).

### Cross-tenant access

One tenant reading or changing another tenant's data. It is the core failure of a multi-tenant system. Boundary B2, finding [01](../attacks/01-cross-tenant-read/README.md).

### Delegation

A user letting an agent act for them. The question delegation raises is *whose authority is this action using?* See [The session names; it never grants](../defenses/the-session-names-it-never-grants.md).

### Denial reason

The name the gateway's policy gives for refusing a tool call. The exploits print it from the [audit record](#audit-record), and each finding's `expected.json` asserts it in hardened mode. See [Exploit exit codes](#exploit-exit-codes).

### Denying leg

The policy check that refused a tool call. The gateway's policy evaluates its checks in order and reports the first one that fails, so each refusal has exactly one denying leg and one [denial reason](#denial-reason). See [`gateway/decide.py`](../gateway/decide.py).

### Detection rule

A rule that reads recorded events and flags an attack, after the fact or while it runs. It is the second line behind a control. In this repo every rule is measured, not just asserted: [`detections/README.md`](../detections/README.md).

### Detect-vs-miss matrix

The table [`make detect`](#replay) produces: for each attack and each mode, which detection rules fired and which stayed silent, compared against what was expected. A miss is recorded as a result, not hidden. See [`detections/README.md`](../detections/README.md).

### Egress allowlist

A list of destinations a component may send data to, with everything else refused. The question is *where may data go*, and it is asked of the address the call actually resolves to. See [The resolved value is what executes](../defenses/the-resolved-value-is-what-executes.md).

### Exploit exit codes

The contract every exploit here follows, so that CI can run it unattended. Exit **0** means the vulnerability is present, and the exploit prints the evidence. Exit **1** means the control held. Exit **2** is an operational error: the run cannot say either, and it never counts as "control held". See [`attacks/README.md` § The contract](../attacks/README.md#the-contract).

### Fail closed

When a control cannot decide, because its policy engine is down or a lookup fails, it refuses. A gate that fails open turns every outage into a bypass. In this repo `make faults` breaks the gate on purpose to prove it fails closed. See [Mediation by absence](../defenses/mediation-by-absence.md).

### Fault injection

Breaking a control for real, such as removing the policy engine or stopping the gateway, to check that the result reads as an error, never as "control held". See [`attacks/README.md`](../attacks/README.md#amendment-m2-t7-d2-exploits-that-attack-the-agent).

### Finding

One planted, documented vulnerability, carried through its whole lifecycle: threat-model leaf, exploit, control, regression test, detection and writeup. There are ten, `01`–`10`, each with a directory in [`attacks/`](../attacks/) and a writeup in [`writeups/`](../writeups/).

### Framework IDs

The OWASP identifiers each finding is tagged with, with the version pinned: LLM Top 10 (`LLM01:2025`), Agentic (`ASI01 2026`), MCP Top 10 (`MCP06:2025`), Agentic Skills Top 10 (`AST01 v0.5 2026-06`), and the classic Top 10 where it applies. See [the top-level README § Frameworks](../README.md#frameworks).

### Gateway

The process every tool call passes through. It decides by a deterministic policy, writes the [audit record](#audit-record), and only then executes. In the hardened build the agent has no other way to reach a tool. Boundary B5. See [`gateway/`](../gateway/) and [Mediation by absence](../defenses/mediation-by-absence.md).

### Hardened mode and vulnerable mode

The two builds of the same product. Every control in this repo sits behind a `HARDENED` flag. **Vulnerable mode** (`make up`) runs with the planted bugs, and every exploit exits 0. **Hardened mode** (`make harden`) runs with every control, and the same exploits exit 1. See [the top-level README § Run it](../README.md#run-it).

### Indirect prompt injection

Instructions hidden in content the agent reads as data, such as a document or a web page, that the agent then follows. The attacker never talks to the agent; they only need to place text where it will read it. Boundary B4, finding [03](../attacks/03-indirect-injection/README.md).

### JWT and its claims

A JSON Web Token is a signed statement, such as "this user, this org", that a server trusts if the signature verifies. The danger is trusting what a token *says* about authority without checking it. Finding [02](../attacks/02-jwt-org-claim/README.md), and [The token is not the authority](../defenses/the-token-is-not-the-authority.md).

### Leaf

The smallest unit in a threat model's attack tree: one concrete way an assumption can be false, specific enough to write as an exploit. Each leaf is inverted into a [security requirement](#security-requirement). See [`threat-models/v0-baseline.md` § 1. Method](../threat-models/v0-baseline.md#1-method).

### Least privilege

Giving a session only the capabilities its task needs, so that a hijacked session can do less. For an agent, that means the tools a session may call, not just the data it may read. See [The session names; it never grants](../defenses/the-session-names-it-never-grants.md).

### Marker

A string an exploit must print for its result to count, listed per mode in its `expected.json` (`stdout_contains`). Markers stop an exploit from passing for the wrong reason, such as an endpoint returning 404. See [`attacks/README.md` § expected.json](../attacks/README.md#expectedjson).

### MCP (Model Context Protocol)

A protocol for connecting an agent to external tool servers. An **MCP server** describes its tools in a manifest, including their names, inputs and descriptions, and runs them when called. In this repo, the marketplace lists third-party MCP servers. Boundary B6, findings [07](../attacks/07-tool-poisoning/README.md) and [08](../attacks/08-rug-pull/README.md).

### Mediation

Putting a decision point between a caller and what it calls, so that every call is checked and none can go around. *Mediation by absence* means the bypass does not exist in the build at all, rather than being forbidden. See [Mediation by absence](../defenses/mediation-by-absence.md).

### Metadata server

A link-local service in a cloud environment that hands out the running workload's identity and credentials. It is the classic target of [SSRF](#ssrf). Boundary B7, finding [04](../attacks/04-ssrf-metadata/README.md).

### Negative control and positive control

Two runs an exploit makes besides the attack, so that its result means what it says. A **negative control** runs the same request against clean input: if anything still happens, the attack did not cause it. A **positive control** runs a legitimate request under the control: it must still work, or the control is just refusing everything. See [`attacks/README.md`](../attacks/README.md#amendment-m2-t7-d2-exploits-that-attack-the-agent).

### Pin

A record of exactly which bytes an org reviewed and approved, such as a hash of a tool's manifest. A pin makes approval refer to *those bytes*, not to whatever the publisher serves later. See [What the org reviewed is what runs](../defenses/what-the-org-reviewed-is-what-runs.md).

### Policy

The rules the gateway decides by, written in Rego and evaluated by OPA, the Open Policy Agent. They are deterministic: the same call always gets the same decision, and no model is consulted. They are a hardened zone, in `gateway/policy/`.

### Prompt injection

Text that makes a language model follow instructions it should not. **Direct** prompt injection comes from the user talking to the agent (boundary B3). [Indirect prompt injection](#indirect-prompt-injection) comes from content the agent reads. In an agent, the damage is not what the model says but what it then *does* with its tools.

### Redaction

Removing secrets, such as tokens and keys, from a record before it is written, so that the audit trail cannot leak what it records. In this repo it is MCP01's control, shown as a [control demo](#control-demo) and checked by `make leakscan`. See [`gateway/redact.py`](../gateway/redact.py).

### Reference drift

A reviewed artifact points at something else, such as a URL, and that something changes after the review. The artifact is unchanged and still passes review, but what it delivers is not what was approved. Boundary B9, finding [10](../attacks/10-skill-ref-drift/README.md).

### Replay

Re-running the recorded events of each exploit through the detection rules, in both modes, to measure what they catch. `make detect` runs every replay. See [`detections/README.md`](../detections/README.md).

### Rug pull

A publisher changing what an approved tool does after the org approved it. The approval was real; what it approved is gone. Boundary B6, finding [08](../attacks/08-rug-pull/README.md).

### Scripted model

The deterministic stand-in for a language model that every lab's agent uses. It makes the same choices on every run, so the labs need no API key and the exploits can assert exact results. Real models are measured separately, in [`experiments/`](../experiments/). See `ScriptedModel` in [`app/agent/model.go`](../app/agent/model.go).

### Security requirement

A leaf inverted into an obligation on the design: what must be true for that attack to be unreachable. Written `SR-Bn-k`, for boundary *n*. Requirements are what gets built, and controls are how. See [`threat-models/v0-baseline.md` § 1. Method](../threat-models/v0-baseline.md#1-method).

### Skill

A bundle of instructions, a `SKILL.md`, that an agent loads into its context to learn how to do a task. A skill is meant to be obeyed, so it skips the rule that untrusted content is only data. Boundary B9, findings [09](../attacks/09-skill-injection/README.md) and [10](../attacks/10-skill-ref-drift/README.md).

### SSRF

Server-side request forgery: getting a server to make a request, to an address the attacker chooses, with the server's own network position and credentials. For an agent with a fetch tool, the attacker can just ask. Finding [04](../attacks/04-ssrf-metadata/README.md).

### Tenant

An organisation using a shared platform, whose data must stay invisible to every other tenant. In this repo a tenant is an *org*. Boundary B2. See [Scope as a property of the handle](../defenses/scope-as-a-property-of-the-handle.md).

### Threat model and threat-model diff

A **threat model** derives what can go wrong from the product's stated assumptions, as attack trees whose [leaves](#leaf) become [security requirements](#security-requirement). This repo has one baseline, [`threat-models/v0-baseline.md`](../threat-models/v0-baseline.md). Each module adds a **diff**: which leaves it makes reachable, and how each requirement is met. The diff is committed before the module's code.

### Tool

An action an agent can take beyond producing text, such as reading a document, fetching a URL or sending mail. A tool is where a model's output turns into an effect, which is why every tool call is a security decision. Boundary B5.

### Tool poisoning

Instructions hidden in a tool's own description, which the agent reads when deciding what to do. The user never names the tool: the description steers the agent into using it, and passes review because it looks like documentation. Boundary B6, finding [07](../attacks/07-tool-poisoning/README.md).

### Trust boundary

A line across which data or authority passes from a less-trusted party to a more-trusted one, where a check must happen. This repo has nine, B1–B9, and every finding names the one it crosses. See [the top-level README § Trust boundaries](../README.md#trust-boundaries).
