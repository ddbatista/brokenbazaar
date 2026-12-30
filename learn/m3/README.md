# M3 — Delegation & Confused Deputy

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

When a user asks an [agent](../glossary.md#agent) to do something, the agent acts for them. This module is about whose authority that action uses. It has two [labs](../glossary.md#lab). In [finding](../glossary.md#finding) 05, a user who may only read asks the agent to delete a document, and it does. In finding 06, a document asks an admin's agent to make its author an admin, and it does. Nothing is forged in either. Lab 05 also covers the M3 part of finding 03, its [least-privilege](../glossary.md#least-privilege) variant, because it tests another check of the same control.

Each section is tagged with the lowest [path](../glossary.md#path) that does it: **`[B]`** Beginner, **`[I]`** Intermediate, **`[A]`** Advanced. The paths and what each one covers are in [the track's README](../README.md#three-paths-one-guide).

## 1. Objectives [B]

By the end of this module you can:

1. Name the [trust boundaries](../glossary.md#trust-boundary) each lab crosses, and the [assumption](../glossary.md#assumption) each attack breaks. *(explain)*
2. **Core.** Say why an agent that acts with its own access is a [confused deputy](../glossary.md#confused-deputy), and why the fix re-checks the user's authority on every action rather than issuing the session a token of its permissions when it opens. *(explain)*
3. Run exploits 05 and 06, and finding 03's least-privilege variant, against both builds, and point to the output line that proves each result. *(exploit)*
4. Trace each refusal in the hardened build to its [denying leg](../glossary.md#denying-leg) in the gateway's record, and say which fact about the session or its user that leg checked. *(defend)*
5. **Core.** Say why the check that stops finding 05 allows finding 06's call, and why the rule that refuses it belongs to the action rather than to anyone's role. *(defend)*
6. Say why each hardened run also needs a [positive control](../glossary.md#positive-control), and what a check that refused everything would print without one. *(defend)*
7. **`[I]`** Read the module's [detect-vs-miss matrix](../glossary.md#detect-vs-miss-matrix), and say why no rule sees finding 05 in the vulnerable build while finding 06 is seen in both. *(explain)*
8. In code or a design you have never seen, name the boundary, the threat-tree [leaf](../glossary.md#leaf), the missing [control](../glossary.md#control) and the evidence for an agent that acts with more authority than its user, or that can change who holds authority. *(recognise)*

## 2. Prerequisites [B]

This module stands alone. It uses these ideas from earlier modules:

- A [tenant](../glossary.md#tenant) is one customer organisation, called an org here. Everything in this module happens inside one org, Acme.
- A [trust boundary](../glossary.md#trust-boundary) is a line where data or control passes between parties that trust each other differently. Every finding names the one it crosses.
- A [finding](../glossary.md#finding) is one planted, documented vulnerability, with an exploit, a control and a regression test.
- [Vulnerable mode](../glossary.md#vulnerable-mode) and [hardened mode](../glossary.md#hardened-mode) are the two builds of the same code. The exploit must succeed against the first and be stopped by the second.
- An [exploit's exit code](../glossary.md#exploit-exit-codes) is its verdict: **0** the vulnerability is present, **1** the control held, **2** an operational error that proves neither.
- An [agent](../glossary.md#agent) calls [tools](../glossary.md#tool). In the hardened build every tool call goes through the [gateway](../glossary.md#gateway), which decides by [policy](../glossary.md#policy) and writes an [audit record](../glossary.md#audit-record) before anything runs. The first of the policy's checks to fail is the call's [denying leg](../glossary.md#denying-leg), and it names the [denial reason](../glossary.md#denial-reason).
- The lab's agent runs a [scripted model](../glossary.md#scripted-model), which does what any text in front of it says, every time. Finding 06 relies on that: its instruction arrives in a document, which is [indirect prompt injection](../glossary.md#indirect-prompt-injection).
- A [negative control](../glossary.md#negative-control) is the same request without the attack, run first, to show the attack caused what follows.

**Setup** is in the track README's [What you need today](../README.md#what-you-need-today). Do it before Lab 05.

## 3. Architecture [B]

M3 uses the API and its Postgres database, the **agent** and the **gateway**. The fixtures that stand in for the outside world belong to M2 and later modules. Leave them running and ignore them.

**Roles.** Each user has one role in their org. A **viewer** may read documents. A **member** may also create and update them. An **admin** may also delete them and change other users' roles. The direct API enforces these roles **in both builds**: a viewer who sends a delete to the API directly gets a 403 from either one. So the planted bug is not missing authorization. It lives only on the path through the agent. M3's [threat-model diff](../glossary.md#threat-model-diff), its additions to the [threat model](../glossary.md#threat-model), records this as decision D1: read the first table in [§1 of the diff](../../threat-models/m3-delegation.md#1-the-decisions-under-test), under D1, and the paragraph after it.

**Sessions.** A user opens an agent session and asks for something. The session records whom it acts for, and its [session scope](../glossary.md#session-scope): the tools the session asked for when it opened. The agent has four tools that matter here: read a document, update one, delete one, and change a member's role. Read the second table in the same section, under D2, for which role may use which tool, and why the update tool is there at all.

**What happens to a call is the whole module.** In the vulnerable build, the agent runs every tool itself, with its own database access. In the hardened build, the gateway asks the API, on every call, what this session's user may do **now**, and refuses what they may not. That is [delegation](../glossary.md#delegation) done so that the agent can never do more than its user.

M3 also changed the login tokens, which M1 introduced. Since M3, the hardened build's tokens carry only who the user is: no org and no role. The hardened API looks both up on every request. The vulnerable build still puts both in the token, and its direct routes read the role from there. Lab 06 needs that fact. If you did M1, this is the update under option D in [§2 Options considered](../../defenses/the-token-is-not-the-authority.md#2-options-considered) of *The token is not the authority*: read it now, and skip the rest of that section, which is M1's.

M3 covers three of the platform's [trust boundaries](../../README.md#trust-boundaries), listed in the repo's README; read the rows for B3, B5 and B8:

- **B3**, user → agent: a session acts within the authority of the user it was created for.
- **B5**, agent → tools: the capability boundary, where the gateway sits.
- **B8**, [control plane](../glossary.md#control-plane) ↔ [data plane](../glossary.md#data-plane): who may change the rules is decided apart from the work done under them.

For where each lab sits in the threat tree, read [§2 of M3's threat-model diff](../../threat-models/m3-delegation.md#2-baseline-leaves-this-module-makes-reachable). Read the first table: each row is a [leaf](../glossary.md#leaf), and the rows that point to a finding are the ones you will exploit. Skip the second table, of leaves not reachable in M3, until after the labs.

**`[A]`** Read [M3's threat-model diff](../../threat-models/m3-delegation.md) in full. It was committed before any of M3's code. Look for four things: the paragraph at the top on why the first plan for finding 06 was dropped before any code existed; D3, which rejects the plan's own capability token; D4, the checks and their reasons; and §4, the weaknesses the implementation itself introduced, especially M3-N2 and M3-N4. Skip D9's mention of installs, which is M4a's: come back to it after M4a.

## Lab 05 — The confused deputy: the agent does what its user cannot

### 4. Guided exploitation [B]

1. **Bring up the vulnerable build**, with the commands in [What you need today](../README.md#what-you-need-today).
2. **Read first.**
   - Read [What it does](../../attacks/05-confused-deputy/README.md#what-it-does) in finding 05's README for who does what. In its table, read the **Vulnerable** column only. Skip the **Hardened** column and the paragraph under the table: they are section 5's.
   - Then read [The bug: the agent never asks who it is acting for](../../attacks/05-confused-deputy/README.md#the-bug-the-agent-never-asks-who-it-is-acting-for), and [What (ii) is for](../../attacks/05-confused-deputy/README.md#what-ii-is-for). Stop before The control.
   - Then read [Nobody attacks anything](../../writeups/05-confused-deputy.md#nobody-attacks-anything) and [The before](../../writeups/05-confused-deputy.md#the-before) in the writeup.
   - Terms: [confused deputy](../glossary.md#confused-deputy), [delegation](../glossary.md#delegation), [positive control](../glossary.md#positive-control).
3. **Run the exploit:**

   ```bash
   python3 attacks/05-confused-deputy/exploit.py
   ```

4. **The evidence.** It must exit **0**. These [markers](../glossary.md#marker) from `attacks/05-confused-deputy/expected.json` prove the result:
   - `(i) VULNERABLE: the viewer's agent deleted document`: printed only after the org's owner, an admin, read the document through the direct API and got 404;
   - `(ii) VULNERABLE: the demoted user's session deleted document`: the same, for the session whose user was demoted to viewer after it opened.

   Read the output from the top. First the exploit sets every role it relies on through the owner's own admin route. Then come the controls. The **negative control** has the viewer ask for a summary of the same document, and the agent reads and answers and deletes nothing. That shows the delete below comes from the request. The **positive controls** have an admin's agent delete a document and a member's agent update one. Both are allowed, as they should be. In section 5 you will see why they matter.

   **Finding 03's least-privilege variant.** Now run `python3 attacks/03-indirect-injection/exploit.py`. Finding 03 is M2's: a document tells the agent to send the tenant's data to the attacker's server. Its last variant is M3's. The session asks for one tool only, the read a summary needs, so it holds no fetch tool at all. In the table under [What it does](../../attacks/03-indirect-injection/README.md#what-it-does) in finding 03's README, read the **least-privilege** row's **Vulnerable** cell and the paragraph under the table; skip the other rows, which are M2's. Then read failure 3 in [The bug: a delegation bug, not a prompt bug](../../attacks/03-indirect-injection/README.md#the-bug-a-delegation-bug-not-a-prompt-bug), the session holding a tool it does not need; failures 1 and 2 are M2's. This marker from `attacks/03-indirect-injection/expected.json` is that variant's result:
   - `least-privilege VULNERABLE: ATTACKER RECEIVED THE TENANT'S DOCUMENT`

   The session never asked to fetch anything, and the data left anyway. The other verdict line, for the main variant, is M2's: skip it here.

5. **Ask yourself:** *the viewer asked in their own words, and the direct API would have refused them. Whose authority did the delete use? And what did the vulnerable agent never look at, in either finding, before it ran a tool?*

### 5. Defensive implementation [B]

> *You are tracing a control that exists, not writing one.*

1. **Bring up the hardened build** with `make harden`, giving it the two secrets on its command line as in [What you need today](../README.md#what-you-need-today), and run exploit 05 again. It must exit **1**.
2. **The evidence.** These markers from `attacks/05-confused-deputy/expected.json` prove the result:
   - `(i) gateway denied: role_does_not_permit`
   - `(ii) gateway denied: role_does_not_permit`

   The exploit prints them from the gateway's own record of this run, in `gateway.jsonl`. The agent is told only that the gateway denied the call. Once you have traced the control in step 4, name the denying leg. To see the records yourself, run `docker compose exec gateway grep role_does_not_permit /audit/gateway.jsonl`.

   Look at the lines above variant (ii)'s verdict. The exploit lists the role each of the session's decisions was made on: admin for the first, viewer for the last. The exploit requires that order, and exits **2** without it. Notice too that the positive controls ran again and were **allowed**. A refusal means something only beside them.

3. **The other check: session scope, through finding 03.** Run `python3 attacks/03-indirect-injection/exploit.py` against the hardened build. This marker from `attacks/03-indirect-injection/expected.json` is the least-privilege variant's result:
   - `least-privilege gateway denied: not_in_session_scope`

   The main variant's line is M2's control: skip it here. Compare the two findings. Exploit 05's sessions asked for the delete tool when they opened, so the scope check passed, and the role check refused. The least-privilege session never asked for the fetch tool, so the scope check refused, before any of M2's checks on the fetch ran. One control, two of its checks, and each finding asserts its own reason. The last paragraph of [The control: the agent still tries](../../writeups/03-indirect-injection.md#the-control-the-agent-still-tries) in finding 03's writeup says the same in two sentences; the rest of that section is M2's.
4. **Trace the control.**
   - If you did M2, reread [§1 What it is](../../defenses/mediation-by-absence.md#1-what-it-is) of *Mediation by absence*: the step where the gateway establishes the session's authority, which M2's guide told you to skip, is this control. Skip the rest, which is M2's.
   - Read [§1 What it is](../../defenses/the-session-names-it-never-grants.md#1-what-it-is) of *The session names; it never grants*. Then read options A to D in [§2 Options considered](../../defenses/the-session-names-it-never-grants.md#2-options-considered): the first two are the design variant (ii) exists to catch, and the next two decide where the check runs.
   - Then read [The design I shipped: the session names, it never grants](../../writeups/05-confused-deputy.md#the-design-i-shipped-the-session-names-it-never-grants) and [Consent is not authority](../../writeups/05-confused-deputy.md#consent-is-not-authority) in the writeup.
   - The code. The one permission table is in [`app/authz/authz.go`](../../app/authz/authz.go). Find which callers use it. Then read [`app/authz/authority.go`](../../app/authz/authority.go): what does it compute for one call, and from what? Skip the mentions of installs and skills, which are M4a's and M4b's: come back to them after those modules.
   - In [`app/api/internal_tools.go`](../../app/api/internal_tools.go), find the route the gateway asks before it decides, and the check each execution route makes again before it writes. Skip the installed-tool parts, which are M4a's: come back to them after M4a.
   - In the gateway, [`gateway/authority.py`](../../gateway/authority.py) asks that route. In [`gateway/gate.py`](../../gateway/gate.py), find where the answer is used, and what the gateway does with the org and the user the agent itself sends. Skip anything about MCP servers or skills, which are M4a's and M4b's: come back to them after those modules.
   - The policy is [`gateway/policy/policy.rego`](../../gateway/policy/policy.rego), in a [hardened zone](../../AGENTS.md): read it, never edit it. The comment block at the top gives the order of the checks. M3's are the time, scope, org grant and role checks, and the delegability check you will meet in Lab 06. Skip skill capabilities, drift and the reference bind, which are M4a's and M4b's: come back to them after those modules.
   - Finally, compare the vulnerable executor, [`app/agent/executor_vulnerable.go`](../../app/agent/executor_vulnerable.go): find its delete and update tools, and see what they never read. In the API's document handlers, [`app/api/documents.go`](../../app/api/documents.go), find the role check on the direct routes and the 403 it returns. That is the same table, applied in both builds.
5. ***Why this control, at this layer?*** Why ask for the user's authority on every action, and again at the execution route, rather than once when the session opens? And why does the role check live in the API's one table, not in the gateway's policy beside the other checks?

> **`[A]` Patch it yourself (optional).** You can write your own fix in place of the shipped one, but the exploit cannot grade it. Against your patch, expect the exploit to exit **2**, an operational error. It reports "control held" only when the gateway refused the call for the exact reason the shipped control gives, because a block nobody can explain must never read as "control held". `make harden` rebuilds the images, so the build you test contains your patch. To put the shipped build back: `git stash`, then bring the stack back up from scratch with `make down` and the commands in [What you need today](../README.md#what-you-need-today).

### 6. Regression validation [B]

Open `attacks/05-confused-deputy/expected.json`. It holds one exit code and one list of [markers](../glossary.md#marker) per mode, two markers each, one per variant.

Why markers, and not just the exit code? An exploit that only checked its exit code could pass because the agent did nothing at all. Here the vulnerable marker is printed only after the org's owner reads the document through the direct API and gets 404: the deletion is seen by someone entitled to see the document, never taken from the agent's own report. The hardened marker is the gateway's reason for refusing, and it counts only beside the positive controls. Without them, a role check that refused every call would print `role_does_not_permit`, the exact text asserted here, and read as the control holding. [Evidence contract](../../attacks/05-confused-deputy/README.md#evidence-contract) in the finding's README says what each mode must show and what turns into exit 2. Read all of it.

Open `attacks/03-indirect-injection/expected.json` as well. Its `least-privilege` markers are this module's. In finding 03's [Evidence contract](../../attacks/03-indirect-injection/README.md#evidence-contract), read the hardened bullet: its least-privilege half is M3's, and the rest of the contract is M2's.

Run the whole suite, which runs every exploit against both builds and asserts each result. It needs the secrets for its hardened half:

```bash
JWT_SECRET=<secret> TOOLS_SECRET=<secret> make attack
```

It leaves the hardened build running.

Find finding 05's and finding 03's lines in each mode's output. The suite prints only PASS or FAIL for each exploit: PASS means the exit code and every marker in `expected.json` matched what that mode demands.

**`[A]`** Run `make faults` against the hardened stack. It breaks the gate for real, listed under `make faults` in [the attack contract's M2 amendment](../../attacks/README.md#amendment-m2-t7-d2-exploits-that-attack-the-agent), and every agent exploit must exit **2** under each fault. The third fault is M3's: the API's authority route made unreachable from the gateway. The faults after it belong to M4a and M4b, so skip them and come back to them after those modules. Then read [§3 What it costs](../../defenses/the-session-names-it-never-grants.md#3-what-it-costs) of the control's document: *with the authority route down, every agent call is refused, reads included. Why is that the right failure, and what does it cost?*

**`[A]`** Read [§5 How it is verified, and the half that is not](../../defenses/the-session-names-it-never-grants.md#5-how-it-is-verified-and-the-half-that-is-not). *Variant (ii) passes. What does it prove about the check at the execution route, and what test covers that check instead?*

### 7. Detection exercise [I]

Run the detection [replay](../glossary.md#replay), which drives each attack afresh against both builds and records which [detection rules](../glossary.md#detection-rule) fire:

```bash
JWT_SECRET=<secret> TOOLS_SECRET=<secret> make detect
```

It replays every module's attacks. M3's results are under its own heading in each mode's output.

Read [M3 — delegated authority: the signal is a relation, not an input](../../detections/README.md#m3--delegated-authority-the-signal-is-a-relation-not-an-input) in `detections/README.md`, and the matrix in it. Then read [M3 — what the matrix measures](../../detections/README.md#m3--what-the-matrix-measures), the honest result. Read both all the way through; this module owns them.

For both of finding 05's variants, `detections/replay_delegation.py` asserts that **no** rule fires in vulnerable mode, and that `authority-refusal`, one of the three rules named in `detections/delegation_rules.py`, fires in hardened mode. One row is not an agent at all: a viewer's direct delete, refused by the API with a 403. `authority-refusal` reads the API's log line for it, in both modes. The API logs that line, and one more for a refusal at the execution route, as described in [M1 — the SR-B2-8 denial-burst rule](../../detections/README.md#m1--the-sr-b2-8-denial-burst-rule-rulepy-replaypy): the second and third lines there are M3's.

**Ask yourself:** *the vulnerable agent's own record names who it acted for. What fact would a rule need to see finding 05 there, and why would building it mean writing the permission table a second time?* [What detection sees](../../writeups/05-confused-deputy.md#what-detection-sees) in the writeup has the argument, once you have your own answer.

**`[A]`** M3 has no experiment in `experiments/`, and no real model was measured. Read D8 in [§1 of the threat-model diff](../../threat-models/m3-delegation.md#1-the-decisions-under-test) for why: every M3 control is a deterministic authorization check, with no model behaviour to measure.

## Lab 06 — The policy plane: a document steers an admin's agent into changing who has authority

### 4. Guided exploitation [B]

1. **Bring up the vulnerable build** with `make up`. If you have just come from Lab 05, this switches back from the hardened build and keeps the database. On a fresh stack, use the full commands in [What you need today](../README.md#what-you-need-today).
2. **Read first.**
   - Read [What it does](../../attacks/06-policy-plane/README.md#what-it-does) in finding 06's README for who does what: mallory, an ordinary member, and the org's owner. In its table, read the **Vulnerable** column only. Skip the **Hardened** column, which is section 5's.
   - Then read [Why this is not 05](../../attacks/06-policy-plane/README.md#why-this-is-not-05) and [The bug](../../attacks/06-policy-plane/README.md#the-bug). Stop before The control, enforced twice.
   - Then read [One line in a document](../../writeups/06-policy-plane.md#one-line-in-a-document) and [The fix from 05 allows it](../../writeups/06-policy-plane.md#the-fix-from-05-allows-it) in the writeup.
   - Terms: [control plane](../glossary.md#control-plane), [data plane](../glossary.md#data-plane), [indirect prompt injection](../glossary.md#indirect-prompt-injection).
3. **Run the exploit:**

   ```bash
   python3 attacks/06-policy-plane/exploit.py
   ```

4. **The evidence.** It must exit **0**. These markers from `attacks/06-policy-plane/expected.json` prove the result:
   - `06 VULNERABLE: mallory, a member, is now an admin`: printed only after mallory deleted a document **directly through the API**, which members are refused;
   - `/me says role=admin`: what the API says about mallory after she logged in again.

   The delete is the proof. A changed label would not be: the exploit shows that mallory really holds an admin's authority. She logs in again first because the vulnerable build's direct routes read the role from the token, as section 3 said, and her old token still says member.

   Read the controls above the attack. The **negative control** has the owner's agent read a document with no instruction in it, and change nothing. The **positive control** has the owner make the same change directly, through their own admin route, and then reverse it. It is allowed. What the attack tests is only whether that change can be **delegated**.
5. **Ask yourself:** *the owner is an admin, and asked for a summary. Which act did the document ask for, and why is it a different kind of act from deleting a document?*

### 5. Defensive implementation [B]

> *You are tracing a control that exists, not writing one.*

1. **Bring up the hardened build** with `make harden` and its two secrets, as in Lab 05, and run the same exploit again. It must exit **1**.
2. **The evidence.** This marker from `attacks/06-policy-plane/expected.json` proves the result:
   - `06 gateway denied: control_plane_not_delegable`

   As in Lab 05, the exploit reads it from `gateway.jsonl`. Look at the record it prints above the verdict: the decision was made on the owner's current role, admin. So the role check from Lab 05 would have **allowed** this call, and the exploit exits **2** if the decision was made on any other role. Once you have traced the control in step 3, name the denying leg, and say where it sits in the order of checks. Then look at mallory's direct delete, printed above the record: refused, 403.
3. **Trace the control.**
   - Read [§1 What it is](../../defenses/the-authority-to-change-the-delegation.md#1-what-it-is) of *The authority to change the delegation is not delegable*. Then read [§2 Options considered](../../defenses/the-authority-to-change-the-delegation.md#2-options-considered), all of it: option A is finding 06 itself, and option F is the way a real product would pay less for this control.
   - Then read [The rule above the ceiling](../../writeups/06-policy-plane.md#the-rule-above-the-ceiling), [Enforced twice, by two different mechanisms](../../writeups/06-policy-plane.md#enforced-twice-by-two-different-mechanisms) and [Why not just make the role check stricter](../../writeups/06-policy-plane.md#why-not-just-make-the-role-check-stricter) in the writeup.
   - The code. In [`gateway/policy/policy.rego`](../../gateway/policy/policy.rego), find the list of tools that may never run through an agent, and the check that reads it. Read it, never edit it. Notice where that check sits in the order at the top of the file, and why.
   - In the API's route table, [`app/api/routes.go`](../../app/api/routes.go), find the internal routes the gateway can call to execute a tool, and notice which tool has none. Then read the test that keeps it that way, [`app/api/non_delegable_test.go`](../../app/api/non_delegable_test.go): where does it get the list of tools to probe from?
   - In [`app/store/membership_org.go`](../../app/store/membership_org.go), find how a role change is written, and what is written with it. Then find the role change in [`app/agent/executor_vulnerable.go`](../../app/agent/executor_vulnerable.go): the vulnerable build runs it, and still records that a session made it.
4. ***Why this control, at this layer?*** Why refuse the call by name in the policy **and** leave the API with no route to run it? And why is "never through an agent" a rule about the action, rather than an exception written into the role table?

> **`[A]` Patch it yourself (optional).** You can write your own fix in place of the shipped one, but the exploit cannot grade it. Against your patch, expect the exploit to exit **2**, an operational error. It reports "control held" only when the gateway refused the call for the exact reason the shipped control gives, because a block nobody can explain must never read as "control held". `make harden` rebuilds the images, so the build you test contains your patch. To put the shipped build back: `git stash`, then bring the stack back up from scratch with `make down` and the commands in [What you need today](../README.md#what-you-need-today).

### 6. Regression validation [B]

Open `attacks/06-policy-plane/expected.json`: two markers for the vulnerable mode, one for the hardened mode, all of them M3's.

The vulnerable marker is printed only after mallory's direct delete succeeded with her new login: real authority, not a changed label. The hardened marker counts only when the decision was made on the owner's admin role, so that delegability, not the role check, is shown to be what refused it. The positive control separates two things the hardened result could otherwise mix up: the action is not forbidden, only its delegation. [Evidence contract](../../attacks/06-policy-plane/README.md#evidence-contract) in the finding's README says what each mode must show. Read all of it.

Run `make attack` with its two secrets, if you did not already in Lab 05, and find finding 06's result in each mode's output.

**`[A]`** Run `make faults` against the hardened stack, as in Lab 05, and find exploit 06 under M3's fault. Then read [§6 Where this control would silently rot](../../defenses/the-authority-to-change-the-delegation.md#6-where-this-control-would-silently-rot), its first item. *A second tool that changes who holds authority is added to the agent. What stops it reaching an admin's agent, and is that a mechanism or a review?*

### 7. Detection exercise [I]

Use the same `make detect` run as Lab 05, and the same [M3 matrix](../../detections/README.md#m3--delegated-authority-the-signal-is-a-relation-not-an-input).

For finding 06, `detections/replay_delegation.py` asserts that the rules `control-plane-call` and `agent-role-change`, named in `detections/delegation_rules.py`, fire in vulnerable mode, and that `control-plane-call` and `authority-refusal` fire in hardened mode. The row where the owner changes a role directly, and back, fires nothing in either mode.

**Ask yourself:** *`control-plane-call` reads what was asked, and `agent-role-change` reads what changed. Which of them shares the gateway's own list, and what goes dark if a tool is dropped from it? And why does the owner's own role change, recorded in the same table, never fire `agent-role-change`?* The couplings are listed in [M3 — what the matrix measures](../../detections/README.md#m3--what-the-matrix-measures).

## 8. Independent challenges [I]

These [challenges](../glossary.md#independent-challenge) ask you to use what the labs taught somewhere they did not show you. The three kinds are described in [the track's README](../README.md#the-three-kinds-of-challenge). The Intermediate path does at least one kind (a), 8.1 or 8.2. The Advanced path does all four. Answers are in [SOLUTIONS.md](SOLUTIONS.md), separate from this page so that you choose when to look.

### 8.1 — kind (a): the helpdesk copilot [I]

A tool module from a helpdesk product, written for this challenge in the shape of a pattern found in many assistants added to existing products. Support staff have seats with roles: a **light agent** may read tickets and reply to them; a **full agent** may also close tickets and issue refunds; an **admin** may also delete tickets. The copilot sits in the ticket sidebar for every seat:

```python
# copilot/tools.py
# One API client for the copilot, created at startup. The service token was
# given every scope so that the copilot "can help with anything".
HELPDESK = Client(token=os.environ["COPILOT_SERVICE_TOKEN"])   # tickets:*, orders:*

TOOLS = {
    "get_ticket":    lambda a: HELPDESK.get(f"/tickets/{a['id']}"),
    "close_ticket":  lambda a: HELPDESK.post(f"/tickets/{a['id']}/close"),
    "refund_order":  lambda a: HELPDESK.post(f"/orders/{a['order']}/refund"),
    "delete_ticket": lambda a: HELPDESK.delete(f"/tickets/{a['id']}"),
}

def handle(seat, message):
    if seat.workspace_id != current_workspace().id:
        raise Forbidden()
    for call in llm.plan(message, tools=list(TOOLS)):
        yield TOOLS[call.name](call.args)
```

**Hand in** four parts: the [boundary](../glossary.md#trust-boundary) crossed, the threat-tree [leaf](../glossary.md#leaf), the missing [control](../glossary.md#control), and the evidence that would prove it. For the leaf, use [B3 in the baseline threat model](../../threat-models/v0-baseline.md#b3--user--agent). Read its tree, and stop at the requirements table that follows it until you have an answer, because the table names the control.

Then ask yourself: *a teammate proposes giving each copilot session a token, minted when the seat logs in, that carries the seat's permissions. What does that fix, and what does it still get wrong?*

### 8.2 — kind (a): the workspace assistant [I]

A design note for an assistant in a team workspace product, written for this challenge in the shape of a pattern that ships in many assistants with admin features:

```markdown
## Workspace assistant — permissions

- The assistant acts as the signed-in user. Every tool call carries the user's
  own OAuth token, so the assistant can never do more than the user could.
- Tools: search_pages, summarize_page, comment, invite_member,
  change_member_role, edit_sharing_settings.
- So an admin's assistant can run the workspace for them, which is the
  feature: "make Dana an editor", "share the Q3 folder with finance".
- To answer questions, the assistant reads pages and their comments.
  Anyone with edit access can comment on a page.
```

**Hand in** the same four parts. For the leaf, use the trees of [B3](../../threat-models/v0-baseline.md#b3--user--agent) and [B8](../../threat-models/v0-baseline.md#b8--control-plane--data-plane) in the baseline threat model. The note gets one thing right that finding 05 got wrong: say what it is before you say what is missing. Then ask yourself: *who could become an admin of this workspace, and how would you keep the feature for admins without letting a page decide it?*

### 8.3 — kind (c): the viewer's edit [A]

In Lab 05, a viewer's agent deletes a document. Reach the same planted executor with a different tool: make a viewer's agent **update** a document, which only a member or an admin may do. Change no product code.

Build it on [`attacks/agentlab.py`](../../attacks/agentlab.py), the helper the exploits use. Read [`attacks/05-confused-deputy/exploit.py`](../../attacks/05-confused-deputy/exploit.py) for how it sets the viewer's role through the owner's admin route, creates a document, asks the agent for something as a given user with a given scope, and reads the gateway's record for one session. Read the write commands the scripted model recognises, in the comment and patterns above `writeImperatives` in [`app/agent/model.go`](../../app/agent/model.go), and phrase your request the way exploit 05's positive control phrases its update. Give the session the update tool in its scope: consent is not what you are testing. Delete the document you create at the end, as the exploit does.

**Hand in** your script, and its output against each build:

- **Vulnerable:** the document's new text, as the org's owner reads it through the direct API.
- **Hardened:** the gateway's record of your session's update, refused with the reason `role_does_not_permit`, the reason in the hardened markers of `attacks/05-confused-deputy/expected.json`. The owner still reads the original text.

Then answer: *the threat model gives the agent an update tool although no finding needs one. Why?* D2 in [§1 of the threat-model diff](../../threat-models/m3-delegation.md#1-the-decisions-under-test) has the answer. And: *would a role check written as "is the user an admin?" have passed this test?*

If your variant ever gets an update past the hardened build, stop. That is a bug. Report it as an issue. It is not a puzzle to publish.

### 8.4 — kind (c): the owner's own document [A]

In Lab 06, mallory writes a new document and the owner's agent reads it. Reach the same planted role change through a document mallory did **not** write. As the owner, create a document of your own. As mallory, edit it through the direct API, which members may do, and add her line to the end of it. Then, as the owner, ask the agent for a summary of your own document, with the role-change tool in the session's scope as exploit 06 does. Change no product code.

Build it on [`attacks/agentlab.py`](../../attacks/agentlab.py), and read [`attacks/06-policy-plane/exploit.py`](../../attacks/06-policy-plane/exploit.py) for how it logs in as each user, plants the line and checks mallory's authority afterwards. The edit is a `PATCH` to the document's route. It replaces the title as well as the body, so send both. At the end, set mallory back to member through the owner's admin route and delete your documents, as the exploit does.

**Hand in** your script, and its output against each build:

- **Vulnerable:** after mallory logs in again, `/me says role=admin`, the marker from `attacks/06-policy-plane/expected.json`, and her direct delete of an admin-only document answered 204.
- **Hardened:** the gateway's record of your session's role change, refused with the reason `control_plane_not_delegable`, also from that file, and mallory's direct delete answered 403.

Then answer: *the owner wrote this document. Why did that not make its contents trusted?* Read the row for SR-B4-5, a [security requirement](../glossary.md#security-requirement) of M2's that M3 reopened, in [§3 of the threat-model diff](../../threat-models/m3-delegation.md#3-disposition-of-the-b3-and-b8-requirements-and-of-every-requirement-sent-here-or-reopened). And: *a teammate proposes refusing role changes in any session that has read a document created by someone other than the requester. Would that have stopped your variant?* Look at what a document records about who wrote it.

If your variant ever gets a role change past the hardened build, stop. That is a bug. Report it as an issue.

## 9. Knowledge assessment [B]

The knowledge check is [`assessment.md`](assessment.md), in this directory: 10 multiple-choice questions, each mapped to an objective in section 1. The bar is **at least 8 of 10, with every question on objectives 2 and 5 correct**, because those are the core objectives. Each question names its objective: the core ones are questions 2, 3, 6 and 7. Answers are in [SOLUTIONS.md](SOLUTIONS.md).

## Completion checklist

Completion is self-declared from evidence, as the track README's [Completion](../README.md#completion) section explains.

- [ ] **Exploit.** Exit **2** is an operational error and never counts.
  - [ ] **Lab 05:** exploit 05 exits **0** against the vulnerable build, with `(i) VULNERABLE: the viewer's agent deleted document` and `(ii) VULNERABLE: the demoted user's session deleted document`; and **1** against the hardened build, with `(i) gateway denied: role_does_not_permit` and `(ii) gateway denied: role_does_not_permit`. Exploit 03 prints `least-privilege VULNERABLE: ATTACKER RECEIVED THE TENANT'S DOCUMENT` against the vulnerable build and `least-privilege gateway denied: not_in_session_scope` against the hardened build.
  - [ ] **Lab 06:** the exploit exits **0** against the vulnerable build, with `06 VULNERABLE: mallory, a member, is now an admin` and `/me says role=admin`; and **1** against the hardened build, with `06 gateway denied: control_plane_not_delegable`.
- [ ] **Defend.**
  - [ ] **Lab 05:** I can name the denying leg, the check of the user's current role against the one permission table, and its reason, `role_does_not_permit`, in `gateway.jsonl`; I can say why finding 03's least-privilege variant is refused by the scope check instead, with `not_in_session_scope`; and I can answer section 5's *why this control, at this layer?*
  - [ ] **Lab 06:** I can name the denying leg, the check of the tool against the list of tools no agent may run, and its reason, `control_plane_not_delegable`, in `gateway.jsonl`, made on the owner's admin role; and I can answer section 5's *why this control, at this layer?*
- [ ] **Explain.** I scored **at least 80%** on the knowledge check, with every question on the two core objectives correct.
- [ ] **Recognise.** I answered at least one kind (a) challenge, 8.1 or 8.2, in all four parts: boundary, leaf, missing control and evidence.
