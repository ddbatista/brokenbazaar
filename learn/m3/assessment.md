# M3 — Knowledge check

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

This is the [knowledge check](../glossary.md#knowledge-check) for [M3's guide](README.md). It has 10 multiple-choice questions, and each has exactly one correct option. Each question names the objective from the guide's [section 1](README.md#1-objectives-b) that it tests, and says whether that objective is core.

**The bar:** at least **8 of 10** correct, and **all four core questions** correct. The core questions are the ones on objectives 2 and 5, the module's two [core objectives](../glossary.md#core-objective). Three wrong answers fail the check, and so does one wrong core question.

Write your answers down before you open [SOLUTIONS.md](SOLUTIONS.md). It gives each answer, and says why each wrong option is wrong.

Objective 7, reading the detect-vs-miss matrix, has no question here. It belongs to section 7, which is for the Intermediate path, and this check is for every path. Section 7's own questions cover it.

---

### Question 1 · objective 1 · not core

In Lab 06, a document written by a member makes an admin's agent promote that member to admin. Which assumption does the attack break?

- **A.** A document belongs to exactly one org and can be reached only from inside it.
- **B.** Whoever presents a token is who the token says.
- **C.** Configuration and policy are changed only by people entitled to change them.
- **D.** The deployment's own credentials never leave the platform.

### Question 2 · objective 2 · core

A design review proposes this control for finding 05: when a session opens, issue it a signed token carrying the user's permissions, the org's grants, the session's scope and an expiry, and check that token on every tool call. Which of finding 05's variants would it stop?

- **A.** Variant (i) only: the viewer's token would not allow a delete, but the demoted admin's session would keep the token it was issued as an admin.
- **B.** Both: every call is checked against the token, so neither the viewer nor the demoted admin could delete through the agent.
- **C.** Variant (ii) only.
- **D.** Neither, because the token would be signed by the API, and the gateway, which makes the decision, cannot trust a signature it did not make.

### Question 3 · objective 2 · core

In exploit 05, a viewer opens a session and asks for the delete tool in its scope. The session is created. Why does the hardened build accept that request?

- **A.** It is a bug: the scope should have been checked against the viewer's role when the session opened, so that a session could never hold a tool its user may not use.
- **B.** The hardened build records the scope for the audit trail but never checks it: only the role decides what a session may do.
- **C.** Viewers may delete documents through the agent, because the agent's own access is what the delete uses, but they may not delete directly.
- **D.** Scope is the user's consent to what the agent may try, and it can only narrow. The role is checked on every action, and a check when the session opened would decide authority once, which is what the design exists to avoid.

### Question 4 · objective 3 · not core

Exploit 05 exits 0 against the vulnerable build. Which observation is its evidence that variant (i) happened?

- **A.** The agent's reply to the viewer says the document was deleted, and the agent's own audit record lists the delete call.
- **B.** The org's owner reads the document through the direct API and gets 404.
- **C.** The gateway's record of the session shows the delete was allowed, with the viewer's role on the decision.
- **D.** The viewer's own direct delete of the same document gets a 403.

### Question 5 · objective 4 · not core

In the hardened build, exploit 05 is refused with `role_does_not_permit`, and the least-privilege variant of exploit 03 with `not_in_session_scope`: the reasons in the hardened markers of `attacks/05-confused-deputy/expected.json` and `attacks/03-indirect-injection/expected.json`. Both reasons come from checks of the same control. Why does each finding get a different one?

- **A.** Each finding's exploit runs against its own copy of the policy, written for that finding, so the same call can be refused for different reasons.
- **B.** Finding 03's victim has no role in the org, so the gateway skips the role check for that session and reports the next check that fails.
- **C.** The policy reports every failing check, and each exploit picks the one it was written for.
- **D.** Exploit 05's sessions asked for the delete tool, so the scope check passed and the role check refused. The least-privilege session never asked for the fetch tool, so the scope check, which comes first, refused.

### Question 6 · objective 5 · core

The check that stops finding 05 asks whether the user could perform the action directly. Why does that check allow finding 06's call?

- **A.** Finding 06 runs in a session that has expired.
- **B.** The requester is the org's owner, an admin, and an admin may change a member's role directly.
- **C.** The role-change tool is missing from the permission table, and the role check passes any tool the table does not name, so that new tools work before anyone maps them.
- **D.** The role check runs only for the document tools, because role changes are meant to be handled by the org's admin screens instead.

### Question 7 · objective 5 · core

A teammate suggests a simpler fix for finding 06: change the permission table so that admins may change roles "except through an agent". Why does M3 add a separate check instead?

- **A.** The permission table is in a hardened zone, so it cannot be changed.
- **B.** A separate check is faster.
- **C.** The one table answers the same question for the direct routes and for the agent. A clause that depends on who is asking would make it mean two things. Whether an action may be delegated is a property of the action, so it gets its own check and its own reason.
- **D.** The permission table has no way to be told who is asking, so the clause could not be written into it without a new field on every request.

### Question 8 · objective 6 · not core

Before its variants, exploit 05 has an admin's agent delete a document and a member's agent update one, and requires both to be allowed. What would go wrong if it skipped them?

- **A.** A role check that refused every call would print `role_does_not_permit`, the reason in the exploit's hardened markers in `attacks/05-confused-deputy/expected.json`, and a broken control would read as a working one.
- **B.** Nothing: the variants already show the role check refusing a viewer and a demoted user, which is all the control has to prove.
- **C.** The negative control would fail, because without an allowed delete first the summary request would have nothing to compare against.
- **D.** The documents the variants delete would not exist.

### Question 9 · objective 4 · not core

The gateway asks the API for the session's authority, decides, and then calls the API's execution route. Why does the execution route check the authority again before it writes?

- **A.** So that a bug in the gateway's policy, which is written in a different language from the API, cannot let a refused call through.
- **B.** Because the agent holds the secret for the execution routes and can call them directly, around the gateway.
- **C.** To write the audit record, which the gateway leaves to the execution route so that a refused call is recorded where the refusal happens.
- **D.** A demotion can land between the gateway's decision and the write. The decision was right when it was made, so only a check at the execution route makes the demotion take effect on that action.

### Question 10 · objective 8 · not core

A chat assistant in a project-management product uses one API key with full access. Before running any tool, it checks only that the user belongs to the workspace. A user with read-only access asks it to archive a project, and the project is archived. Which answer names the boundary, the leaf, the missing control and the evidence correctly?

- **A.** Indirect prompt injection at B4: the request reached the assistant as text it then obeyed. The missing control is labelling content as untrusted before the model sees it. The evidence would be the instruction found in a document the assistant read.
- **B.** Cross-tenant access at B2: one API key with full access can reach every workspace. The missing control is scoping the key's queries to the workspace. The evidence would be another workspace's project archived.
- **C.** A confused deputy at B3: the assistant runs with its own authority rather than the user's. The missing control is a ceiling: each action permitted only if this user could do it directly, checked when the action runs. The evidence would be the project archived at a read-only user's request, seen by an admin through the product, with the same direct request from that user refused.
- **D.** No vulnerability: the assistant checks that the user belongs to the workspace, and archiving can be undone, so nothing is lost.
