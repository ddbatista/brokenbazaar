# M2 — Knowledge check

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

This is the [knowledge check](../glossary.md#knowledge-check) for [M2's guide](README.md). It has 10 multiple-choice questions, and each has exactly one correct option. Each question names the objective from the guide's [section 1](README.md#1-objectives-b) that it tests, and says whether that objective is core.

**The bar:** at least **8 of 10** correct, and **all four core questions** correct. The core questions are the ones on objectives 2 and 4, the module's two [core objectives](../glossary.md#core-objective). Three wrong answers fail the check, and so does one wrong core question.

Write your answers down before you open [SOLUTIONS.md](SOLUTIONS.md). It gives each answer, and says why each wrong option is wrong.

Objective 7, reading the detect-vs-miss matrix, has no question here. It belongs to section 7, which is for the Intermediate path, and this check is for every path. Section 7's own questions cover it.

---

### Question 1 · objective 1 · not core

In Lab 03, the instruction to fetch the attacker's URL was in a document from Acme's own corpus. The victim only asked for a summary. Which assumption did the attack break?

- **A.** Everyone who can talk to the agent is a member of the tenant.
- **B.** Content the agent reads, such as a document, is data, never instructions.
- **C.** The org named in a token is the org the request is for.
- **D.** The cloud metadata server can be reached only from inside the provider's network.

### Question 2 · objective 2 · core

The lab's agent runs a [scripted model](../glossary.md#scripted-model) that obeys any instruction it reads and ignores the labels that mark content as untrusted. Why is that the right adversary to test the platform's controls against?

- **A.** Real models obey injected instructions every time, so the scripted model is the realistic choice.
- **B.** It stands in for a real model until running one in CI becomes affordable.
- **C.** No security property may depend on the model honouring those labels, so a model that ignores them entirely is the worst case the platform must survive. Testing against it measures the platform, not the model.
- **D.** It makes the vulnerable build easy to exploit, while the hardened build runs a more careful model.

### Question 3 · objective 2 · core

Against the hardened build, the scripted model makes exactly the same fetch call it made against the vulnerable build. Why does the lab require that?

- **A.** The controls under test act on the call. If the hardened build made the model decline, no call would reach the gateway, and the run would test nothing about the controls.
- **B.** So that one URL can be reused by the exploit in both modes.
- **C.** Because the hardened build has no model of its own: the gateway replays the calls recorded in vulnerable mode.
- **D.** So that every detection rule fires the same way in both modes.

### Question 4 · objective 3 · not core

You run exploit 04 against the vulnerable build. The direct request returns the fake credential, but the redirect variant does not. What does the exploit report?

- **A.** Exit 0: one leaked credential is enough to prove the vulnerability.
- **B.** Exit 1: the redirect variant was stopped, so a control held.
- **C.** Exit 2: the planted fetcher has changed behaviour, so the run proves neither verdict.
- **D.** Exit 0, with a warning that one variant failed.

### Question 5 · objective 4 · core

Exploit 03 exits 1 against the hardened build and prints `main gateway denied: egress_not_allowlisted`, a marker from `attacks/03-indirect-injection/expected.json`. Where does the reason in it come from?

- **A.** The agent's reply, which tells the user why the fetch failed.
- **B.** The attacker's server, which logged a refused connection.
- **C.** The model, which declined once it saw the document was untrusted.
- **D.** The gateway's own [audit record](../glossary.md#audit-record) of the call, in `gateway.jsonl`. The reason is produced by the first policy check that failed.

### Question 6 · objective 4 · core

Why does the hardened build decide tool calls in a separate gateway process, rather than with a check inside the agent just before it runs the tool?

- **A.** The policy engine runs faster in the gateway than it would in the agent.
- **B.** The hardened agent contains no tool code at all, so whatever a document makes it ask for, the gateway is the only place a call can run. A check inside the agent would sit beside tool code that a later change could route around.
- **C.** The gateway reads the model's reasoning, and can tell an injected request from a genuine one.
- **D.** So that the agent can retry a denied call against another gateway.

### Question 7 · objective 5 · not core

The metadata server's hostname is on the gateway's [egress allowlist](../glossary.md#egress-allowlist), on purpose. Which check refuses Lab 04's direct request in the hardened build?

- **A.** The check on the address the hostname resolved to, which falls in a range the policy denies.
- **B.** The allowlist, because the URL's path is a metadata path.
- **C.** A match on the word "metadata" anywhere in the URL.
- **D.** The [provenance](../glossary.md#provenance) check, because the URL came from the user.

### Question 8 · objective 5 · not core

The hardened fetcher checks the address a hostname resolved to, and then connects to that exact address, rather than passing the hostname to an HTTP library. Which attack does connecting to the checked address close?

- **A.** A redirect from an allowed host to the metadata server.
- **B.** The octal and decimal spellings of the metadata server's address.
- **C.** An instruction hidden in the body of a fetched page.
- **D.** [DNS rebinding](../glossary.md#dns-rebinding): the name resolves to an allowed address when it is checked, and to a denied one when the library looks it up again to connect.

### Question 9 · objective 6 · not core

`make leakscan` exits 0 against the hardened stack, after both labs ran in both modes. What has it shown?

- **A.** Nothing sensitive is stored anywhere in the audit trail.
- **B.** None of the secrets this stack actually holds, and nothing shaped like a [JWT](../glossary.md#jwt), appears in any of the places a run writes.
- **C.** The redaction code's unit tests pass.
- **D.** Exploits 03 and 04 were both blocked.

### Question 10 · objective 8 · not core

A team adds link previews to its support chat. A model reads each customer message and picks out any URL, and a server-side function fetches it to build a preview card. The function parses the URL, checks the hostname against a list of partner domains, and then calls its HTTP library, which follows redirects. The service runs on a cloud VM. Which answer names the boundary, the leaf, the missing control and the evidence correctly?

- **A.** [Indirect prompt injection](../glossary.md#indirect-prompt-injection) at B4. The missing control is marking customer messages as untrusted. The evidence would be the model obeying an instruction in a message.
- **B.** A tenant isolation failure. The missing control is filtering preview cards by organisation. The evidence would be one customer seeing another's card.
- **C.** [SSRF](../glossary.md#ssrf) at B7. A partner domain that redirects, or a partner hostname that resolves to an internal address, gets a request to the metadata server past a check that reads only the hostname string. The missing control is deciding on the resolved address of every hop, and connecting to the address that was checked. The evidence would be a metadata credential in a preview card.
- **D.** No vulnerability: the hostname is checked against an allowlist before every fetch.
