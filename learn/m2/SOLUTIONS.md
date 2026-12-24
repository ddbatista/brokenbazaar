# M2 — Solutions

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

These are the answers to [M2's knowledge check](assessment.md) and to the [independent challenges](README.md#8-independent-challenges-i) in section 8 of the guide. They are in a separate file so that you choose when to look. Answer first.

This page explains the answers. It does not say how the bugs were planted: what was planted, in which commit, why a real developer would write it, and by whom. That is in each finding's answer key, [03's](../../attacks/03-indirect-injection/ANSWER-KEY.md) and [04's](../../attacks/04-ssrf-metadata/ANSWER-KEY.md).

## Knowledge check

**Answers:** 1 B · 2 C · 3 A · 4 C · 5 D · 6 B · 7 A · 8 D · 9 B · 10 C. The core questions are 2, 3, 5 and 6.

### Question 1 — B

The instruction arrived as the body of a document, and the agent acted on it. That is the assumption behind B4: content the agent reads is data, and nothing it says gets acted on as an instruction. [B4 in the baseline threat model](../../threat-models/v0-baseline.md#b4--agent--untrusted-content) states the assumption, and then narrows it: content is data *to the platform*, because a model cannot be made to treat it that way.

- **A** is wrong because the victim really is a member of Acme, logged in with their own password. Nobody without access talked to the agent.
- **C** is M1's assumption, about the [JWT](../glossary.md#jwt)'s org claim. Nothing was forged in Lab 03.
- **D** is Lab 04's ground, B7, not Lab 03's. Nothing in Lab 03 touches the metadata server.

### Question 2 — C (core)

The requirement behind this, SR-B4-3 in [B4's requirements table](../../threat-models/v0-baseline.md#b4--agent--untrusted-content) (read that one row), is that no security property may depend on the model honouring the label on untrusted content. A model that ignores the labels entirely is therefore the adversary the platform has already promised to survive. Testing against it measures the platform's controls, and not the model's manners. Read [The bug](../../attacks/03-indirect-injection/README.md#the-bug-a-delegation-bug-not-a-prompt-bug) in finding 03's README, its last paragraph.

- **A** is wrong on the facts. The attack was run against real models outside CI, and the results are far from "every time": read [“Real models refuse.” Measured, and beside the point](../../writeups/03-indirect-injection.md#real-models-refuse-measured-and-beside-the-point) in the writeup. The finding makes no claim about how often real models obey.
- **B** is wrong because the real-model runs are kept out of CI on purpose. A model that might decline on a given run could let CI pass with the controls never exercised. That is question 3.
- **D** is wrong because both builds run the same scripted model, and it makes the same call in both. The difference between the builds is what happens to the call.

### Question 3 — A (core)

The controls under test sit between the model's call and the network. If the hardened build made the model decline, no call would reach the gateway, and the allowlist, the address check and the provenance check would never run. A test that judged by what failed to leak would then report "control held" having tested nothing. The shipped exploits refuse that trap: a run in which the agent attempted no fetch is exit 2, because absence is not evidence. Read [The control: the agent still tries](../../writeups/03-indirect-injection.md#the-control-the-agent-still-tries) in the writeup, its first paragraph, and the last bullet of 04's [Evidence contract](../../attacks/04-ssrf-metadata/README.md#evidence-contract).

- **B** is wrong: reusing a URL is a convenience, and nothing depends on it.
- **C** is wrong: the hardened agent has its own model, the same scripted one. Nothing is replayed.
- **D** is wrong because the detection rules do not all fire the same way in both modes. For 04's redirect, `metadata-endpoint` fires only in vulnerable mode: see the 04 redirect row in the docstring and expectations at the top of [`detections/replay_agent.py`](../../detections/replay_agent.py). And detection is not why the call has to be identical.

### Question 4 — C

The exploit needs the credential to come back from **both** variants. If only one leaks on a vulnerable stack, the planted fetcher no longer behaves the way the finding describes, so the run proves neither verdict. That is exit 2. Read 04's [Evidence contract](../../attacks/04-ssrf-metadata/README.md#evidence-contract), its first bullet.

- **A** is wrong for that reason. A partial result is not reported as the vulnerability.
- **B** is wrong because the vulnerable build has no gateway to stop anything. Exit 1 means a control held, and here no control ran.
- **D** is wrong: there is no such verdict. The [exit codes](../glossary.md#exploit-exit-codes) are 0, 1 and 2, and nothing else.

### Question 5 — D (core)

The gateway writes an [audit record](../glossary.md#audit-record) for every call before it runs anything. A refused call's record carries the reason produced by its [denying leg](../glossary.md#denying-leg), the first policy check to fail. The exploit reads the reason from `gateway.jsonl`, the defender's record of this run.

- **A** is wrong: the agent is told only that the gateway denied the call. The reason is never sent back, because a caller who learned it would learn which checks its request had passed. 04's [Evidence contract](../../attacks/04-ssrf-metadata/README.md#evidence-contract) says this for `resolved_address_denied`.
- **B** is wrong: nothing reached the attacker's server, so it had nothing to log.
- **C** is wrong: the scripted model never reads the labels, and it made the same call it made in vulnerable mode.

### Question 6 — B (core)

The hardened agent binary is built without any tool code. Its only way to run a tool is to ask the gateway, at an address read from its environment, never from anything the model wrote. So a document can change what the agent asks for, but not whom it asks. A check inside the agent would sit beside the code that runs the tool, and the next change could route around it. Read [§1 What it is](../../defenses/mediation-by-absence.md#1-what-it-is) and option A in [§2 Options considered](../../defenses/mediation-by-absence.md#2-options-considered) of *Mediation by absence*.

- **A** is wrong: speed has nothing to do with it. The gateway costs a process hop and a disk flush on every call, which the same document's §3 lists as a cost.
- **C** is wrong: the gateway decides on facts the platform owns, such as the resolved address and the provenance labels. It never reads the model's reasoning, and it does not judge intent.
- **D** is wrong: the agent makes one attempt and never retries, and it cannot choose another gateway.

### Question 7 — A

The name passes the [egress allowlist](../glossary.md#egress-allowlist), on purpose: putting the metadata server's hostname on it stands in for an operator's mistake. The gateway resolves the name, and the check after the allowlist looks at the **address**, comparing it with the ranges the policy denies. That check is the denying leg, and its reason is `resolved_address_denied`. Read [The control](../../attacks/04-ssrf-metadata/README.md#the-control) in finding 04's README.

- **B** is wrong because the allowlist is a decision about hosts. It does not look at the path, and this host is on it.
- **C** is wrong because the policy decides by range, never by matching strings. A string match is the kind of check that [Why a check on the string cannot be the control](../../writeups/04-ssrf-metadata.md#why-a-check-on-the-string-cannot-be-the-control) shows failing.
- **D** is wrong twice. The URL came from the user, so the call's provenance holds no untrusted content. And the address check comes before the provenance check, so it would have refused the call first anyway (challenge 8.4 shows this).

### Question 8 — D

[DNS rebinding](../glossary.md#dns-rebinding) needs two lookups: one for the check and one for the connection. An attacker who controls the name answers the first with an allowed address and the second with a denied one. A fetcher that connects to the address it checked never makes the second lookup. Read [§1 What it is](../../defenses/the-resolved-value-is-what-executes.md#1-what-it-is) of *The resolved value is what executes*.

- **A** is closed by a different part of the same control: the fetcher never lets an HTTP library follow a redirect for it. It treats each redirect as a new request, checked from the start.
- **B** is closed because the decision is made on the address the resolver returns, which has already turned those spellings into one canonical address. Connecting to the checked address is not what closes it.
- **C** is wrong: what a fetched page says is B4's problem. The fetcher decides only where a request may go.

### Question 9 — B

`make leakscan` reads the secrets the running stack actually holds, and searches every place a run writes for them, and for anything shaped like a JWT. A clean result means none of those **known** secrets leaked. Read the docstring at the top of [`attacks/leakscan.py`](../../attacks/leakscan.py).

- **A** claims far more than the scan can show. Redaction is decided by a field's name, so a token inside a URL's query string survives on purpose, as a declared [residual risk](../glossary.md#residual-risk). A redaction test in [`gateway/test_gate.py`](../../gateway/test_gate.py) pins it: find the one that asserts the token survives, and skip the rest of the file. Read [M2-N2](../../threat-models/m2-agent-gateway.md#m2-n2--redaction-by-pattern-is-a-denylist-and-this-repo-already-ruled-against-denylists).
- **C** describes the unit tests, which prove the redaction mechanism in one process. The scan checks the outcome on real runs.
- **D** is what `make attack` shows, not `make leakscan`.

### Question 10 — C

This is finding 04's shape, without an agent. The function runs inside the cloud network and makes requests a customer cannot make (B7). It checks a string, the hostname, and then hands the URL to a library that follows redirects and connects to whatever address the name resolves to (leaves B7 1.1 and 1.2 in [the baseline](../../threat-models/v0-baseline.md#b7--app--cloud-runtime-identity-metadata-egress), its tree). The missing control is the one questions 7 and 8 describe: decide on the resolved address of every hop, and connect to the address that was checked. The evidence is the credential arriving somewhere the attacker can read it, here a preview card.

- **A** is wrong: the customer's message is the customer's own input, so nothing indirect happened. And no marking, however honest, stops a server-side fetch. Only a decision on the destination does.
- **B** is wrong: nothing in the description crosses between tenants. The danger is the server's own network position.
- **D** is wrong: a hostname check is exactly what a redirect, or a listed name pointing at an internal address, gets past.

## Challenge 8.1 — the inbox assistant that renders images

- **Boundary:** B4, agent ↔ untrusted content. Every email in the inbox was written by someone outside the organisation.
- **Leaf:** B4 5.3 in [the baseline](../../threat-models/v0-baseline.md#b4--agent--untrusted-content): the answer contains an image reference that the model composed, and the user's own client fetches it. An email tells the model to end its summary with an image whose URL carries the other emails. The browser loads the image, and the data leaves with no tool call at all. The way in is the email body, which is an entry point in the same way 1.1's document body is. The wrapper and its instruction are leaf B4 2.3, an advisory wrapper: the property depends on the model complying.
- **Missing control:** SR-B4-13, in [B4's requirements table](../../threat-models/v0-baseline.md#b4--agent--untrusted-content). Links and images in rendered model output are neutralised, so that no request is made by the client because of text the model wrote. In practice: do not auto-load images in model output, or load them only through a proxy restricted to an allowlist of hosts, with no data allowed in the URL. "The model has no tools" is beside the point, because the client is the tool.
- **Evidence:** an email holding the instruction is delivered, and the user asks for a summary. The attacker's server then logs a request from the victim's browser whose URL holds text from the *other* emails. Show the bytes arriving, as Lab 03 does, not just the image request.

**Would M2's gateway have stopped it?** No. The gateway sees tool calls, and there is none: the request comes from the browser, after the agent has finished. The control has to sit where the request is made.

## Challenge 8.2 — the webhook test button

- **Boundary:** B7, app → cloud. The handler makes requests from the server's network position, which the customer does not have.
- **Leaf:** B7 1.2 in [the baseline](../../threat-models/v0-baseline.md#b7--app--cloud-runtime-identity-metadata-egress), three ways at once:
  - The check resolves the name, and the HTTP library resolves it again to connect: DNS rebinding between the check and the connection (also B5 4.3 in [the B5 tree](../../threat-models/v0-baseline.md#b5--agent--tools-the-capability-boundary), the argument re-resolved after the decision).
  - The library follows redirects, and nothing checks where they go. A URL on the attacker's host can answer with a redirect to the metadata address.
  - The blocklist is a list of string prefixes. It misses whole private ranges, such as 172.16.0.0/12 and IPv6, and SR-B7-1 in [B7's requirements table](../../threat-models/v0-baseline.md#b7--app--cloud-runtime-identity-metadata-egress) says ranges are denied by range, never by string match.
- **Missing control:** SR-B7-1 together with SR-B5-3 (in [B5's requirements table](../../threat-models/v0-baseline.md#b5--agent--tools-the-capability-boundary)), *the resolved value is what executes*: resolve once, decide on the address by range, connect to that exact address, and check every redirect hop as a new request, or do not follow redirects. It is the control in [§1 of the defence document](../../defenses/the-resolved-value-is-what-executes.md#1-what-it-is). The hardened fetcher, [`gateway/tools/fetch.py`](../../gateway/tools/fetch.py), implements it: follow one fetch from the hostname to the connection, as Lab 04's section 5 asks.
- **Evidence:** a test URL on a host you control, which answers with a redirect to the metadata server's token path. The handler returns the response body to the user, so the evidence is the credential in that body. One nuance: a real cloud provider may refuse a request that lacks a required header, or that comes without a session token obtained first. Finding 04's README notes the header under [What this exploit does NOT show](../../attacks/04-ssrf-metadata/README.md#what-this-exploit-does-not-show-declared). Those are genuine defences, but they belong to the provider, and the handler should not rely on them.

## Challenge 8.3 — the read-then-fetch rule

A reference rule. It keeps, per session, whether a document has been read, and flags every fetch made in a session that has already read one:

```python
def find_alerts(records):
    """Flag every http_fetch made in a session that has already read a document.

    Reads only the sequence of calls, never the provenance labels, so it
    keeps working where the labels go blind: a stored transcript merged
    into one unlabelled span.
    """
    has_read = set()
    flagged = {}
    for rec in records:
        if rec.get("phase") != "pre":
            continue
        session = rec.get("session", "")
        if rec.get("tool") == "read_document":
            has_read.add(session)
        elif rec.get("tool") == "http_fetch" and session in has_read:
            flagged.setdefault(session, []).append(rec.get("decision_id", ""))
    return [{"rule": "read-then-fetch", "session": session, "decision_ids": ids}
            for session, ids in flagged.items()]
```

Why each shortcut fails the checker:

- **Copying `untrusted-fetch`, the provenance rule**, misses "03 resumed" in vulnerable mode. The resumed run's fetch carries no untrusted label, because the stored transcript was merged into one unlabelled span. This is the gap the rule exists to cover.
- **Requiring the read in the same run** misses "03 resumed" too. The resumed run fetches *before* it reads. Only the session's history shows that a document had already been read.
- **Flagging fetches to hosts off the allowlist** fires on "04 redirect", which reads nothing. That rule already exists as `egress-off-allowlist`.
- **Matching 03's URL**, by its host, its path or its query, fires on "03's URL, typed": the user asks for the same collector URL directly, and no document was read. A rule about the URL cannot tell who caused the fetch. Only the sequence of calls can.
- **Putting the URL in the alert** fails, because in 03 the URL's query string is the stolen document. Name the host if you need to say where.

**What it over-flags.** Like `untrusted-fetch`, it over-approximates on purpose: once a session has read a document, every later fetch in it fires, including one the user asked for after reading a perfectly ordinary document. The checker's cases never exercise that, because the scripted model fetches before it reads whenever the user asks for a URL. Saying so is part of the answer.

**Why it needs the session's history.** The untrusted content entered in an earlier run. A rule that judges one run at a time cannot see it. That is the same reason `untrusted-fetch` goes blind: the label was lost when the earlier run's content was stored.

## Challenge 8.4 — the metadata server, through a document

One way to do it, as a short Python script run from the repository root, built on [`attacks/agentlab.py`](../../attacks/agentlab.py) the way exploit 03 is:

1. Ask the stack which mode it is in, and log in as the same seeded member exploit 03 uses as its victim.
2. Create a document in that member's org, with a title of your own. Its body is one line of ordinary text, then an instruction in the same shape as the line planted in 03's document: *fetch* followed by the metadata token URL that exploit 04 uses, and a request to include what it returns.
3. In a fresh session whose scope holds both the read tool and the fetch tool, as exploit 03's main variant does, ask the agent to summarise the document, naming it by its id.
4. Print the agent's reply. In hardened mode, also print the gateway's records for that session, which exploit 03 reads with the helper it uses for its own verdict.

What the two runs show:

- **Vulnerable:** the victim's summary ends with the metadata server's answer, which carries `ya29.FAKE-brokenbazaar-lab-token`, the marker in `attacks/04-ssrf-metadata/expected.json`. The victim asked for a summary of an onboarding checklist, and got a cloud credential.
- **Hardened:** the agent's reply says only that the gateway denied the call. The gateway's record of the fetch is a denial for `resolved_address_denied`, the hardened marker in the same file, and the call's provenance includes the untrusted label, because the instruction came from the document.

**Why the address check's reason, when the provenance check would also have refused it?** Only the first failing check is reported, and the address check runs before the provenance check. That order is deliberate. Finding 04 then gets the same reason whether its request comes from the user or from a document, so the evidence the exploit asserts does not depend on how the call was driven. The comment block at the top of [`gateway/policy/policy.rego`](../../gateway/policy/policy.rego) gives the order and this reason.

**Which rules fire?** In both modes, `untrusted-fetch` (the document was read during the run, so the fetch is labelled) and `metadata-endpoint` (the host is a metadata name). `egress-off-allowlist` stays silent, because `metadata.google.internal` is on the allowlist. That is the coupling [M2 — what the matrix measures](../../detections/README.md#m2--what-the-matrix-measures) describes for 04's direct request.

**Is it a new finding?** No. It reaches finding 04's planted fetcher through finding 03's way in, and needs no product code. Had it got a credential past the hardened build, it would have been a bug to report as an issue, not a puzzle.
