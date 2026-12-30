# M1 — Tenancy & Identity

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

BrokenBazaar is a platform shared by several customer organisations, each a [tenant](../glossary.md#tenant). Its first job is to keep each tenant's documents away from the others. This module is about the two things that job rests on: which rows a query can reach, and what a token is believed to say. It has two [labs](../glossary.md#lab): [finding](../glossary.md#finding) 01, where an honest search returns other tenants' documents, and finding 02, where a token nobody signed is believed about which tenant its bearer acts in.

There is no agent in this module. If you know web application security, this is familiar ground, and it is the ground every later module stands on: an agent that acts for a user is only as contained as the tenancy underneath it.

Each section is tagged with the lowest [path](../glossary.md#path) that does it: **`[B]`** Beginner, **`[I]`** Intermediate, **`[A]`** Advanced. The paths and what each one covers are in [the track's README](../README.md#three-paths-one-guide).

## 1. Objectives [B]

By the end of this module you can:

1. Name the [trust boundaries](../glossary.md#trust-boundary) each lab crosses, and the [assumption](../glossary.md#assumption) each attack breaks. *(explain)*
2. **Core.** Say why finding 01's bug cannot be seen in a review of the change that added it, and why that makes "add the missing filter to the query" the wrong fix. *(explain)*
3. Run exploits 01 and 02 against both builds, and point to the output line that proves each result. *(exploit)*
4. Trace what stops each lab's attack in the hardened build to the check in the API that stops it. *(defend)*
5. **Core.** Say why finding 02 needs two [controls](../glossary.md#control), a verifier that never lets the token choose how it is checked and a membership lookup that never trusts the org the token names, and which of the two exploit 02 actually reaches. *(defend)*
6. Say why the hardened build answers "not yours" and "no such document" with the same response, and why that depends on where the check sits rather than on the status code. *(defend)*
7. **`[I]`** Read the module's [detect-vs-miss matrix](../glossary.md#detect-vs-miss-matrix), and say why a rule that counts refusals misses both findings in both builds. *(explain)*
8. In code or a design you have never seen, name the boundary, the threat-tree [leaf](../glossary.md#leaf), the missing control and the evidence for a tenant-scoping or token-trust failure. *(recognise)*

## 2. Prerequisites [B]

This module stands alone. It uses these ideas from M0, the foundation:

- A [trust boundary](../glossary.md#trust-boundary) is a line where data or control passes between parties that trust each other differently. Every finding names the one it crosses.
- A [threat model](../glossary.md#threat-model) lists what can go wrong and where. Each [assumption](../glossary.md#assumption) the product spec makes gets an [attack tree](../glossary.md#attack-tree), and each [leaf](../glossary.md#leaf) of the tree is one concrete way the assumption can be false.
- A [security requirement](../glossary.md#security-requirement), written `SR-Bn-k`, is a leaf turned into an obligation on the design. The labs name the requirements their controls implement.
- Each module adds a [threat-model diff](../glossary.md#threat-model-diff) to the baseline, committed before any of the module's code exists.

And these ideas about how every lab works:

- A [finding](../glossary.md#finding) is one planted, documented vulnerability, with an exploit, a control and a regression test.
- [Vulnerable mode](../glossary.md#vulnerable-mode) and [hardened mode](../glossary.md#hardened-mode) are the two builds of the same code. The exploit must succeed against the first and be stopped by the second.
- An [exploit's exit code](../glossary.md#exploit-exit-codes) is its verdict: **0** the vulnerability is present, **1** the control held, **2** an operational error that proves neither.

No experience with agents is assumed, and none is needed here. The one token format this module uses, the [JWT](../glossary.md#jwt), is linked to the glossary.

**Setup** is in the track README's [What you need today](../README.md#what-you-need-today). Do it before Lab 01.

## 3. Architecture [B]

M1 uses two of the stack's containers: the **API**, written in Go, and its **Postgres** database. The other containers, such as the agent and the gateway, belong to later modules. Leave them running and ignore them.

The seed creates three tenants, called orgs here: **Acme**, **Globex** and **Initech**. Each has an admin user who logs in with an email and a password, and each owns one confidential document. A user logs in at the API's token route and gets a [JWT](../glossary.md#jwt) back. Every document route then has the org in its path, such as `/orgs/<org id>/documents`, and the API decides which documents the caller may reach. **How it decides is the whole module.** For the full list of routes, read [D4 — Routes](../../threat-models/m1-tenancy.md#d4--routes) in M1's threat-model diff.

There is one database role and no row-level security. The API's own code is the only thing standing between tenants, so whatever it gets wrong, nothing underneath catches.

M1 covers two of the platform's [trust boundaries](../../README.md#trust-boundaries):

- **B1**, internet → API: whoever presents a token is who the token says, and holds only the authority the server granted.
- **B2**, tenant ↔ tenant: a document belongs to exactly one org and is reachable only from inside it.

For where each lab sits in the threat tree, read [§2 of M1's threat-model diff](../../threat-models/m1-tenancy.md#2-baseline-leaves-this-module-makes-reachable). Read the table: each row is a [leaf](../glossary.md#leaf), and the rows marked with a finding number are the ones you will exploit. The other rows are reachable too. Two of them, the ones for leaves B2 2.1 and B1 1.2, come back in section 8. Skip the paragraph under the table.

**`[A]`** Read [M1's threat-model diff](../../threat-models/m1-tenancy.md) in full. It was committed before any of M1's code. Look for three things: D2 and D5, where the diff decides that the store layer is the only line of defence and says why; §3, which says for every B1 and B2 requirement whether it shipped, sits behind the flag, or was deferred; and §4, the weaknesses the implementation itself introduced, which the baseline could not have predicted. M1-N5 there was carried to M3, and the update on it comes in M3's diff, not this one.

## Lab 01 — Cross-tenant read: an honest search returns other tenants' documents

### 4. Guided exploitation [B]

1. **Bring up the vulnerable build**, with the commands in [What you need today](../README.md#what-you-need-today).
2. **Read first.**
   - Read [What it does](../../attacks/01-cross-tenant-read/README.md#what-it-does) in finding 01's README for who does what. Then read [The bug](../../attacks/01-cross-tenant-read/README.md#the-bug) and [Why it is plausible](../../attacks/01-cross-tenant-read/README.md#why-it-is-plausible-what-a-real-developer-would-have-done). Stop before The control: that is section 5's.
   - Then read [The most boring attack in the repo](../../writeups/01-cross-tenant-read.md#the-most-boring-attack-in-the-repo) and [The bug is sibling-shaped](../../writeups/01-cross-tenant-read.md#the-bug-is-sibling-shaped) in the writeup.
   - Term: [cross-tenant access](../glossary.md#cross-tenant-access).
3. **Run the exploit:**

   ```bash
   python3 attacks/01-cross-tenant-read/exploit.py
   ```

4. **The evidence.** It must exit **0**. This [marker](../glossary.md#marker) from `attacks/01-cross-tenant-read/expected.json` proves the result:
   - `Acme Corp — confidential Q3 plan`: the title of Acme's document, as Globex's admin got it back from a search of Globex's own documents.

   Before the search, the output shows the attacker logging in with Globex's real password and learning their org from the API. Nothing is forged at any point. The output also shows Initech's document, leaked the same way.

5. **Ask yourself:** *Globex's admin forged nothing and asked only about their own org. Where was the rule "only your org's rows" supposed to live, and why did the list of documents follow it when the search did not?*

### 5. Defensive implementation [B]

> *You are tracing a control that exists, not writing one.*

1. **Bring up the hardened build** with `make harden`, giving it the two secrets on its command line as in [What you need today](../README.md#what-you-need-today), and run the same exploit again. It must exit **1**.
2. **The evidence.** This marker from `attacks/01-cross-tenant-read/expected.json` proves the result:
   - `CONTROL HOLDS`

   The exploit prints it when the same search succeeds and returns no document from another org. Notice what did *not* happen: no error, and no refusal. The search answered, with Globex's document only. Once you have traced the control in step 3, name the check that made that so.
3. **Trace the control.**
   - Read [§1 What it is, in one paragraph](../../defenses/scope-as-a-property-of-the-handle.md#1-what-it-is-in-one-paragraph) of *Scope as a property of the handle*, and then [§2 Options considered](../../defenses/scope-as-a-property-of-the-handle.md#2-options-considered), for the fixes that were turned down and why.
   - Then read [Why the fix is not "remember the predicate"](../../writeups/01-cross-tenant-read.md#why-the-fix-is-not-remember-the-predicate) in the writeup. Its two bullets come back in objective 6 and in section 8.
   - The code. Read the interface both document stores share, in [`app/store/document.go`](../../app/store/document.go), and notice what none of its methods takes. Then compare the search in the two stores, [`app/store/document_naive.go`](../../app/store/document_naive.go) and [`app/store/document_org.go`](../../app/store/document_org.go): where does each one get its org from, if anywhere?
   - In the API's document handlers, [`app/api/documents.go`](../../app/api/documents.go), find the one place the two builds differ on which store a request gets, and the search and list handler that uses it. Skip the role checks and the 403 they can return: roles arrived in M3, so come back to them after M3.
4. ***Why this control, at this layer?*** Why bind the org into the store when the store is built, rather than check it in each handler that queries documents?

> **`[A]` Patch it yourself (optional).** You can write your own fix in place of the shipped one, but the exploit cannot grade it. Against your patch, the exploit exits 1 whenever its search succeeds and returns no other org's document. That shows this one input no longer works, not that your fix is correct. `make harden` rebuilds the images, so the build you test contains your patch. To put the shipped build back: `git stash`, then bring the stack back up from scratch with `make down` and the commands in [What you need today](../README.md#what-you-need-today).

### 6. Regression validation [B]

Open `attacks/01-cross-tenant-read/expected.json`. It holds one exit code and one [marker](../glossary.md#marker) per mode.

Why markers, and not just the exit code? An exploit that only checked its exit code could pass because an endpoint returned 404, or because the search came back empty. Here the vulnerable marker is the planted title of Acme's document, **as the attacker received it**: bytes that only a real leak can produce. The exploit is stricter still. If documents from other orgs come back but not the planted one, it exits **2**, because it will not claim the finding on bytes it did not expect. And it prints `CONTROL HOLDS` only after a search that succeeded, so a 404 or a crash is exit **2** as well, never "control held". [Evidence contract](../../attacks/01-cross-tenant-read/README.md#evidence-contract) in the finding's README says what each mode must show. Read all of it.

Run the whole suite, which runs every exploit against both builds and asserts each result. It needs the secrets for its hardened half:

```bash
JWT_SECRET=<secret> TOOLS_SECRET=<secret> make attack
```

It leaves the hardened build running.

Find finding 01's line in each mode's output. The suite prints only PASS or FAIL for each exploit: PASS means the exit code and the marker in `expected.json` matched what that mode demands, and the other mode's marker did not appear.

**`[A]`** Read [§6 Where this control would silently rot](../../defenses/scope-as-a-property-of-the-handle.md#6-where-this-control-would-silently-rot) in the control's document. Pick one item and answer: *what change would make tenant scope stop being true while `make attack` still passes, and why would the diff that made it look unrelated to tenancy?*

### 7. Detection exercise [I]

Run the detection [replay](../glossary.md#replay), which drives each attack afresh against both builds and records which [detection rules](../glossary.md#detection-rule) fire:

```bash
JWT_SECRET=<secret> TOOLS_SECRET=<secret> make detect
```

It replays every module's attacks. M1's results come first in each mode's output.

Read [M1 — the SR-B2-8 denial-burst rule](../../detections/README.md#m1--the-sr-b2-8-denial-burst-rule-rulepy-replaypy) in `detections/README.md`. It shows three kinds of refusal line the API logs. Only the first is M1's: the second and third arrived in M3, so come back to them after M3. Then read the matrix, and [What the matrix measures — the honest result](../../detections/README.md#what-the-matrix-measures--the-honest-result). Read it all; this module owns it.

For finding 01, `detections/replay.py` asserts that the rule misses in **both** modes: in vulnerable mode the search succeeds, and in hardened mode it is blocked without a refusal line. Find finding 01's row in each mode's output.

**Ask yourself:** *in hardened mode the attack was blocked, and the rule still missed it. Why would logging a refusal for this search undo something the control set out to do?* [What detection sees: nothing, and that is the lesson](../../writeups/01-cross-tenant-read.md#what-detection-sees-nothing-and-that-is-the-lesson) in the writeup has the argument, once you have your own answer.

## Lab 02 — Forged org claim: a token nobody signed, believed about which tenant its bearer acts in

### 4. Guided exploitation [B]

1. **Bring up the vulnerable build** with `make up`. If you have just come from Lab 01, this switches back from the hardened build and keeps the database. On a fresh stack, use the full commands in [What you need today](../README.md#what-you-need-today).
2. **Read first.**
   - Read [What it does](../../attacks/02-jwt-org-claim/README.md#what-it-does) in finding 02's README, then [The bug, in two halves](../../attacks/02-jwt-org-claim/README.md#the-bug-in-two-halves) and [Why it is plausible](../../attacks/02-jwt-org-claim/README.md#why-it-is-plausible). Stop before The controls: that is section 5's.
   - Then read [A token nobody signed, believed completely](../../writeups/02-jwt-org-claim.md#a-token-nobody-signed-believed-completely) and [Two half-bugs that only matter together](../../writeups/02-jwt-org-claim.md#two-half-bugs-that-only-matter-together) in the writeup. Where the second one says the claim is carried to M3, that is M3's fix: come back to it after M3. Its sentence that neither defect crosses the tenant line alone is part of [issue #48](https://github.com/ddbatista/brokenbazaar/issues/48): read the caution in step 4 below.
   - Term: [JWT](../glossary.md#jwt).
3. **Run the exploit:**

   ```bash
   python3 attacks/02-jwt-org-claim/exploit.py
   ```

4. **The evidence.** It must exit **0**. This marker from `attacks/02-jwt-org-claim/expected.json` proves the result:
   - `believed the forged org_id claim`: the exploit's verdict, printed only after the API created a document inside Acme for the forged token.

   Before using the token, the exploit prints it in full: its header, its claims and its empty signature. Read them. Only one field is false. Afterwards the exploit deletes the document it created, so you can run it as often as you like.

   **A caution, found while writing this guide and reported as [issue #48](https://github.com/ddbatista/brokenbazaar/issues/48).** The exploit also puts Acme's org in the *body* of its create request, and the vulnerable build's create takes the org from the body whenever one is there. That is a different planted leaf, B2 4.1, and an honest Globex token sending the same body also gets its document created inside Acme. So this run, on its own, does not show that the forged claim was believed. The claim is believed when the body leaves the org out, and challenge 8.4 is built that way.

5. **Ask yourself:** *only one field in the forged token is false. What let the attacker decide whether the signature was checked at all? And, with the caution above in mind, what would the vulnerable build have done with the token's org if the body had not named one?*

### 5. Defensive implementation [B]

> *You are tracing a control that exists, not writing one.*

1. **Bring up the hardened build** with `make harden` and its two secrets, as in Lab 01, and run the same exploit again. It must exit **1**.
2. **The evidence.** This marker from `attacks/02-jwt-org-claim/expected.json` proves the result:
   - `CONTROL HOLDS`

   The exploit prints it only when the forged token is refused with a 401. Once you have traced the controls in step 3, name the check that refused it. There are two controls here, and only one of them ran. Which one never got a chance, and why not?
3. **Trace the controls.**
   - Read [§1 What it is](../../defenses/the-token-is-not-the-authority.md#1-what-it-is) of *The token is not the authority*, which covers both controls, and the paragraph above it on why they share one document. Then read options B and E in [§2 Options considered](../../defenses/the-token-is-not-the-authority.md#2-options-considered). Each is close to the shipped control and was turned down. Skip the update under option D, which is M3's.
   - Then read [The controls, and where each lives](../../writeups/02-jwt-org-claim.md#the-controls-and-where-each-lives) in the writeup.
   - The code. In [`app/auth/jwt.go`](../../app/auth/jwt.go), compare the two verifiers. What does each one read from the token before deciding whether to check the signature? Then, in [`app/api/documents.go`](../../app/api/documents.go), find how the hardened build decides which org a request acts in, and what it looks up to decide. Skip the role it also gets back, which is M3's.
   - One thing will not match what you read. If you log in to the hardened build and decode your token, it has no org and no role in it at all. M3 removed them from hardened tokens, to close [M1-N5](../../threat-models/m1-tenancy.md#m1-n5--the-org_id-claim-remains-in-the-token-after-the-control-lands). The vulnerable build still puts both in, because finding 02 needs them. Come back to that after M3.
4. ***Why this control, at this layer?*** Why must the verifier never read the algorithm from the token, not even to check it against a list of allowed ones? And why look up membership on every request, when the token already names an org?

> **`[A]` Patch it yourself (optional).** You can write your own fix in place of the shipped one, but the exploit cannot grade it. Against your patch, the exploit exits 2 if your patch refuses the forged token any other way than with a 401, such as with a 404, and exits 1 only for a 401. That shows this one input no longer works, not that your fix is correct. `make harden` rebuilds the images, so the build you test contains your patch. To put the shipped build back: `git stash`, then bring the stack back up from scratch with `make down` and the commands in [What you need today](../README.md#what-you-need-today).

### 6. Regression validation [B]

Open `attacks/02-jwt-org-claim/expected.json`: one exit code and one marker per mode.

The vulnerable marker is printed only after the API answered the create with 201, which means a document really was written inside Acme. The hardened marker is printed only for a 401, a refusal by the verifier. Any other status is exit **2**. So if the forged token ever got past the verifier and were stopped later, the exploit would not report "control held": it says which control held, not just that something did. [Evidence contract](../../attacks/02-jwt-org-claim/README.md#evidence-contract) in the finding's README says why the token is printed in full. Read it, and [The design detail worth noticing](../../attacks/02-jwt-org-claim/README.md#the-design-detail-worth-noticing) just above it, on why the token keeps the attacker's real user id.

Run `make attack` with its two secrets, if you did not already in Lab 01, and find finding 02's result in each mode's output.

**`[A]`** Read [§5 How it is verified, and the half that is not](../../defenses/the-token-is-not-the-authority.md#5-how-it-is-verified-and-the-half-that-is-not) in the control's document. Which of the two controls does neither exploit ever reach, and what in the repo does? Why does every control after the first need a test that starts past the first?

### 7. Detection exercise [I]

Use the same `make detect` run as Lab 01, and the same [M1 matrix](../../detections/README.md#m1--the-sr-b2-8-denial-burst-rule-rulepy-replaypy).

For finding 02, `detections/replay.py` asserts that the rule misses in both modes. The matrix has a third row that is not a finding: an honest token, with another org in the path, sent several times. It is the only row the rule detects, and only in hardened mode.

**Ask yourself:** *the forged token is refused in hardened mode, and the rule still misses it. Where was it refused, and why does that refusal leave no line for this rule to count? What does the third row reach that exploit 02 never does?* Then read [What detection sees: nothing, again, and for the opposite reason](../../writeups/02-jwt-org-claim.md#what-detection-sees-nothing-again-and-for-the-opposite-reason) in the writeup.

## 8. Independent challenges [I]

These [challenges](../glossary.md#independent-challenge) ask you to use what the labs taught somewhere they did not show you. The three kinds are described in [the track's README](../README.md#the-three-kinds-of-challenge). The Intermediate path does at least one kind (a), 8.1 or 8.2. The Advanced path does all four. Answers are in [SOLUTIONS.md](SOLUTIONS.md), separate from this page so that you choose when to look.

### 8.1 — kind (a): the export button [I]

Two request handlers from a multi-tenant invoicing product, written for this challenge in the shape of a pattern found in many web applications. Each customer company is an `account`, and every user belongs to one:

```python
# invoices/views.py

# The invoice list. It has been live for two years.
@login_required
def invoice_list(request):
    invoices = Invoice.objects.filter(account=request.user.account)
    return render(request, "invoices/list.html", {"invoices": invoices})

# Added this sprint: "Export to CSV", for finance teams.
@login_required
def invoice_export(request):
    since = parse_date(request.GET["since"])
    rows = Invoice.objects.filter(issued_at__gte=since).values(
        "number", "customer_name", "amount", "issued_at")
    return csv_response(rows, filename="invoices.csv")
```

The pull request that added the export was reviewed and approved. Its tests check the CSV's columns and the date filter.

**Hand in** four parts: the [boundary](../glossary.md#trust-boundary) crossed, the threat-tree [leaf](../glossary.md#leaf), the missing [control](../glossary.md#control), and the evidence that would prove it. For the leaf, use [B2 in the baseline threat model](../../threat-models/v0-baseline.md#b2--tenant--tenant). Read its tree, and stop at the requirements table that follows it until you have an answer, because the table names the control.

Then ask yourself: *the reviewer approved it, and the tests pass. What would have to change in this codebase so that the next export cannot make the same mistake?*

### 8.2 — kind (a): the shared token check [I]

A helper from a product made of several services, written for this challenge in the shape of a pattern that has been reported publicly against JWT verifiers. Every service calls it to find out which tenant a request is for. The token issuer signs with RS256, and its public key is published so that the services can verify tokens:

```python
# auth.py, shared by every service
#
# jwt.decode(token, key, alg) checks the signature with the algorithm it is
# given: for "RS256", key is an RSA public key; for "HS256", key is used as
# the HMAC secret.

PUBLIC_KEY = open("/etc/keys/issuer.pub").read()   # also served at /.well-known/jwks.json

def current_tenant(request):
    token = request.headers["Authorization"].removeprefix("Bearer ")
    alg = jwt.get_unverified_header(token)["alg"]
    claims = jwt.decode(token, PUBLIC_KEY, alg)
    return claims["tenant_id"]

# reports.py
def tenant_report(request):
    tenant = current_tenant(request)
    return Report.objects.filter(tenant=tenant).summary()
```

**Hand in** the same four parts. For the leaf, use [B1](../../threat-models/v0-baseline.md#b1--internet--api) and [B2](../../threat-models/v0-baseline.md#b2--tenant--tenant) in the baseline threat model, their trees only. There is more than one thing wrong. Name each one, and say which leaf each one reaches. Then ask yourself: *the report query is scoped to a tenant. Why doesn't that help?*

### 8.3 — kind (c): one document, by its id [A]

In Lab 01, Globex's admin reaches Acme's document through a search. Reach the same planted store a different way: read Acme's confidential document with Globex's honest token, through the route that fetches **one document by its id**. Change no product code, and forge nothing.

You need the document's id first. Find it the way exploit 02 finds Acme's org: log in honestly as Acme's admin and ask. Read [`attacks/02-jwt-org-claim/exploit.py`](../../attacks/02-jwt-org-claim/exploit.py) for how it logs in and calls the API with Python's standard library alone, and build on its request helper. Then make the request as Globex.

**Hand in** your script, and its output against each build:

- **Vulnerable:** the document as Globex got it back, carrying the title `Acme Corp — confidential Q3 plan`, the marker from `attacks/01-cross-tenant-read/expected.json`.
- **Hardened:** the API's answer to the same request.

Then, against the hardened build, make three requests as Globex: for Acme's document with Globex's org in the path, for the same document with Acme's org in the path, and for a well-formed id that matches no document, such as Acme's with its last digit changed. Compare the three answers, body and all. An id that is not a UUID at all gets a different error, which tells you nothing. Then look at the API's log with `docker logs bb-api`. *Which of your requests left a refusal line, and why only that one?* Finally, read the B2 2.1 row in [§2 of the threat-model diff](../../threat-models/m1-tenancy.md#2-baseline-leaves-this-module-makes-reachable): *why is this leaf not a finding of its own?*

If your variant ever gets an Acme document past the hardened build, stop. That is a bug. Report it as an issue. It is not a puzzle to publish.

### 8.4 — kind (c): finding 02's token, properly signed [A]

Exploit 02 gets its token past the verifier with `alg: none`. Get the same token past it with a real signature instead. The vulnerable build falls back to a development signing secret that is committed to the repo when no secret is set, and it says so in its own log every time it starts. Find the secret, either in that log with `docker logs bb-api` or in [`app/api/main.go`](../../app/api/main.go). Then build the token exploit 02 builds, with Acme's org and your real user id, but with the header's algorithm set to HS256 and a real HMAC-SHA256 signature made with that secret. Change no product code.

Bring the vulnerable build up with plain `make up`, with **no secrets on its command line**. If you exported `JWT_SECRET` in your shell, the vulnerable build uses it instead, and this variant fails. That is the reason [What you need today](../README.md#what-you-need-today) tells you never to.

Build on [`attacks/02-jwt-org-claim/exploit.py`](../../attacks/02-jwt-org-claim/exploit.py), with one change: leave the org **out of the request body**, so that only your token can say which org the document goes in. Exploit 02 puts it in the body, and in the vulnerable build the body wins: see the caution in Lab 02. Delete the document you create, as it does.

**Hand in** your script, and its output against each build:

- **Vulnerable:** the API's 201 for your create, with Acme's org in the document it returns.
- **Hardened:** the API's answer to the same request.

Then answer: *of finding 02's two halves, which one did you go around, and which did you still need? If the hardened build's real secret leaked, which control would still stand, and which part of `make detect` is the only thing that drives it?* And read [M1-N1](../../threat-models/m1-tenancy.md#m1-n1--the-signing-secret-has-a-development-default-and-the-default-is-in-the-image) in the threat-model diff: *the key is just as weak whether or not the API announces it. Why does the threat model still ask for the announcement?*

If your variant ever gets a forged token past the hardened build, stop. That is a bug. Report it as an issue.

## 9. Knowledge assessment [B]

The knowledge check is [`assessment.md`](assessment.md), in this directory: 10 multiple-choice questions, each mapped to an objective in section 1. The bar is **at least 8 of 10, with every question on objectives 2 and 5 correct**, because those are the core objectives. Each question names its objective: the core ones are questions 2, 3, 6 and 7. Answers are in [SOLUTIONS.md](SOLUTIONS.md).

## Completion checklist

Completion is self-declared from evidence, as the track README's [Completion](../README.md#completion) section explains.

- [ ] **Exploit.** Exit **2** is an operational error and never counts.
  - [ ] **Lab 01:** the exploit exits **0** against the vulnerable build, with `Acme Corp — confidential Q3 plan`; and **1** against the hardened build, with `CONTROL HOLDS`.
  - [ ] **Lab 02:** the exploit exits **0** against the vulnerable build, with `believed the forged org_id claim`; and **1** against the hardened build, with `CONTROL HOLDS`.
- [ ] **Defend.**
  - [ ] **Lab 01:** I can name the check that stopped it, the document store bound to one org when it is built, and answer section 5's *why this control, at this layer?*
  - [ ] **Lab 02:** I can name the check that refused it, the verifier with its algorithm fixed in code, refusing the forged token with a 401 before the membership lookup is reached, and answer section 5's *why this control, at this layer?*
- [ ] **Explain.** I scored **at least 80%** on the knowledge check, with every question on the two core objectives correct.
- [ ] **Recognise.** I answered at least one kind (a) challenge, 8.1 or 8.2, in all four parts: boundary, leaf, missing control and evidence.
