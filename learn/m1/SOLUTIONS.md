# M1 — Solutions

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

These are the answers to [M1's knowledge check](assessment.md) and to the [independent challenges](README.md#8-independent-challenges-i) in section 8 of the guide. They are in a separate file so that you choose when to look. Answer first.

This page explains the answers. It does not say how the bugs were planted: what was planted, in which commit, why a real developer would write it, and by whom. That is in each finding's answer key, [01's](../../attacks/01-cross-tenant-read/ANSWER-KEY.md) and [02's](../../attacks/02-jwt-org-claim/ANSWER-KEY.md).

## Knowledge check

**Answers:** 1 B · 2 B · 3 C · 4 D · 5 A · 6 C · 7 A · 8 B · 9 A · 10 D. The core questions are 2, 3, 6 and 7.

### Question 1 — B

Nothing was forged and nobody was impersonated. An honest request from inside Globex reached a document that belongs to Acme. That breaks the assumption behind B2: a document belongs to exactly one org and can be reached only from inside it. [B2 in the baseline threat model](../../threat-models/v0-baseline.md#b2--tenant--tenant) opens with it.

- **A** is B1's assumption, and it held. Globex's admin really is Globex's admin, logged in with the real password. Lab 02 is where a token says something false.
- **C** is M2's assumption, at B4, about an agent reading untrusted content. There is no agent in this lab.
- **D** is a security requirement, SR-B2-7, not the assumption the attack breaks. The principal in Lab 01 is an ordinary user with an ordinary org binding. The principal without one is the seed: read [M1-N2](../../threat-models/m1-tenancy.md#m1-n2--the-seed-principal-has-no-org-binding-and-does-not-use-the-store) in the threat-model diff.

### Question 2 — B (core)

Nothing about the new code is wrong as search code. It is wrong as tenancy code, and the change that added it gives the reviewer no reason to read it that way: the rule it breaks is kept by a different handler, which is not in the change. Read [The bug is sibling-shaped](../../writeups/01-cross-tenant-read.md#the-bug-is-sibling-shaped) in the writeup, and [M1-N3](../../threat-models/m1-tenancy.md#m1-n3--scope-correctness-is-sibling-path-shaped) in the threat-model diff.

- **A** is wrong because the exploit's search term is an ordinary word. Any term that matches another org's document leaks it.
- **C** is wrong: a reviewer can read SQL perfectly well, and the missing condition is visible to anyone who looks for it. The problem is that nothing in the change prompts anyone to look for it.
- **D** is wrong about where the list's filter is. In the vulnerable build, the list handler filters the rows in the API's own code, after a query that returned every org's documents. Nothing changed in the database, so nothing protected the search.

### Question 3 — C (core)

Adding the org to one query is the same kind of fix as the bug: it makes scope a rule that someone has to remember, once per query, for ever. The next query added beside it has the same chance to forget. The shipped control makes the org part of the store itself, bound once when the store is built, and none of the store's methods takes an org from its caller. A query that leaves the org out cannot be written. Read option A in [§2 Options considered](../../defenses/scope-as-a-property-of-the-handle.md#2-options-considered) of *Scope as a property of the handle*, and [Why the fix is not "remember the predicate"](../../writeups/01-cross-tenant-read.md#why-the-fix-is-not-remember-the-predicate) in the writeup.

- **A** is wrong: performance is not the objection. The control's document lists what it costs in [§3](../../defenses/scope-as-a-property-of-the-handle.md#3-what-it-costs), and the only cost there that touches speed is one small allocation per request, which it calls negligible.
- **B** is wrong because the list already returns only the caller's org, and a scoped search does not change that.
- **D** is wrong on the facts. There is no row-level security: the API connects as one database role, and its own store layer is the only line of defence. Read [D2 — One database role](../../threat-models/m1-tenancy.md#d2--one-database-role) in the threat-model diff.

### Question 4 — D

Documents from other orgs came back, so something leaked. But the exploit was written to prove one specific thing, the planted Acme document reaching Globex, and it will not claim the finding on bytes it did not expect. A stack that leaks the wrong rows is not behaving the way the finding describes, so the run proves neither verdict, and that is exit 2. The check is the last branch of [`attacks/01-cross-tenant-read/exploit.py`](../../attacks/01-cross-tenant-read/exploit.py), just before it prints its verdict.

- **A** is wrong because the exploit requires the planted document, not just any foreign one. A regression test that passed on whatever leaked would also pass if the seed changed underneath it.
- **B** is wrong because foreign documents did come back. Exit 1 means no document from another org came back at all.
- **C** is wrong because there is no "exit 0 with a warning". The exit code is the verdict, and a warning would be exactly the kind of evidence nobody reads.

### Question 5 — A

In the hardened build, the search runs through a store bound to the org the caller was verified to belong to, which here is Globex's own. Every statement that store runs carries that org. The search succeeded and returned Globex's document only, so there was nothing to refuse and nothing was logged. Read [§1](../../defenses/scope-as-a-property-of-the-handle.md#1-what-it-is-in-one-paragraph) of *Scope as a property of the handle*.

- **B** is wrong because the path names Globex's own org. The caller is a member of it, so the membership lookup succeeds. A 404 would also have made the exploit exit 2, not 1.
- **C** is wrong because Globex's token is honest and correctly signed. The verifier accepts it in both builds.
- **D** is wrong because the only filter in the API's own code is on the vulnerable build's list, never on the search, and the hardened build has no such filter at all. Its scoping is in the store's queries.

### Question 6 — C (core)

The forged token is refused by the verifier with a 401 before any handler runs, so the membership lookup never sees it. A green exploit 02 therefore says nothing about the membership lookup. Read [§5 How it is verified, and the half that is not](../../defenses/the-token-is-not-the-authority.md#5-how-it-is-verified-and-the-half-that-is-not) of *The token is not the authority*: in a layered defence, the outer layer hides the inner one from your tests. The only thing in the repo that drives the membership lookup's refusal is the third row of M1's detection replay: an honest token with another org in the path.

- **A** is wrong because the second control never ran. That is the point of the question.
- **B** is wrong because the membership lookup was never reached. If it had refused the token, the answer would have been a 404, and the exploit would have exited 2, not 1.
- **D** is wrong because the token's user id is the attacker's real one, kept real on purpose. That is question 9.

### Question 7 — A (core)

A signature proves that the issuer minted the token. It proves nothing about whether its bearer is still entitled to what it says. A path that believes the org claim keeps honouring the token for the rest of its life, about an hour, whatever has changed since it was issued. Looking up membership on every request is what makes a removal take effect at once. Read the paragraph at the top of *The token is not the authority*, above [§1](../../defenses/the-token-is-not-the-authority.md#1-what-it-is), and the item on token revocation in its [§4 What it does not cover](../../defenses/the-token-is-not-the-authority.md#4-what-it-does-not-cover).

- **B** is wrong: the fixed verifier never reads the algorithm from the token, so `alg: none` gets a 401 like any other bad signature.
- **C** is finding 01, a store that forgot the org. It has nothing to do with tokens, and the store's control kills it whatever the path believes.
- **D** is wrong for the reason in the first paragraph: a checked signature makes a claim *authentic*, not *current* or *authorised*.

### Question 8 — B

If the store finds the document first and checks its org afterwards, the two cases have already parted ways before the check. One found a row and one did not, so the work done, what got cached and how long it took can all differ, whatever status code is sent at the end. Matching on the id and the org in one query makes "not yours" and "no such document" the same empty result, from the same work. Read [M1-N4](../../threat-models/m1-tenancy.md#m1-n4--the-uniform-404-is-a-decision-about-ordering-not-about-status-codes) in the threat-model diff.

- **A** is wrong because speed is not the reason. The threat model asks for the two cases to be indistinguishable, and one query is how.
- **C** is wrong: caching behaviour is not the point, and the hardened build does not return a 403 for another org's document in the first place.
- **D** is the opposite of the truth. The wrong-org lookup leaves **no** line in the log, on purpose. To log it, the API would first have to tell "exists, not yours" from "no such document", which is exactly what the single query avoids. That is also why the detection rule misses finding 01 in hardened mode.

### Question 9 — A

Each document records the user who created it, and the database requires that to be a real user. A made-up user id makes the insert fail at the database with a 500, before the question of which org is ever reached. Keeping the attacker's real id also makes the finding sharper: the org is provably the only forged field. Read [The design detail worth noticing](../../attacks/02-jwt-org-claim/README.md#the-design-detail-worth-noticing) in finding 02's README, and [The database caught what the handler forgot](../../writeups/02-jwt-org-claim.md#the-database-caught-what-the-handler-forgot) in the writeup.

- **B** is wrong: with `alg: none`, the vulnerable verifier checks nothing at all, the user id included.
- **C** is wrong because deleting the document does not depend on the user id. The same forged token deletes it either way.
- **D** is wrong: the hardened build refuses the token at the verifier, because its signature does not verify. It never compares user ids.

### Question 10 — D

The queries really are scoped, but to a customer taken from the request itself, the subdomain, which the user chooses. Nothing checks that the logged-in user belongs to that customer. This is the leaf where the handler trusts the org named in the request without checking membership, B2 2.2 in [B2's tree](../../threat-models/v0-baseline.md#b2--tenant--tenant), and the missing control is SR-B2-2's server-side membership lookup. Scoping a store does not decide who may use it: *Scope as a property of the handle* says so in [§4 What it does not cover](../../defenses/scope-as-a-property-of-the-handle.md#4-what-it-does-not-cover).

- **A** is the trap the question sets. Every query being filtered is necessary, and it is not enough when the value it is filtered by comes from the caller.
- **B** is wrong because nothing is forged. The cookie is the user's own, honestly issued. It is believed for a customer it was never about, because nobody asks.
- **C** is wrong because the user is making their own request in their own browser, so there is no forged cross-site request. A CSRF token would not stop someone reading a page they navigated to themselves.

## Challenge 8.1 — the export button

**Boundary.** B2, tenant ↔ tenant. A user in one account reads invoices belonging to every account.

**Leaf.** B2 2.3: a query path that forgot the scope entirely. Its own wording lists exports. The list filters by the user's account and the export filters only by date, so it is the same sibling shape as finding 01: the rule kept on one path and forgotten on its neighbour.

**Missing control.** SR-B2-1: tenant scope applied in the data layer, so that no code path can reach the invoices table without an account. In this codebase that means the only way to query invoices is something like a manager or repository built for one account, and the bare `Invoice.objects` is not used outside it. Then the export could not have been written without the account, rather than having to remember it.

**Evidence.** Two accounts, each with an invoice whose customer name is a unique string, and an export downloaded by an ordinary user of the second account that contains the first account's string. That is the same evidence as exploit 01's: real leaked bytes, not a status code.

**Why the review and the tests passed.** The tests check what the change was about, its columns and its date filter, and the reviewer read it as export code. Neither was looking at tenancy, because nothing in the change pointed there. A test that only ever creates one account cannot fail on this bug. Beyond the structural control, a cheap guard is a check in CI that fails on any query of a tenant-scoped table outside the scoped data layer: option D in [§2 of *Scope as a property of the handle*](../../defenses/scope-as-a-property-of-the-handle.md#2-options-considered) proposes exactly that.

## Challenge 8.2 — the shared token check

There are two problems, and they are finding 02's two halves.

**Problem 1: the token chooses its own algorithm.**

- **Boundary.** B1, internet → API, and through it B2: a forged token is accepted as any tenant.
- **Leaf.** B1 1.2, token forgery through weak verification, which is B2 1.1 when the forged field is the tenant: [B2's tree](../../threat-models/v0-baseline.md#b2--tenant--tenant) names key confusion there. The helper reads the algorithm from the token's own header and passes it to the decoder. A forger writes `HS256` in the header and signs the token with HMAC, using the public key as the secret. The decoder then checks an HMAC with the public key, which matches. The public key is published, so anyone can forge a token with any `tenant_id`.
- **Missing control.** SR-B2-3: the algorithm is fixed in code to the one the issuer uses, here RS256, and the header is never read to decide how to verify. A list of allowed algorithms read from the header is the weaker version: read option B in [§2 of *The token is not the authority*](../../defenses/the-token-is-not-the-authority.md#2-options-considered).
- **Evidence.** A token with `HS256` in its header, signed with the public key's bytes and carrying another tenant's id, accepted by any service, which returns that tenant's report.

**Problem 2: the tenant comes from the token, and nothing checks it.**

- **Boundary.** B2.
- **Leaf.** B2 1.3: the acting org is resolved from the token rather than from the request and the server's own records. The baseline words it for a user who belongs to two orgs, whose token, not the request, decides which one they act in. Here the token is the only source there is. With problem 1 open, that means whatever a forger writes. With problem 1 fixed, it still means a claim that can go stale: a user removed from a tenant keeps their token, and it keeps naming that tenant until it expires. That is the revocation gap in [§4 of *The token is not the authority*](../../defenses/the-token-is-not-the-authority.md#4-what-it-does-not-cover).
- **Missing control.** SR-B2-2: decide the tenant with a server-side lookup of the user's current membership, never from a claim.
- **Evidence.** A user removed from tenant A who, with a token issued before the removal, still gets tenant A's report.

**Why the scoped report query does not help.** It is scoped to whatever tenant it is given, and here it is given an attacker's choice. A scoped store makes a decision impossible to get around *after* it is made. It does not make the decision. Read [§4 of *Scope as a property of the handle*](../../defenses/scope-as-a-property-of-the-handle.md#4-what-it-does-not-cover).

## Challenge 8.3 — one document, by its id

**A model answer, in words.** Log in as Acme's admin with the seeded password, list Acme's documents, and note the id of the confidential plan. Log in as Globex's admin. Ask for that id through the route that fetches one document, with Globex's own org in the path.

- **Vulnerable:** 200, and the whole Acme document comes back, carrying `Acme Corp — confidential Q3 plan`, the marker from `attacks/01-cross-tenant-read/expected.json`. The vulnerable store's lookup by id matches on the id alone, with no org condition: compare it with the hardened store's in [`app/store/document_naive.go`](../../app/store/document_naive.go) and [`app/store/document_org.go`](../../app/store/document_org.go).
- **Hardened:** 404.

**The three requests against the hardened build** all get the same 404, with the same body. From outside, "not yours" and "no such document" cannot be told apart.

**The log.** Only the request with **Acme's** org in the path leaves a refusal line. There, the membership lookup fails, because Globex's admin is not a member of Acme, and that is a refusal the API can see and record. With **Globex's** org in the path, the caller is a member, the store is bound to Globex, and the lookup finds nothing. At that point the API itself cannot tell "exists in another org" from "no such document": the one query that matches on both the id and the org returns the same empty result for both. Logging a refusal would need a second query to separate the two cases, and separating them is what the uniform 404 exists to prevent. Read [M1-N4](../../threat-models/m1-tenancy.md#m1-n4--the-uniform-404-is-a-decision-about-ordering-not-about-status-codes). This is also why M1's detection rule misses finding 01 in hardened mode.

**Why it is not a finding.** The same control kills it: the store bound to one org scopes the lookup by id exactly as it scopes the search. The repo spends one finding per control, not one per leaf, so leaf B2 2.1 is recorded in the threat model as reachable rather than given a number of its own.

## Challenge 8.4 — finding 02's token, properly signed

**A model answer, in words.** The vulnerable API's startup log line names the fallback secret and says why it is dangerous. Build exploit 02's claims unchanged: your real user id, Acme's org, your real role, the issuer, and an expiry an hour ahead. Send the create with a title and a body only, and no org. Set the header's algorithm to `HS256`. The signing input is the base64url of the header, a dot, and the base64url of the claims, both without padding. The signature is the HMAC-SHA256 of that input with the secret, base64url-encoded without padding. Create a document in Acme with the token, then delete it with the same token.

- **Vulnerable:** 201, and the document comes back with Acme's org in it. The delete gets a 204.
- **Hardened:** 401. The hardened build signs with the secret you gave on its command line, so your signature does not verify, and it has no fallback to use instead: it refuses to start without a secret.

**Which half you went around, and which you needed.** You did not use the verifier's first defect, letting the token choose `none`, at all: the vulnerable verifier checked your signature properly, and it verified. What you used instead is the committed key, leaf B1 1.2 and [M1-N1](../../threat-models/m1-tenancy.md#m1-n1--the-signing-secret-has-a-development-default-and-the-default-is-in-the-image). You still needed the second half, the path that believes the token's org: with no org in the body, the token's claim is the only thing that put the document in Acme. A properly signed token is still only as true as its claims. Had you kept the org in the body as exploit 02 does, the claim would never have been read, and an honest token would have done the same. That is [issue #48](https://github.com/ddbatista/brokenbazaar/issues/48).

**If the hardened build's real secret leaked.** The verifier would accept any token the attacker made. The membership lookup would still refuse a token whose user is not a member of the org in the path, so an attacker who kept their own user id would get Acme's 404. That is all it can do: with the secret, an attacker can also write an Acme member's user id, and then nothing in M1 stands. That is why the hardened build refuses to start without a secret from its environment, and why a secret must never be committed. The only part of `make detect` that drives the membership lookup's refusal is the third row of M1's replay, the honest token with another org in its path: [§5 of *The token is not the authority*](../../defenses/the-token-is-not-the-authority.md#5-how-it-is-verified-and-the-half-that-is-not) says so.

**Why the announcement matters.** The key is just as weak either way. What the log line changes is who finds out. An operator who meant to set the secret and mistyped its name would otherwise run a stack signed with a key anyone can read, with nothing to tell them. A default with a security effect must be loud or absent, never quiet. That is SR-M1-1 in M1-N1, and it holds in both builds: the vulnerable build keeps the weak key, but not the silence.
