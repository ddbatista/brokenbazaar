# M1 — Knowledge check

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

This is the [knowledge check](../glossary.md#knowledge-check) for [M1's guide](README.md). It has 10 multiple-choice questions, and each has exactly one correct option. Each question names the objective from the guide's [section 1](README.md#1-objectives-b) that it tests, and says whether that objective is core.

**The bar:** at least **8 of 10** correct, and **all four core questions** correct. The core questions are the ones on objectives 2 and 5, the module's two [core objectives](../glossary.md#core-objective). Three wrong answers fail the check, and so does one wrong core question.

Write your answers down before you open [SOLUTIONS.md](SOLUTIONS.md). It gives each answer, and says why each wrong option is wrong.

Objective 7, reading the detect-vs-miss matrix, has no question here. It belongs to section 7, which is for the Intermediate path, and this check is for every path. Section 7's own questions cover it.

---

### Question 1 · objective 1 · not core

In Lab 01, Globex's admin logs in with their own password, searches Globex's own documents, and gets Acme's confidential document back. Which assumption did the attack break?

- **A.** Whoever presents a token is who the token says.
- **B.** A document belongs to exactly one org and can be reached only from inside it.
- **C.** Content a program reads is data, never instructions.
- **D.** Every principal in the system, including the seed, carries an org binding.

### Question 2 · objective 2 · core

The search that leaks in Lab 01 was added beside a list of documents that already returned only the caller's org. Why would a careful review of the change that added the search most likely approve it?

- **A.** The leak only appears with a search term the reviewer would not think to try.
- **B.** The search is correct as search code. The rule it breaks lives in another handler, and nothing in the change points the reviewer at it.
- **C.** Code reviews do not cover SQL.
- **D.** The list's filter made the database return only the caller's rows for every query, so the search looked scoped.

### Question 3 · objective 2 · core

A teammate proposes fixing finding 01 by adding the org to the search's query, and reviewing every new query more carefully from now on. Why is that not the control M1 ships?

- **A.** It would make the search slower.
- **B.** It would break the list of documents, which filters by org already.
- **C.** It fixes this one query and keeps scope a rule that someone has to remember at every query. The shipped control binds the org into the store when it is built, so no query can be written without it.
- **D.** The database already enforces tenancy with row-level security, so a predicate in the query would be redundant.

### Question 4 · objective 3 · not core

You run exploit 01 against the vulnerable build. The search returns documents from two other orgs, but neither of them is the planted Acme document whose title the exploit looks for. What does the exploit report?

- **A.** Exit 0: any document from another org proves the vulnerability.
- **B.** Exit 1: the planted document was not returned, so the control held.
- **C.** Exit 0, with a warning that the planted document was missing.
- **D.** Exit 2: it will not claim the finding on bytes it did not expect, so the run proves neither verdict.

### Question 5 · objective 4 · not core

Exploit 01 exits 1 against the hardened build and prints `CONTROL HOLDS`, the marker from `attacks/01-cross-tenant-read/expected.json`. What stopped the leak?

- **A.** The search ran through a document store bound to Globex's org when it was built, so every query it runs carries that org. The search succeeded, with Globex's document only.
- **B.** The API looked up the caller's membership, found they were not in Acme, and returned 404.
- **C.** The verifier rejected Globex's token with a 401.
- **D.** The search handler filtered the results down to the caller's org after the query ran.

### Question 6 · objective 5 · core

Exploit 02 exits 1 against the hardened build. The hardened build has two controls for this finding: a verifier with its algorithm fixed in code, and a membership lookup that decides the acting org from the path. What did this run show about them?

- **A.** Both controls refused the forged token, one after the other.
- **B.** The membership lookup refused it, because the attacker is not a member of Acme.
- **C.** The verifier refused it with a 401, so the request never reached the membership lookup. This run shows nothing about the membership lookup.
- **D.** The database refused it, because the token's user id does not exist.

### Question 7 · objective 5 · core

Suppose the hardened verifier shipped, but the request path still took the acting org from the token's org claim instead of looking up membership. Which attack would still work?

- **A.** A user removed from Acme keeps acting inside Acme until their token expires, because the token they were issued before the removal still names Acme and nothing checks it against current membership.
- **B.** An `alg: none` token with Acme's org in it.
- **C.** An honest search from Globex that returns Acme's documents.
- **D.** None: once signatures are checked, every claim in a token is true.

### Question 8 · objective 6 · not core

In the hardened build, a Globex user who asks for an Acme document by its id gets exactly the same 404, with the same body, as for an id that does not exist. Why does the hardened store look the document up with one query that matches on both the id and the org, rather than finding the document first and then checking its org?

- **A.** One query is faster than two.
- **B.** Finding the document first means the two cases have already done different work before the check, so cost and timing can tell "exists, not yours" from "no such document", whatever the status code says.
- **C.** A 404 is cached by browsers, and a 403 is not.
- **D.** So that the refusal shows up in the API's log for the detection rule.

### Question 9 · objective 3 · not core

The forged token in exploit 02 keeps the attacker's real user id, and swaps only the org. Why?

- **A.** A made-up user id fails at the database, because each document records who created it and that must be a real user. Keeping it real makes the org the only forged field.
- **B.** Because the verifier checks the user id against the signature.
- **C.** So that the attacker can delete the document afterwards.
- **D.** Because the hardened build refuses any token whose user id has changed.

### Question 10 · objective 8 · not core

A SaaS product gives each customer its own subdomain, such as `acme.example.app`, and the session cookie is shared across `.example.app`. A middleware reads the subdomain, looks up that customer, and attaches it to the request. Every query in the reports module is filtered by the customer attached to the request. A user who belongs only to Globex opens `acme.example.app/reports`. Which answer names the boundary, the leaf, the missing control and the evidence correctly?

- **A.** No vulnerability: every reports query is filtered by customer.
- **B.** Token forgery at B1. The missing control is signing the session cookie. The evidence would be a cookie with a changed customer id that the server accepts.
- **C.** A cross-site request forgery. The missing control is a CSRF token on the reports page. The evidence would be a report generated by a forged form post.
- **D.** [Cross-tenant access](../glossary.md#cross-tenant-access) at B2, the leaf where the requested org is trusted without a membership check. The queries are scoped, but to a customer taken from the request. The missing control is a server-side lookup of the user's membership in the requested customer, before any query is scoped to it. The evidence would be Acme's report rows returned to a Globex user.
