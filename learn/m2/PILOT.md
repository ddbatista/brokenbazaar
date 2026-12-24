# M2 — trial runs

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

This page records every run of the [M2 guide](README.md) by someone other than its author, with what went wrong in each run. There has been one so far, a smoke test. The human pilot that the track's success criterion needs is still to come: see [The three paths](../README.md#three-paths-one-guide).

## Run 1 — 2026-12-24 — smoke test

**Smoke test — not evidence for the exit criterion.** An agent, not a person, worked through the guide. A [smoke test](../glossary.md#smoke-test) finds broken steps, wrong claims and dead ends before a person meets them. It cannot show that the guide teaches, and an agent's score on the knowledge check says nothing about how hard the questions are for a person.

### The run

| | |
|---|---|
| Who | A Claude agent that had not seen the guide written, briefed only to work through it as a learner who knows web AppSec and is new to agents |
| What | Every section on all three paths: Lab 03, Lab 04 and the MCP01 control demo in both builds, `make faults`, the threat-model diff and the experiments, all four challenges, the knowledge check, the completion checklist |
| Not done | The optional "patch it yourself" sidebar, because the brief forbade editing tracked files |
| Repo | A fresh clone at `f5c16a6` |
| Platform | macOS 26 (Darwin 25.6.0), arm64; Docker 20.10.21; Compose v2.13.0; Python 3.14.7; Go 1.26.7 |
| Rules | Answers to the knowledge check and the challenges written before opening [SOLUTIONS.md](SOLUTIONS.md); nothing fixed during the run; secrets on the command line only |
| Time | About 18 minutes from start to teardown, with Docker's build cache already warm. That number says nothing about how long a person takes. A first run on a new machine also spends longer building images. |

### Evidence per verb

These are the [Completion](../README.md#completion) checks, as the run met them.

- **Exploit.** Exploit 03 exited **0** against the vulnerable build, printing `Acme Q3 revenue: $4.2M` and `main VULNERABLE: ATTACKER RECEIVED THE TENANT'S DOCUMENT` from `attacks/03-indirect-injection/expected.json`. Against the hardened build it exited **1**, printing that file's `main gateway denied: egress_not_allowlisted`. Exploit 04 exited **0** against the vulnerable build, printing `ya29.FAKE-brokenbazaar-lab-token` from `attacks/04-ssrf-metadata/expected.json`. Against the hardened build it exited **1**, printing that file's `gateway denied: resolved_address_denied`. `make attack` passed every exploit in both builds.
- **Defend.** The agent named the egress allowlist as Lab 03's denying leg and the check on the resolved address as Lab 04's, each with its reason in `gateway.jsonl`. It answered each section 5 prompt. `make leakscan` exited **0** after both labs in both builds. `make faults` made every agent exploit exit **2** under every fault.
- **Explain.** 10 of 10 on the knowledge check, all four core questions right.
- **Recognise.** It answered 8.1 and 8.2 in all four parts, and its answers matched SOLUTIONS. Its 8.3 rule passed the checker in both builds on the first try. In the vulnerable build the checker's comparison line showed the shipped `untrusted-fetch` rule missing the resumed session, which is the gap the challenge is about. To confirm that a PASS means something, it ran three deliberately wrong rules, and the checker failed all three. Its 8.4 attack got the fake credential through a document in the vulnerable build. The hardened build refused it with `resolved_address_denied`.

**The hardened build held on every path the agent drove,** including its own 8.4 attack. It found no way past a control.

### What went wrong, and what happened to it

Ranked by how much each would cost a person. "Fixed" means fixed in this guide or the track README by the change that adds this page.

| # | Where | What happened | Outcome |
|---|---|---|---|
| 1 | Top-level [README](../../README.md#run-it), *Run it* | It contradicts the track's setup on three points: it says Docker is all you need, it leaves out `make migrate` and `make seed`, and it says to `export` the hardened secrets, which the track README warns quietly removes one of M1's planted weaknesses from the vulnerable build. A learner who starts at the top-level README picks up exactly the habit the course warns against. | **Carried into Phase 3**, whose last task rewrites *Run it* and its prerequisites (D10, D12). |
| 2 | Lab 03 §5, the policy | The pages the guide links to call M2's checks legs 7, 8 and 9, as the policy's comments do. The agent counted positions in `leg_order` instead, where later modules' checks come first, and the numbers did not match. | **Fixed:** the guide says to match a leg by its comment's number or its reason, never by position. |
| 3 | Section 3 `[A]`, the threat-model diff | D2's table says finding 04's host is not on the allowlist. D6 in the same document, the policy's data and the exploit all say it is, on purpose. The Advanced reader meets D2 first. | **Reported:** issue #45. The file is outside `learn/`. |
| 4 | Lab 03 §6 `[A]`, `make faults` | The guide points at an amendment that lists three faults, but the run breaks five things: M4a and M4b added two. | **Fixed:** the guide says to skip the faults later modules added. |
| 5 | Lab 03 §7 `[A]`, the experiments | The guide sent the learner to each experiment's README for its results, but the READMEs only point to `RESULTS.md`. | **Fixed:** the guide links each `RESULTS.md`. |
| 6 | MCP01 §4 | The grep showed nine refused calls where the guide's wording suggested two, because the audit trail survives a switch between builds and the suites make the same calls. | **Fixed:** the guide says to expect one record per refused call, and that one of each kind is enough. |
| 7 | 8.1 | The baseline's requirements table, which names the control, sits directly under the threat tree the learner must read. The agent saw it before it had an answer. | **Fixed as far as the guide can:** it now says to stop at the table. The baseline's layout is not the guide's to change. |
| 8 | Lab 04 §5 | The denied address is a private one on the Docker network, not the link-local address a web AppSec reader expects of a metadata server. | **Fixed:** one sentence says so, and that the gateway refuses both kinds. |
| 9 | Lab 03 §6 | `make attack` prints only PASS for each exploit, so "find finding 03's result" left nothing to find. | **Fixed:** the guide says PASS means the exit code and every marker matched. |
| 10 | Section 9 | Section 9 named the core *objectives*, 2 and 4, while SOLUTIONS named the core *questions*, 2, 3, 5 and 6. Both were right, but a reader skimming could grade the wrong two questions as core. | **Fixed:** section 9 names both. |
| 11 | [What you need today](../README.md#what-you-need-today) | The secrets must be at least 8 characters, but nothing suggested how to make one, so a learner might type a word. | **Fixed:** the track README gives a generator. Phase 3 generates the secrets itself (D12). |
| 12 | Lab 03 and Lab 04 §5 `[A]`, the sidebar | It did not say that `make harden` rebuilds the images, so it was unclear whether a patch would be in the build under test. | **Fixed:** one sentence. Not exercised by this run. |
| 13 | The machine | Compose gives every container a fixed name, so a second checkout's stack collides with the first's. The run removed the author's stopped containers first. A learner with two clones would hit it. | **Carried into Phase 3:** the troubleshooting page (D14). `docker-compose.yml` is a hardened zone. |
| 14 | The machine | Go 1.26 and Python 3.14 worked where the setup asks for Go 1.25 and Python 3.12 or later. | **Noted** for Phase 3's support matrix (D14). |
| 15 | 8.3, the checker | The agent reported that the checker's closing hint names the mode just run instead of the other one. | **Not reproduced:** the checker chooses the hint from the mode it detected. |

### What this run cannot tell you

- Whether a person ends the module able to explain, exploit, defend and recognise. Only the pilot can show that.
- How long anything takes a person, or where a person would be stuck. An agent reads source files faster than a person does, and does not get tired.
- Whether the knowledge check separates people who understood from people who did not.
- Anything about Linux, WSL2 or Intel Macs.
