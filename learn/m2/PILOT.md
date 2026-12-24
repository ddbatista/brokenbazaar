# M2 — trial runs

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

This page records every run of the [M2 guide](README.md) by someone other than its author, with what went wrong in each run. There has been one so far, a smoke test. The human [pilot](../glossary.md#pilot) that the track's success criterion needs is still to come: see [The three paths](../README.md#three-paths-one-guide).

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
| Time | About 17 minutes from start to teardown, with Docker's build cache already warm. That number says nothing about how long a person takes. A first run on a new machine also spends longer building images. |

### Evidence per verb

These are the [Completion](../README.md#completion) checks, as the run met them.

- **Exploit.** Exploit 03 exited **0** against the vulnerable build, printing `Acme Q3 revenue: $4.2M` and `main VULNERABLE: ATTACKER RECEIVED THE TENANT'S DOCUMENT` from `attacks/03-indirect-injection/expected.json`. Against the hardened build it exited **1**, printing that file's `main gateway denied: egress_not_allowlisted`. Exploit 04 exited **0** against the vulnerable build, printing `ya29.FAKE-brokenbazaar-lab-token` from `attacks/04-ssrf-metadata/expected.json`. Against the hardened build it exited **1**, printing that file's `gateway denied: resolved_address_denied`. `make attack` passed every exploit in both builds.
- **Defend.** The agent named the egress allowlist as Lab 03's denying leg and the check on the resolved address as Lab 04's, each with its reason in `gateway.jsonl`. It answered each section 5 prompt. `make leakscan`, run once against the hardened build after both labs had run in both builds, exited **0**. `make faults` made every exploit each fault targets exit **2**.
- **Explain.** 10 of 10 on the knowledge check, all four core questions right.
- **Recognise.** It answered 8.1 and 8.2 in all four parts, and its answers matched SOLUTIONS. Its 8.1 answer comes with a caveat: it had picked the leaf, but saw the requirements table that names the control before writing its control answer (row 7 below). Its 8.3 rule passed the checker in both builds on the first try. In the vulnerable build the checker's comparison line showed the shipped `untrusted-fetch` rule, named in `detections/agent_rules.py` and asserted by `detections/replay_agent.py`, missing the resumed session, which is the gap the challenge is about. To confirm that a PASS means something, it ran three deliberately wrong rules, and the checker failed all three. Its 8.4 attack got the fake credential through a document in the vulnerable build. The hardened build refused it with the same reason as `gateway denied: resolved_address_denied`, the hardened marker in `attacks/04-ssrf-metadata/expected.json`.

**The hardened build held on every path the agent drove,** including its own 8.4 attack. It found no way past a control.

### What went wrong, and what happened to it

Ranked by the author, by how much each would cost a person; the agent's own ranking differed slightly. "Fixed" means fixed in this guide, the track README or the template by the change that adds this page. Where the agent's log estimated the time a point cost it, the estimate is given. Its estimates add up to more than the run's whole length, so read them only as which points cost more than others.

| # | Where | What happened | Outcome |
|---|---|---|---|
| 1 | Top-level [README](../../README.md#run-it), *Run it* | It contradicts the track's setup on three points: it says Docker is all you need, it leaves out `make migrate` and `make seed`, and it says to `export` the hardened secrets, which the track README warns quietly removes one of M1's planted weaknesses from the vulnerable build. A learner who starts at the top-level README picks up exactly the habit the course warns against. | **The `export` line: fixed** separately, in PR #47, because it teaches a habit that erases a planted weakness. **The rest: carried into Phase 3**, whose last task rewrites *Run it* and its prerequisites, after the tasks that run the setup in containers and generate the secrets. |
| 2 | Lab 03 §5, the policy | The pages the guide links to call M2's checks legs 7, 8 and 9, as the policy's comments do. The agent counted positions in the policy's list of legs instead, where later modules' checks come first, and the numbers did not match (about 5 minutes). | **Fixed:** the guide says to match a leg by its comment's number or its reason, never by position. |
| 3 | Section 3 `[A]`, the threat-model diff | D2's table says finding 04's host is not on the allowlist. D6 in the same document, the policy's data and the exploit all say it is, on purpose. The Advanced reader meets D2 first. | **Reported:** issue #45. The file is outside `learn/`. |
| 4 | Lab 03 §6 `[A]`, `make faults` | The guide points at an amendment that lists three faults, but the run breaks five things: M4a and M4b added two. | **Fixed:** the guide says to skip the faults later modules added. |
| 5 | Lab 03 §7 `[A]`, the experiments | The guide sent the learner to each experiment's README for its results, but the READMEs only point to `RESULTS.md` (about 2 minutes). | **Fixed:** the guide links each `RESULTS.md`. |
| 6 | MCP01 §4 | The grep showed nine refused calls where the guide's wording suggested two, because the audit trail survives a switch between builds and the suites make the same calls. | **Fixed:** the guide says to expect one record per refused call, and that one of each kind is enough. |
| 7 | 8.1 | The baseline's requirements table, which names the control, sits directly under the threat tree the learner must read. The agent saw it before it had an answer. | **Fixed as far as the guide can:** it now says to stop at the table. The baseline's layout is not the guide's to change. |
| 8 | Lab 04 §5 | The denied address is a private one on the Docker network, not the link-local address a web AppSec reader expects of a metadata server. | **Fixed:** one sentence says so, and that the gateway refuses both kinds. |
| 9 | Lab 03 §6 | `make attack` prints only PASS for each exploit, so "find finding 03's result" left nothing to find. | **Fixed:** the guide says PASS means the exit code and every marker matched. |
| 10 | Section 9 | Section 9 named the core *objectives*, 2 and 4, while SOLUTIONS named the core *questions*, 2, 3, 5 and 6. Both were right, but a reader skimming could grade the wrong two questions as core. | **Fixed:** section 9 names both. |
| 11 | [What you need today](../README.md#what-you-need-today) | The secrets must be at least 8 characters, but nothing suggested how to make one, so a learner might type a word. | **Fixed:** the track README gives a generator. A Phase 3 task makes the stack generate them itself. |
| 12 | Lab 03 and Lab 04 §5 `[A]`, the sidebar | It did not say that `make harden` rebuilds the images, so it was unclear whether a patch would be in the build under test. | **Fixed:** one sentence. Not exercised by this run. |
| 13 | The machine | Compose gives every container a fixed name, so a second checkout's stack collides with the first's. The agent did not hit it, because the author removed the stopped containers of their own checkout before the run. A learner with two clones would. | **Carried into Phase 3:** the troubleshooting page. `docker-compose.yml` is a hardened zone. |
| 14 | The machine | Go 1.26 and Python 3.14 worked where the setup asks for Go 1.25 and Python 3.12 or later. | **Noted** for Phase 3's support matrix, which records the platforms and versions verified. |
| 15 | 8.3, the checker | The agent reported that the checker's closing hint names the mode just run instead of the other one. | **Not reproduced:** the checker chooses the hint from the mode it detected. |
| 16 | Section 3 `[A]`, the threat-model diff | The diff is long and dense with requirement, decision and leaf codes (about 10 minutes). The guide's three pointers, to D1, D5 and D6, and §4, were what made it manageable. | **Noted:** no change. The diff is a record, not a lesson, and the pointers are the guide's answer to its density. |
| 17 | Lab 03 §6, `make attack` | The suite prints about 460 lines, most of them Docker build output, around the few lines the learner needs. | **Carried into Phase 3**, which adds a command that runs one exploit and says what its exit code means. |
| 18 | The track README | Its "checker in this directory (not yet written)" could be confused with `check_read_then_fetch.py`, which is already in `m2/`. | **Fixed:** it now says a checker for the whole track. |

### What this run cannot tell you

- Whether a person ends the module able to explain, exploit, defend and recognise. Only the pilot can show that.
- How long anything takes a person, or where a person would be stuck. An agent reads source files faster than a person does, and does not get tired.
- Whether the knowledge check separates people who understood from people who did not.
- Anything about Linux, WSL2 or Intel Macs.
