# Module guide template

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

This page is for whoever writes a module guide. It fixes the shape every guide has, and the rules for what a guide may say. A learner never needs to read it. For the course itself, start at [the track's README](README.md).

A guide is `learn/mN/README.md`, where `N` is the module (`m0`, `m1`, `m2`, `m3`, `m4a`, `m4b`). The same directory holds `assessment.md`, `SOLUTIONS.md` and any `check_*.py` scripts that grade challenges. A guide changes no product code, and no file outside `learn/`.

Two things this page refers to are **planned, not built yet**: the guide checker (`learn/check.py`, run by `make test-learn`), and the learner commands `make labs`, `make lab N=NN` and `make reset`. Where a rule below says the checker *will* verify something, a guide must follow the rule now, so that the checker passes when it lands.

## The shape

Every guide has the same sections in the same order. The module has a **frame** (sections 1–3, then 8 and 9). Sections **4–7 repeat once per lab**, inside that lab's own heading. The labs come in finding order, followed by any control demo.

````markdown
# MN — <module title>

> <the standing disclaimer: the same text as this page's>

## 1. Objectives [B]
## 2. Prerequisites [B]
## 3. Architecture [B]

## Lab NN — <finding title>
### 4. Guided exploitation [B]
### 5. Defensive implementation [B]
### 6. Regression validation [B]
### 7. Detection exercise [I]

## Lab NN — <finding title>
### 4. Guided exploitation [B]
…

## Control demo — <control ID and title>
### 4. Guided exploitation [B]
### 5. Defensive implementation [B]
### 6. Regression validation [B]
### 7. Detection exercise — not applicable

## 8. Independent challenges [I]
## 9. Knowledge assessment [B]

## Completion checklist
````

The headings are exact, because tools will read them. `make labs` will list a module's labs from its `## Lab NN` headings, where `NN` is the two-digit number of a directory `attacks/NN-*/`, and the checker will verify the shape against this page. Put any other headings under a numbered section, never between them.

Sections 4–7 repeat, so their anchors are not stable (GitHub numbers repeated anchors). To point at a lab, link its `## Lab NN` heading, not one of its sections.

### Path tags

Every numbered heading ends in one tag: the **lowest** path that does that section. The paths are cumulative, so `[B]` means everyone, `[I]` means Intermediate and Advanced, and `[A]` means Advanced only.

| Tag | Path | Sections it marks |
|---|---|---|
| `[B]` | Beginner and up | 1–6, 9, and M0's Guided threat modelling |
| `[I]` | Intermediate and up | 7, and every kind (a) challenge |
| `[A]` | Advanced only | kind (b) and (c) challenges, the capstone, and the Advanced paragraphs below |

A section can contain material for a higher path than its heading. Open that material's paragraph with its tag, such as **`[A]`** *Run `make faults`…*, so that a Beginner knows to skip it.

### Declared N/A

**Never drop a section.** If a section does not apply, keep its heading, write `— not applicable` in place of the tag, and give the reason in one sentence directly under it:

```markdown
### 7. Detection exercise — not applicable

MCP01 is a control with no finding of its own, so there is no attack for a rule to detect.
```

A missing heading and a forgotten section look the same. A declared one can be told apart.

**M0 has no finding**, so it has no lab headings. It declares that once, and puts *Guided threat modelling* where the labs would be:

```markdown
## Labs — not applicable

M0 has no finding: sections 4–7 are replaced by Guided threat modelling, below.

## Guided threat modelling [B]
```

## What each section does

### 1. Objectives

- Each objective is one sentence, starts with something the learner can be seen doing ("name", "run", "trace", "show"), and ends with the outcome it serves in brackets: *(explain)*, *(exploit)*, *(defend)* or *(recognise)*. The track is built around those four outcomes, so each of them has at least one objective.
- Exactly **two** objectives are marked **core**. The bar for the knowledge check is in [The knowledge check](#the-knowledge-check).

### 2. Prerequisites

The module must stand alone. For each concept from an earlier module, give a link to its entry in the [glossary](glossary.md) and one sentence. **Never write "complete MN first".** For setup, link the track README's [What you need today](README.md#what-you-need-today), and do not restate it.

### 3. Architecture

What the learner needs to hold in their head before the first lab: the components involved, the trust boundaries this module covers, and where the control will sit. Cite the module's threat model rather than redrawing it: `threat-models/mN-*.md`, or for M0, the baseline `threat-models/v0-baseline.md`.

**`[A]`** Read the module's threat model in full, with one frame saying what to look for.

### 4. Guided exploitation

In this order:

1. Bring up the vulnerable build with the commands in the track README's [What you need today](README.md#what-you-need-today).
2. What to read first, as framed citations (see [Citing and quoting](#citing-and-quoting)).
3. How to run the exploit. Today that is `python3 attacks/NN-<name>/exploit.py`. When `make lab N=NN` lands, it replaces this.
4. **The evidence.** Quote the vulnerable-mode markers from the finding's `expected.json` (`stdout_contains`), and say they are what prove the result. The exploit must exit **0**. Quote only the markers for this module's variants. If a marker belongs to a later module's variant, such as 03's `least-privilege` lines, which are M3's, do not quote it: frame it as "come back after M3".
5. One prompt for the learner, such as *"what did the agent trust that it should not have?"*

**A control demo has no exploit.** Its section 4 shows what the control protects and where, without an attack. Its section 6 runs the check that asserts the control. For MCP01, that is `make leakscan`.

### 5. Defensive implementation

Open with this sentence, verbatim:

> *You are tracing a control that exists, not writing one.*

Then:

1. Bring up the hardened build with `make harden` (setup is in [What you need today](README.md#what-you-need-today)), and run the same exploit again. It must exit **1**.
2. Quote the hardened-mode markers from `expected.json`, again only those for this module's variants. What they are depends on the lab:
   - **An agent lab** prints the gateway's own record of the run, read from `gateway.jsonl`. Its marker is a denial reason, such as `egress_not_allowlisted`. The learner names the **denying leg**: the policy check that produced that reason, which is the first one to fail.
   - **An API lab** (01, 02) prints the exploit's verdict, `CONTROL HOLDS`. The learner names the check in the API that refused the request.
   - **Some labs also carry a positive-control marker**, such as 08's `ALLOWED, executed`. It shows that the legitimate path still works under the control. Say so, so that the learner does not read it as the attack getting through.
3. Point to the control in the code and to its `defenses/` document, as framed citations.
4. Ask the section's question, verbatim: ***why this control, at this layer?***

End an agent lab's section 5 with this sidebar. Fill in only the lab:

> **`[A]` Patch it yourself (optional).** You can write your own fix in place of the shipped one, but the exploit cannot grade it. Against your patch, expect the exploit to exit **2**, an operational error. It reports "control held" only when the gateway refused the call for the exact reason the shipped control gives, because a block nobody can explain must never read as "control held". `make harden` rebuilds the images, so the build you test contains your patch. To put the shipped build back: `git stash`, then `make reset`.

An API lab uses the same sidebar with its middle replaced. Say what makes that lab's exploit exit 1 against a patch, and end with *"That shows this one input no longer works, not that your fix is correct."* Read the exploit to find out, because the two API exploits differ. Exploit 01 exits 1 whenever its search succeeds and returns no other org's document. Exploit 02 exits 1 only when the forged token is refused with a 401, and any other refusal, such as a 404, makes it exit 2.

Until `make reset` exists, write *"`git stash`, then bring the stack back up from scratch with `make down` and the commands in [What you need today](README.md#what-you-need-today)"*, and switch to the sentence above when it lands.

### 6. Regression validation

What makes this finding a regression test rather than a demo:

- Read the finding's `expected.json` with the learner: one exit code and one list of markers per mode.
- Explain why the markers matter. A bare exit code would let an exploit pass because an endpoint returned 404.
- Run `make attack`, which runs every exploit in both modes and asserts each one, and find this lab's result in its output.

**`[A]`** For an agent lab, run `make faults` against the hardened stack. Cite its `make faults` entry in [`attacks/README.md`](../attacks/README.md#amendment-m2-t7-d2-exploits-that-attack-the-agent) for what it breaks, rather than restating the list. Faults that a later module added run too: frame them as theirs to skip. Ask why a broken control must not look like a working one.

### 7. Detection exercise

1. Run `make detect`, which replays the exploits and measures what each detection rule catches and misses, in both modes.
2. Cite the module's section of [`detections/README.md`](../detections/README.md) for the matrix and its honest result.
3. Ask one question about the gap between the control and the rule, such as *"what does the rule see that the control never looks at?"*

**`[A]`** Where the module has experiments in `experiments/`, cite their README and what they measured. Where the README only points to a `RESULTS.md`, link that file for the results.

### 8. Independent challenges

At least **one kind (a)** challenge, tagged `[I]`, plus at least one of kind (b) or (c), tagged `[A]`. Each challenge has its own subheading, `### 8.K — kind (x): <title> [tag]`, and says what the learner hands in. The kinds and their rules are in [Challenges](#challenges).

M0's kind (a) is "derive the leaves for this other product's stated assumption". M0's section 8 also holds the course's one **capstone**, tagged `[A]`: a threat-model diff for a hypothetical module, written with M0's method. It is best done last, after the other modules.

### 9. Knowledge assessment

Link to `assessment.md` and state its bar, as given in [The knowledge check](#the-knowledge-check). Do not put questions in the guide.

### Completion checklist

Copy the checklist from the track README's [Completion](README.md#completion) section and fill it in for the module's labs: one Exploit and one Defend line per lab, naming its markers and, for an agent lab, its denying leg. A control demo gets one line instead: its check passes, and the learner can answer *why this control, at this layer?*

## Citing and quoting

A guide **owns** only what never moves with the code: its objectives, the order things happen in, its prompts and its questions. Everything else it cites.

**Cite heading anchors, never line ranges.** Link to a heading, such as `../../attacks/03-indirect-injection/README.md#the-control` from a guide in `learn/mN/`. Never use `#L53-L80`, and never write "lines 53–80". Lines move with every edit. Headings rarely do, and when one does, a broken anchor can be found.

**Frame every citation.** Each link gets one sentence saying what to read in it and what to skip:

```markdown
Read [The bug](../../attacks/03-indirect-injection/README.md#the-bug-a-delegation-bug-not-a-prompt-bug)
for why this is a delegation bug. Skip the least-privilege variant: that is M3's lesson, so come back
to it after M3.
```

The existing finding READMEs were written for reviewers, and several carry later modules' variants. **A frame is how a guide keeps a learner out of a spoiler.** When a cited section mixes this module with a later one, name the later part, say which module it belongs to, and tell the learner to come back after that module.

**Quote only what CI asserts.** A guide may quote verbatim only:

- the `stdout_contains` markers in a finding's `expected.json`, which `make attack` asserts in both modes. These include the gateway denial reasons they contain, such as `egress_not_allowlisted`;
- the expectations the replay scripts in `detections/` assert under `make detect`.

Quote each one exactly as it appears, and name the file it comes from in the same sentence. The checker will confirm every quote is still in its file. Anything else, such as a code excerpt, a function name or a field in a log record, is described in the guide's own words and cited by link. Then a change to the code turns CI red or breaks a link, instead of leaving a guide that is quietly wrong.

## Challenges

No challenge plants anything in the product. There are three kinds:

- **(a) Recognise.** A short excerpt, written for the challenge in the shape of a public pattern, of code, a configuration or a design. The learner hands in four parts: the **boundary** crossed, the **threat-tree leaf**, the **missing control**, and the **evidence** that would prove it.
- **(b) Extend the defence.** The learner writes a detection rule or a policy test against data an existing finding already recorded. A stdlib-only `learn/mN/check_<name>.py` grades it, exiting 0 on pass and printing why on fail.
- **(c) Vary the attack.** The learner reaches a bug that is already planted through a different input. They show the same kind of evidence the lab's exploit prints, such as the tenant's document arriving at the attacker's collector.

The edge rules:

- **Excerpts are fenced Markdown only.** Never ship one as a `.go`, `.py` or `SKILL.md` file. A `SKILL.md` anywhere is a hardened zone, and a code file gets picked up by builds, linters and scanners as if it were real.
- **A variant that needs new product code is a new finding.** Put it in `BACKLOG.md`, not in a challenge. The finding cap applies.
- **A variant that gets past the hardened build is a bug.** File it as an issue, and never publish it as a puzzle.

## Solutions

Answers to the knowledge check and to the challenges go in `learn/mN/SOLUTIONS.md`, a separate file, so that the learner chooses when to look. It is an **open zone**, like the rest of `learn/`, and it is deliberately not named `ANSWER-KEY.md`.

- For each question, give the answer and say **why each wrong option is wrong**.
- **Never restate how a bug was planted**: not the commit, not why a real developer would write it, not who wrote it. That is the finding's `ANSWER-KEY.md`. Link to it.
- The citing and quoting rules apply here too. One exception: the model answer to a challenge that asks for code may give that code, if a test runs it through the challenge's `check_*.py`, so that it cannot go stale unseen. Any other procedure is described in words, with framed links.

## The knowledge check

`learn/mN/assessment.md` has **8 to 12 multiple-choice questions**, each with one correct option. Each question names the objective it tests and says whether that objective is core. Each core objective has at least one question. The bar is **at least 80% overall, with every core question correct**.

## Every page

- Every page in `learn/`, including `assessment.md` and `SOLUTIONS.md`, opens with the standing disclaimer, as the blockquote directly under its title, with the same text as the one at the top of this page.
- Use terms as the [glossary](glossary.md) defines them, and avoid its [words to avoid](glossary.md#words-to-avoid).
- A guide links to the glossary for a term the first time it uses it, and does not define the term again.
