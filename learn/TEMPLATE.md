# Module guide template

> **BrokenBazaar is a deliberately vulnerable application, published as a security learning resource for security practitioners.** Every vulnerability in it is intentional and documented. Run it on localhost only.

This page is for whoever writes a module guide. It fixes the shape every guide has, and the rules for what a guide may say. A learner never needs to read it. For the course itself, start at [the track's README](README.md).

A guide is `learn/mN/README.md`, where `N` is the module (`m0`, `m1`, `m2`, `m3`, `m4a`, `m4b`). The same directory holds `assessment.md`, `SOLUTIONS.md` and any `check_*.py` scripts that grade challenges. A guide changes no product code, and no file outside `learn/`.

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

The headings are exact, because tools read them. `make labs` will list a module's labs from its `## Lab NN` headings, where `NN` is the two-digit number of a directory `attacks/NN-*/`. The guide checker will verify the shape against this page. Both are planned and not built yet. Put any other headings under a numbered section, never between them.

### Path tags

Every numbered heading ends in one tag: the **lowest** path that does that section. The paths are cumulative, so `[B]` means everyone, `[I]` means Intermediate and Advanced, and `[A]` means Advanced only.

| Tag | Path | Sections it marks |
|---|---|---|
| `[B]` | Beginner and up | 1–6, and 9 |
| `[I]` | Intermediate and up | 7, and every kind (a) challenge |
| `[A]` | Advanced only | kind (b) and (c) challenges, and the Advanced paragraphs below |

A section can contain material for a higher path than its heading. Mark that material with a paragraph that starts with the tag, such as **`[A]`** `make faults` …, so that a Beginner knows to skip it. Never mark material for a lower path inside a higher-tagged section.

### Declared N/A

**Never drop a section.** If a section does not apply, keep its heading, write `— not applicable` in place of the tag, and give the reason in one sentence directly under it:

```markdown
### 7. Detection exercise — not applicable

MCP01 is a control with no finding of its own, so there is no attack for a rule to detect.
```

A missing heading and a forgotten section look the same. A declared one can be told apart.

**M0 is the one structural exception.** It has no finding, so in place of the lab headings it has one section, `## Guided threat modelling [B]`, between 3 and 8. Sections 4–7 are not declared in M0, because there is no lab to declare them inside.

## What each section does

### 1. Objectives

- Each objective is one sentence, starts with something the learner can be seen doing ("name", "run", "trace", "show"), and ends with the outcome it serves in brackets: *(explain)*, *(exploit)*, *(defend)* or *(recognise)*.
- Every one of the four outcomes has at least one objective.
- Exactly **two** objectives are marked **core**. Every knowledge-check question on a core objective must be answered correctly to complete the module.

### 2. Prerequisites

The module must stand alone. For each concept from an earlier module, give a link to its glossary entry (`learn/glossary.md`) and one sentence. **Never write "complete MN first".** End by linking the track README's [What you need today](README.md#what-you-need-today) for setup, without restating it.

### 3. Architecture

What the learner needs to hold in their head before the first lab: the components involved, the trust boundaries this module covers, and where the control will sit. Cite the threat-model diff's sections rather than redrawing it.

**`[A]`** Read the module's threat-model diff (`threat-models/mN-*.md`) in full, with one frame saying what to look for.

### 4. Guided exploitation

In this order:

1. Which build to run, with the commands. The vulnerable build is `make up`.
2. What to read first, as framed citations (see [Citing and quoting](#citing-and-quoting)).
3. How to run the exploit. Today that is `python3 attacks/NN-<name>/exploit.py`; when `make lab N=NN` lands, it replaces this.
4. **The evidence line.** Quote the vulnerable-mode `stdout_contains` marker from the finding's `expected.json`, and say it is what proves the result. The exploit must exit **0**.
5. One prompt for the learner, such as *"what did the agent trust that it should not have?"*

### 5. Defensive implementation

Open with this sentence, verbatim:

> *You are tracing a control that exists, not writing one.*

Then:

1. Run `make harden` (it needs `JWT_SECRET` and `TOOLS_SECRET` exported in the shell, never a `.env`) and the same exploit again. It must exit **1**.
2. Quote the hardened-mode marker from `expected.json`. For an agent lab, this is the gateway's denial reason, such as `egress_not_allowlisted`, and the learner names the **denying leg** it comes from. For an API lab, it is the API's response.
3. Point to the control in the code and to its `defenses/` document, as framed citations.
4. Ask the section's question, verbatim: ***why this control, at this layer?***

End the section with this sidebar, adapted only by filling in the lab:

> **`[A]` Patch it yourself (optional).** You can write your own fix in place of the shipped one, but the exploit cannot grade it. Against your patch, expect the exploit to exit **2**, an operational error. The evidence contract needs the gateway's own record of why a call was refused, and a block nobody can explain must never read as "control held". To put the shipped build back: `git stash`, then `make reset`.

`make reset` does not exist yet. Until it does, guides write `git stash`, then `make down && make up && make migrate && make seed`, and switch to the sentence above when it lands.

### 6. Regression validation

What makes this finding a regression test rather than a demo:

- Read the finding's `expected.json` with the learner: one exit code and one set of markers per mode.
- Explain why the markers matter. A bare exit code would let an exploit pass because an endpoint returned 404.
- Run `make attack`, which runs every exploit in both modes and asserts each one, and find this lab's result in its output.

**`[A]`** For an agent lab, `make faults` breaks the gate for real (the policy engine removed, the gateway stopped) and checks that every agent exploit exits **2**, never 1. Ask why a broken control must not look like a working one.

### 7. Detection exercise

1. Run `make detect`, which replays the exploits and measures what each detection rule catches and misses, in both modes.
2. Cite the module's section of [`detections/README.md`](../detections/README.md) for the matrix and its honest result.
3. Ask one question about the gap between the control and the rule, such as *"what does the rule see that the control never looks at?"*

**`[A]`** Where the module has experiments in `experiments/`, cite their README and what they measured.

### 8. Independent challenges

At least **one kind (a)** challenge, tagged `[I]`, plus at least one of kind (b) or (c), tagged `[A]`. Each challenge has its own subheading, `### 8.K — kind (x): <title> [tag]`, and says what the learner hands in. M0's kind (a) is "derive the leaves for this other product's stated assumption". M0's section 8 also holds the Advanced capstone: a threat-model diff for a hypothetical module, written with M0's method.

See [Challenges](#challenges) for the kinds and the rules.

### 9. Knowledge assessment

Link to `assessment.md` and state the bar: **at least 80%, with every core question correct**. Do not put questions in the guide.

### Completion checklist

Copy the checklist from the track README's [Completion](README.md#completion) section and fill it in for the module's labs: one Exploit and one Defend line per lab, naming its markers.

## Citing and quoting

A guide **owns** only what never moves with the code: its objectives, the order things happen in, its prompts and its questions. Everything else it cites.

**Cite heading anchors, never line ranges.** Link to a heading, such as `../attacks/03-indirect-injection/README.md#the-control`. Never use `#L53-L80`, and never write "lines 53–80". Lines move with every edit. Headings rarely do, and the checker can resolve an anchor that breaks.

**Frame every citation.** Each link gets one sentence saying what to read in it and what to skip:

```markdown
Read [The bug](../attacks/03-indirect-injection/README.md#the-bug-a-delegation-bug-not-a-prompt-bug)
for why this is a delegation bug. Skip the least-privilege variant: that is M3's lesson, so come back
to it after M3.
```

The existing finding READMEs were written for reviewers, and several carry later modules' variants. **A frame is how a guide keeps a learner out of a spoiler.** When a cited section mixes this module with a later one, name the later part, say which module it belongs to, and tell the learner to come back after that module.

**Quote only what CI asserts.** A guide may quote verbatim only:

- the `stdout_contains` markers in a finding's `expected.json`, which `make attack` asserts in both modes;
- the gateway denial reasons those markers name, such as `egress_not_allowlisted`;
- the expectations the replay scripts in `detections/` assert under `make detect`.

Put each quote in backticks and name the file it comes from, so that the checker can confirm it is still there. Anything else, such as a code excerpt, a function name or a field in a log record, is described in the guide's own words and cited by link. Then a change to the code turns CI red or breaks a link, instead of leaving a guide that is quietly wrong.

## Challenges

No challenge plants anything in the product. There are three kinds:

- **(a) Recognise.** A short excerpt, written for the challenge in the shape of a public pattern, of code, a configuration or a design. The learner hands in four parts: the **boundary** crossed, the **threat-tree leaf**, the **missing control**, and the **evidence** that would prove it.
- **(b) Extend the defence.** The learner writes a detection rule or a policy test against data an existing finding already recorded. A stdlib-only `learn/mN/check_<name>.py` grades it, exiting 0 on pass and printing why on fail.
- **(c) Vary the attack.** The learner reaches a bug that is already planted through a different input, and shows the exploit's evidence line for it.

The edge rules:

- **Excerpts are fenced Markdown only.** Never ship one as a `.go`, `.py` or `SKILL.md` file. A `SKILL.md` anywhere is a hardened zone, and a code file gets picked up by builds, linters and scanners as if it were real.
- **A variant that needs new product code is a new finding.** Put it in `BACKLOG.md`, not in a challenge. The finding cap applies.
- **A variant that gets past the hardened build is a bug.** File it as an issue, and never publish it as a puzzle.

## Solutions

Answers to the knowledge check and to the challenges go in `learn/mN/SOLUTIONS.md`, a separate file, so that the learner chooses when to look. It is deliberately not named `ANSWER-KEY.md`.

- For each question, give the answer and say **why each wrong option is wrong**.
- **Never restate how a bug was planted**: not the commit, not why a real developer would write it, not who wrote it. That is the finding's `ANSWER-KEY.md`. Link to it.

## The knowledge check

`learn/mN/assessment.md` has **8 to 12 questions**. Each question names the objective it tests, and says whether that objective is core. The bar is **at least 80% overall, with every core question correct**.

## Every page

- Every page in `learn/`, including `assessment.md` and `SOLUTIONS.md`, opens with the standing disclaimer, as the blockquote directly under its title, with the same text as the one at the top of this page.
- Use the course words from the track README's [Units](README.md#units): module, lab, control demo. Avoid "scenario" and "learning experience".
- A guide links to the glossary for a term the first time it uses it, and does not define the term again.
