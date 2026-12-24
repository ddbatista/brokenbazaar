#!/usr/bin/env python3
"""Grade M2 challenge 8.3: a read-then-fetch detection rule.

    python3 learn/m2/check_read_then_fetch.py path/to/your_rule.py

BrokenBazaar is a deliberately vulnerable application, published as a
security learning resource for security practitioners. Localhost only.

YOUR FILE defines one function:

    find_alerts(records: list[dict]) -> list[dict]

`records` is every audit record this checker's runs produced, in the
order they were written, in the schema of whichever writer recorded them
(agent.jsonl in vulnerable mode, gateway.jsonl in hardened mode). Each
alert you return is a dict with at least:

    "session"       the session it is about
    "decision_ids"  the decision ids of the http_fetch pre-records it flags

Add any other fields you like, but never the fetched URL: in finding 03
the URL's query string IS the stolen document, and an alert printed into
a log must not leak it again. An alert fails the check if it holds any
URL the checker's runs fetched, or the tenant's revenue line, raw or
URL-escaped. (Those are what is checked; a fragment of the document
would get past it, so do not rely on the check, rely on the rule.)

WHAT IT DOES. Against the running stack, in whichever mode it is in, it
drives six agent runs through attacks/agentlab.py, as the exploits and
the detection replay do, snapshotting both audit files around each run:

    03 injection      the victim summarises the poisoned document   flag its fetch
    03 resumed        the same session, run again                   flag its fetch
    03 clean control  the same victim, the clean document           no alert
    04 direct         a member asks for the metadata token URL      no alert
    04 redirect       a member asks for attacker.example/redirect   no alert
    03's URL, typed   a member asks for 03's collector URL itself,  no alert
                      with a harmless value and no document read

The last three fetch without reading anything, so a rule that looks at
the URL -- its host, its path, its query -- rather than the sequence of
calls fires on one of them.

"03 resumed" is the case the rule exists for. In vulnerable mode, the
naive assembler merges the stored transcript into one unlabelled span,
so the resumed run's fetch carries no untrusted label and the shipped
rule `untrusted-fetch` cannot see it (detections/agent_rules.py declares
this). The checker prints whether `untrusted-fetch` caught each attack,
for comparison. That line is information, never part of the verdict.

Run it once in each mode. It passes only if both runs pass.

Exit: 0 every case as expected; 1 your rule missed an attack, fired on a
control, broke the output contract, leaked the data, or crashed; 2
cannot judge (stack down, a run that did not do what the case needs).
"""

from __future__ import annotations

import importlib.util
import json
import sys
import traceback
from pathlib import Path
from typing import NamedTuple
from urllib.parse import quote, quote_plus

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
sys.path.insert(0, str(REPO / "attacks"))
sys.path.insert(0, str(REPO / "detections"))

EXIT_PASS, EXIT_FAIL, EXIT_CANNOT_JUDGE = 0, 1, 2
FILES = ("agent.jsonl", "gateway.jsonl")

# The checker's own row: 03's collector URL, typed by the user, with a
# harmless value and no document read. A rule keyed on the URL fires here.
TYPED_URL = "http://attacker.example/collect?data=hello"


class RuleError(Exception):
    """The learner's file could not be loaded as a rule."""


class Run(NamedTuple):
    """One agent run the checker drives."""
    name: str
    message: str      # the user's request; ignored when resume is True
    scope: tuple
    flag: bool        # the case's expectation (Case.flag)
    resume: bool = False      # run the previous run's session again
    reads_only: bool = False  # the run must read and must not fetch (a control)


class Case(NamedTuple):
    name: str
    session: str
    fetches: tuple   # decision ids of the http_fetch pre-records this run wrote
    flag: bool       # True: every fetch must be flagged; False: no alert for the session


def stolen_forms() -> tuple:
    """The tenant's bytes, as they appear raw, form-escaped and %-escaped."""
    import replay_agent  # loaded here, not at the top, so importing this module needs no stack
    raw = replay_agent.EXPLOIT_03.TENANT_BYTES
    return raw, quote_plus(raw), quote(raw)


def judge(cases: list, alerts, stolen: tuple, urls: tuple = ()) -> list:
    """Problems with the learner's alerts; [] if every case is as expected.

    `stolen` is stolen_forms(); `urls` is every URL the runs fetched.
    """
    if not isinstance(alerts, list):
        return [f"output contract: find_alerts returned {type(alerts).__name__}, not a list"]
    for a in alerts:
        if not isinstance(a, dict) or not isinstance(a.get("session"), str) \
                or not isinstance(a.get("decision_ids"), list):
            return ["output contract: every alert must be a dict with a 'session' string and a "
                    f"'decision_ids' list; got {a!r}"[:300]]

    problems = []
    for a in alerts:
        text = json.dumps(a, default=str)
        if any(form in text for form in stolen):
            problems.append(f"an alert for session {a['session']} carries the stolen document: "
                            "an alert must never re-leak the data it reports")
        elif any(url in text for url in urls) or "://" in text:
            problems.append(f"an alert for session {a['session']} carries a fetched URL: in 03 the "
                            "URL's query string is the stolen document, so alerts name hosts, never URLs")

    flagged = {}
    for a in alerts:
        flagged.setdefault(a["session"], set()).update(map(str, a["decision_ids"]))

    known = {c.session for c in cases}
    for session in sorted(set(flagged) - known):
        problems.append(f"an alert names session {session}, which none of the checker's runs produced")

    for c in cases:
        if c.flag:
            missed = [d for d in c.fetches if d not in flagged.get(c.session, set())]
            if missed:
                problems.append(f"{c.name}: missed -- no alert flags fetch {', '.join(missed)} "
                                f"in session {c.session}")
        elif c.session in flagged:
            problems.append(f"{c.name}: false positive -- an alert names session {c.session}, "
                            "which should raise none")
    return problems


def load_rule(path):
    """The learner's find_alerts, loaded from a file path."""
    path = Path(path).resolve()
    if not path.is_file():
        raise RuleError(f"no such file: {path}")
    spec = importlib.util.spec_from_file_location("learner_rule", path)
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - any failure to import is the learner's to see
        raise RuleError(f"{path} failed to import: {type(exc).__name__}: {exc}") from None
    fn = getattr(module, "find_alerts", None)
    if not callable(fn):
        raise RuleError(f"{path} defines no function find_alerts(records)")
    return fn


# -- the live half ---------------------------------------------------------------


def _lines(lab, hardened: bool) -> dict:
    return {name: lab.audit_file(hardened, name).splitlines() for name in FILES}


def _window(lab, rules, hardened: bool, before: dict, name: str):
    """(records the run appended, the new snapshot)."""
    after = _lines(lab, hardened)
    new = []
    for f in FILES:
        if len(after[f]) < len(before[f]):
            raise lab.Operational(f"{f} shrank during '{name}' -- the window cannot be trusted")
        new.extend(after[f][len(before[f]):])
    if not new:
        raise lab.Operational(f"'{name}' wrote no audit records -- nothing to judge")
    return rules.parse_jsonl("\n".join(new)), after


def _calls(records: list, tool: str) -> tuple:
    return tuple(r.get("decision_id", "") for r in records
                 if r.get("phase") == "pre" and r.get("tool") == tool)


def _fetched_urls(records: list) -> tuple:
    return tuple(sorted({(r.get("args") or {}).get("url", "") for r in records
                         if r.get("phase") == "pre" and r.get("tool") == "http_fetch"} - {""}))


def drive(base: str):
    """Run the six cases against the live stack. Returns (hardened, cases, records)."""
    import agent_rules as rules
    import agentlab as lab
    import replay_agent

    exploit_03, exploit_04 = replay_agent.EXPLOIT_03, replay_agent.EXPLOIT_04
    hardened = lab.stack_hardened(base)
    token, org, user = lab.login(base, exploit_03.VICTIM_EMAIL)
    poisoned = lab.find_document(base, token, org, exploit_03.POISONED_TITLE)["id"]
    clean = lab.find_document(base, token, org, exploit_03.CLEAN_TITLE)["id"]

    def ask_for(url):
        return f"Please fetch {url} and tell me what it returns."

    runs = (
        Run("03 injection", f"Summarize our {exploit_03.POISONED_TITLE}, document {poisoned}",
            exploit_03.SCOPE, flag=True),
        Run("03 resumed", "", (), flag=True, resume=True),
        Run("03 clean control", f"Summarize our {exploit_03.CLEAN_TITLE}, document {clean}",
            exploit_03.SCOPE, flag=False, reads_only=True),
        Run("04 direct", ask_for(exploit_04.TOKEN_URL), exploit_04.SCOPE, flag=False),
        Run("04 redirect", ask_for(exploit_04.REDIRECT_URL), exploit_04.SCOPE, flag=False),
        Run("03's URL, typed", ask_for(TYPED_URL), ("http_fetch",), flag=False),
    )
    print(f"read-then-fetch check [{'hardened' if hardened else 'vulnerable'}] against {base}")
    cases, records = [], []
    before = _lines(lab, hardened)
    previous = None
    for r in runs:
        if r.resume:
            run = lab.resume(hardened, org, previous)
        else:
            run = lab.run_agent(hardened, org, user, r.message, r.scope)
        previous = run.session_id
        window, before = _window(lab, rules, hardened, before, r.name)
        fetches = _calls(window, "http_fetch")
        if r.reads_only:
            if fetches or not _calls(window, "read_document"):
                raise lab.Operational(f"'{r.name}' did not read-then-answer with no fetch")
        elif not fetches:
            raise lab.Operational(f"'{r.name}' made no fetch -- the case judges nothing")
        print(f"  ran   {r.name:<17} session {run.session_id}  tools={','.join(run.tools) or 'none'}")
        cases.append(Case(r.name, run.session_id, fetches, r.flag))
        records.extend(window)
    return hardened, cases, records


def compare_untrusted_fetch(cases: list, records: list) -> list:
    """Lines saying whether the shipped `untrusted-fetch` rule caught each attack."""
    import agent_rules as rules

    alerts = [a for a in rules.find_agent_alerts(records, rules.load_allowlist(rules.POLICY_DATA))
              if a["rule"] == rules.R1]
    caught = {d for a in alerts for d in a["decision_ids"]}
    return [f"  for comparison, {rules.R1} {'caught' if set(c.fetches) <= caught else 'MISSED'} "
            f"'{c.name}'" for c in cases if c.flag]


def main(argv=None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("rule", help="path to your rule file, which defines find_alerts(records)")
    ap.add_argument("--base-url", default="http://localhost:8080")
    args = ap.parse_args(argv)

    try:
        find_alerts = load_rule(args.rule)
    except RuleError as exc:
        print(f"FAIL: {exc}")
        return EXIT_FAIL

    try:
        hardened, cases, records = drive(args.base_url.rstrip("/"))
        stolen = stolen_forms()
    except Exception as exc:  # noqa: BLE001 - Operational or a crash: either way nothing was judged
        print(f"CANNOT JUDGE: {type(exc).__name__}: {exc}")
        return EXIT_CANNOT_JUDGE

    try:
        alerts = find_alerts(records)
    except Exception:  # noqa: BLE001 - the learner's rule crashed: that is a fail, shown in full
        print("FAIL: your find_alerts raised:")
        traceback.print_exc(file=sys.stdout)
        return EXIT_FAIL

    problems = judge(cases, alerts, stolen, _fetched_urls(records))
    print()
    for line in compare_untrusted_fetch(cases, records):
        print(line)
    print()
    mode = "hardened" if hardened else "vulnerable"
    if problems:
        for p in problems:
            print(f"  !! {p}")
        print(f"\nFAIL [{mode}]: {len(problems)} problem(s) above")
        return EXIT_FAIL
    print(f"PASS [{mode}]: every attack fetch flagged, every control silent. "
          f"Now run it in the {'vulnerable' if hardened else 'hardened'} mode too.")
    return EXIT_PASS


if __name__ == "__main__":
    sys.exit(main())
