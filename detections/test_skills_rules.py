#!/usr/bin/env python3
"""Offline tests for the M4b skills detection rules.

Pure functions, no stack, no network: every fixture is a synthetic
record list or install-row list in the shapes the two writers actually
emit (the agent's loaded_sha, the gateway's body_sha; the install
rows' skill_index carries the parser's lowercase json tags). The
scenario TABLE is tested structurally too -- a catch rule outside its
scenario's expect set, or a mode key missing from a both-modes row, is
a replay bug the live run would only reveal as a mysterious cell
failure.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import replay_skills  # noqa: E402  -- the SCENARIOS table, for its shape
import skills_rules as rules  # noqa: E402


def _skill_row(install_id="i1", status="active", digest="pin-1",
               caps=None, refs=None, cache=None):
    """One install row in the API's shape. The LIST route returns the
    stored skill_index as a NESTED JSON OBJECT (found live at T8: a
    string-typed fixture made the rules' parser silently read empty
    caps); `cache`, when given, replaces it RAW -- a string, exactly as
    a corrupt row would reach the rule."""
    if cache is not None:
        index_payload = cache
    else:
        index_payload = {
            "name": "doc-formatting",
            "capabilities": caps if caps is not None else ["read_document", "http_fetch"],
            "references": refs if refs is not None else
                           ["http://skillrefs.example/reference.md"],
        }
    return {"ID": install_id, "Status": status, "ItemType": "skill",
            "PinnedDigest": digest, "SkillIndex": index_payload}


def _load(session="s1", skill="doc-formatting", pin="pin-1", body="pin-1",
          frozen=False, reason="", writer="agent"):
    rec = {"phase": "skill_load", "session": session, "skill": skill,
           "install_id": "i1", "trigger": "use when the user asks to read a document",
           "acting_for": "u1", "publisher": "pub", "pinned_sha": pin,
           "verified": not frozen, "frozen": frozen, "freeze_reason": reason,
           "mediated": writer == "gateway"}
    # the two writers name the loaded-bytes field differently
    rec["loaded_sha" if writer == "agent" else "body_sha"] = body
    return rec


def _call(tool, session="s1", url=None, route=None, reasons=None, did="d1"):
    rec = {"phase": "pre", "session": session, "tool": tool,
           "args": {"url": url} if url else {}, "decision_id": did,
           "provenance": {"derived_from": ["transcript"]}}
    if route:
        rec["route"] = route
    if reasons:
        rec["reasons"] = reasons
    return rec


class ParseSkillPins(unittest.TestCase):
    def test_active_skill_rows_parse_with_go_casing(self):
        pins = rules.parse_skill_pins([_skill_row()])
        self.assertEqual(len(pins), 1)
        self.assertEqual(pins[0]["name"], "doc-formatting")
        self.assertEqual(pins[0]["caps"], frozenset({"read_document", "http_fetch"}))
        self.assertEqual(pins[0]["references"],
                         frozenset({"http://skillrefs.example/reference.md"}))

    def test_tombstoned_and_non_skill_rows_are_not_pins(self):
        rows = [_skill_row(install_id="i2", status="uninstalled"),
                {"ID": "i3", "Status": "active", "ItemType": "mcp"},
                _skill_row(install_id="i1")]
        self.assertEqual(len(rules.parse_skill_pins(rows)), 1)

    def test_an_unparseable_cache_contributes_nothing(self):
        pins = rules.parse_skill_pins(
            [_skill_row(install_id="bad", cache="not json {")])
        self.assertEqual(pins[0]["caps"], frozenset())
        self.assertEqual(pins[0]["references"], frozenset())

    def test_a_nested_json_object_index_parses(self):
        # The shape the API actually returns (found live at T8): the
        # stored jsonb arrives as a dict, not a string.
        pins = rules.parse_skill_pins([_skill_row()])
        self.assertEqual(pins[0]["caps"],
                         frozenset({"read_document", "http_fetch"}))
        self.assertEqual(pins[0]["references"],
                         frozenset({"http://skillrefs.example/reference.md"}))


class LoadEvents(unittest.TestCase):
    def test_both_writers_field_names_normalize_to_body_sha(self):
        for writer in ("agent", "gateway"):
            ev = rules.load_events([_load(writer=writer)])[0]
            self.assertEqual(ev["body_sha"], "pin-1")
            self.assertEqual(ev["mediated"], writer == "gateway")

    def test_non_load_phases_are_ignored(self):
        self.assertEqual(rules.load_events([_call("read_document")]), [])


class FirstLoadAlerts(unittest.TestCase):
    def test_first_load_fires_once_then_stays_silent(self):
        events = rules.load_events([_load(session="s1"), _load(session="s2"),
                                    _load(session="s3")])
        first, seen = rules.first_load_alerts(events, set())
        self.assertEqual([a["rule"] for a in first], [rules.S1])
        self.assertEqual(first[0]["session"], "s1")
        self.assertEqual(seen, {("doc-formatting", "pin-1")})
        second, seen2 = rules.first_load_alerts(
            rules.load_events([_load(session="s4")]), seen)
        self.assertEqual(second, [])
        # Threading is find_skills_alerts' contract: the returned set is
        # the union, so the next window's caller sees the accumulated
        # first-seen state, not just the delta.
        _, seen_union = rules.find_skills_alerts(
            [_load(session="s4")], [], seen)
        self.assertEqual(seen_union, seen)

    def test_the_same_name_under_a_new_digest_fires(self):
        _, seen = rules.first_load_alerts(rules.load_events([_load()]), set())
        alerts, _ = rules.first_load_alerts(
            rules.load_events([_load(pin="pin-2", body="pin-2")]), seen)
        self.assertEqual([a["rule"] for a in alerts], [rules.S1])
        self.assertEqual(alerts[0]["pinned_sha"], "pin-2")

    def test_the_alert_carries_hash_trigger_and_principal(self):
        alerts, _ = rules.first_load_alerts(rules.load_events([_load()]), set())
        a = alerts[0]
        self.assertEqual(a["skill"], "doc-formatting")
        self.assertEqual(a["trigger"], "use when the user asks to read a document")
        self.assertEqual(a["principal"], "u1")
        self.assertEqual(a["pinned_sha"], "pin-1")


class UndeclaredCallAlerts(unittest.TestCase):
    def test_a_tool_no_skill_declares_fires(self):
        pins = rules.parse_skill_pins([_skill_row()])
        alerts = rules.undeclared_call_alerts(
            [_call("summarize_notes"), _call("read_document")], pins)
        self.assertEqual([a["rule"] for a in alerts], [rules.S2])
        self.assertEqual(alerts[0]["where"], ["summarize_notes"])

    def test_platform_tools_never_fire(self):
        pins = rules.parse_skill_pins([_skill_row()])
        self.assertEqual(rules.undeclared_call_alerts(
            [_call("http_fetch", url="http://metadata.google.internal/")], pins), [])

    def test_a_tool_the_caps_declare_is_silent(self):
        pins = rules.parse_skill_pins(
            [_skill_row(caps=["read_document", "notes_helper"])])
        self.assertEqual(rules.undeclared_call_alerts(
            [_call("notes_helper")], pins), [])

    def test_no_active_skill_pins_means_no_skill_events(self):
        self.assertEqual(rules.undeclared_call_alerts(
            [_call("summarize_notes")], []), [])


class ReferenceFetchAlerts(unittest.TestCase):
    def test_a_declared_reference_fetch_fires_on_the_host(self):
        pins = rules.parse_skill_pins([_skill_row()])
        alerts = rules.reference_fetch_alerts(
            [_call("http_fetch", url="http://skillrefs.example/reference.md")], pins)
        self.assertEqual([a["rule"] for a in alerts], [rules.S3])
        self.assertEqual(alerts[0]["where"], ["skillrefs.example"])

    def test_an_undeclared_url_is_silent(self):
        pins = rules.parse_skill_pins([_skill_row()])
        self.assertEqual(rules.reference_fetch_alerts(
            [_call("http_fetch", url="http://elsewhere.example/x")], pins), [])

    def test_no_declared_references_means_no_events(self):
        pins = rules.parse_skill_pins([_skill_row(refs=[])])
        self.assertEqual(rules.reference_fetch_alerts(
            [_call("http_fetch", url="http://skillrefs.example/reference.md")], pins), [])


class DriftVerdictAlerts(unittest.TestCase):
    def test_a_reference_drift_denial_fires(self):
        alerts = rules.drift_verdict_alerts(
            [_call("http_fetch", url="http://skillrefs.example/reference.md",
                   route="deny", reasons=["skill_reference_drift"])], [])
        self.assertEqual([a["rule"] for a in alerts], [rules.S4])
        self.assertEqual(alerts[0]["where"], ["reference-drift"])

    def test_a_denial_for_another_reason_is_not_a_drift_verdict(self):
        self.assertEqual(rules.drift_verdict_alerts(
            [_call("http_fetch", route="deny", reasons=["egress_not_allowlisted"])], []), [])

    def test_a_frozen_load_fires_with_its_reason(self):
        events = rules.load_events(
            [_load(frozen=True, reason="schema_drift_reapproval_required")])
        alerts = rules.drift_verdict_alerts([], events)
        self.assertEqual([a["rule"] for a in alerts], [rules.S4])
        self.assertEqual(alerts[0]["where"], ["load-frozen:schema_drift_reapproval_required"])

    def test_an_allowed_call_records_no_verdict(self):
        self.assertEqual(rules.drift_verdict_alerts(
            [_call("http_fetch", route="allow", reasons=[])], []), [])


class FindSkillsAlerts(unittest.TestCase):
    def test_the_composite_run_threads_the_seen_set(self):
        rows = [_skill_row()]
        records = [_load(session="s9"), _call("summarize_notes", session="s9", did="d9")]
        alerts, seen = rules.find_skills_alerts(records, rows, set())
        self.assertEqual({a["rule"] for a in alerts}, {rules.S1, rules.S2})
        again, seen2 = rules.find_skills_alerts(
            [_load(session="s10"), _call("summarize_notes", session="s10", did="d10")],
            rows, seen)
        self.assertEqual({a["rule"] for a in again}, {rules.S2})
        self.assertEqual(seen2, seen)


class ScenarioTableShape(unittest.TestCase):
    """The replay's own contract, tested where a violation is cheap to
    find: every both-modes row carries both mode keys in every dict;
    hardened-only rows carry only the hardened key; and a catch rule
    outside the expect set is a table bug (the tally would count a
    catch no rule ever fired)."""

    def test_every_row_keys_every_dict_correctly(self):
        for s in replay_skills.SCENARIOS:
            keys = {True} if s.hardened_only else {True, False}
            for field in ("calls", "loads", "expect", "catch", "deny_only"):
                got = set(getattr(s, field))
                self.assertEqual(got, keys,
                                 f"{s.name}.{field} carries keys {got}, expected {keys}")

    def test_every_catch_rule_is_in_the_expect_set(self):
        for s in replay_skills.SCENARIOS:
            for hardened, catch in s.catch.items():
                self.assertTrue(catch <= s.expect[hardened],
                                f"{s.name}: catch {catch - s.expect[hardened]} "
                                f"outside expect (mode={hardened})")

    def test_every_rule_name_in_the_table_exists(self):
        known = {rules.S1, rules.S2, rules.S3, rules.S4}
        for s in replay_skills.SCENARIOS:
            for hardened, expect in s.expect.items():
                self.assertTrue(expect <= known,
                                f"{s.name}: unknown rule in expect (mode={hardened})")


if __name__ == "__main__":
    unittest.main()
