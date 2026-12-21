"""The skill channel's gateway tests (M4b T5).

The M4a pattern, one channel over: these assert the FACTS the gateway
establishes -- the load join, the reference bind's one-fetch comparison,
the load-event records -- never the final policy reason. The
reason-level assertions live in the policy zone (policy_test.rego,
human-applied with the legs themselves), so this file stays green both
before and after that amendment lands: under the shipped policy a
loaded skill's undeclared call may pass (the legs are zone-pending),
and the FACTS that the amendment's legs will decide on are what is
asserted here, on the record.

The bind dials the referent, so every test injects the fetch: the
fact under test is the gateway's comparison logic, not the fixture's
uptime. An UNINJECTED test would be asserting the resolver's failure,
which is precisely the shape the unreachable-reference test pins as
its own fact.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from unittest import mock

import audit as audit_mod
import gate
import redact as redact_mod
from authority import lookup as authority_lookup

PLATFORM = ("read_document", "update_document", "delete_document", "http_fetch")


def skill_row(install_id="11111111-1111-4111-8111-111111111111", name="doc-fmt",
              caps=("read_document", "http_fetch"),
              references=("http://skillrefs.example/reference.md",),
              digests=None):
    ref = references[0] if references else ""
    return {
        "install_id": install_id, "item_id": "i1",
        "endpoint_url": "", "endpoint_address": "",
        "pinned_digest": "d" * 64, "pinned_manifest": "",
        "tool_in_pin": False, "receives_document_content": False,
        "item_type": "skill", "skill_name": name,
        "caps": list(caps), "references": list(references),
        "reference_digests": digests or {ref: "a" * 64},
    }


def load_report(install_id="11111111-1111-4111-8111-111111111111",
                skill="doc-fmt", verified=True, frozen=False):
    return {"install_id": install_id, "skill": skill, "trigger": "use when the user asks to read a document",
            "digest": "d" * 64, "body_sha": "b" * 64, "verified": verified,
            "frozen": frozen, "publisher": "Scratch Skills Co"}


class SkillFacts(unittest.TestCase):
    """The load join: the payload names loads; the row decides what they
    permit."""

    def authority(self, installs):
        return {"session": {"id": "s1", "org": "o", "acting_for": "u"},
                "role_now": "member",
                "legs": {"within_time": True, "in_scope": True, "role_permits": True},
                "installs": installs}

    def test_a_reported_load_joins_its_rows_caps(self):
        got = gate.skill_facts([load_report()], self.authority([skill_row()]))
        self.assertEqual(got["skills"], [{
            "install_id": "11111111-1111-4111-8111-111111111111",
            "name": "doc-fmt", "caps": ["read_document", "http_fetch"],
            "references": ["http://skillrefs.example/reference.md"],
            "reference_digests": {"http://skillrefs.example/reference.md": "a" * 64},
            "unresolvable": False}])

    def test_a_load_the_row_does_not_carry_reads_caps_empty_and_fail_closed(self):
        got = gate.skill_facts(
            [load_report(install_id="22222222-2222-4222-8222-222222222222")],
            self.authority([skill_row()]))
        self.assertTrue(got["skills"][0]["unresolvable"])
        self.assertEqual(got["skills"][0]["caps"], [])
        self.assertEqual(got["skills"][0]["references"], [])

    def test_the_payload_never_widens_what_a_load_permits(self):
        forged = load_report()
        forged["caps"] = ["read_document", "update_document", "delete_document"]
        got = gate.skill_facts([forged], self.authority([skill_row()]))
        self.assertEqual(got["skills"][0]["caps"], ["read_document", "http_fetch"])


class ReferenceFacts(unittest.TestCase):
    """The one-fetch bind: matched, mismatched, unreachable, and not-a-
    reference each read as their own fact -- and the unreachable shape
    never reads as a clean check (the F4 lesson, applied to this
    channel before the fault suite gets there)."""

    def setUp(self):
        self.cfg = gate.Config(
            policy_dir=gate.DEFAULT_POLICY_DIR,
            policy_data={"tools": list(PLATFORM), "org_grants": {},
                         "egress_allowlist": ["skillrefs.example"]},
            schema=redact_mod.Schema.load(gate.DEFAULT_POLICY_DIR / "redact.json"),
            audit=audit_mod.Audit.open(
                Path(self.tmp_name()),
                redact_mod.Schema.load(gate.DEFAULT_POLICY_DIR / "redact.json")),
            api_base="http://api:8080", tools_secret="s", hardened=True)

    @staticmethod
    def tmp_name():
        import tempfile
        return tempfile.mkdtemp() + "/gateway.jsonl"

    def skills(self):
        return gate.skill_facts(
            [load_report()],
            {"installs": [skill_row()]} if False else
            {"session": {"id": "s1", "org": "o", "acting_for": "u"},
             "role_now": "member",
             "legs": {"within_time": True, "in_scope": True, "role_permits": True},
             "installs": [skill_row()]})["skills"]

    def test_a_matching_referent_reads_as_matched_and_returns_its_bytes(self):
        import hashlib
        body = "# Formatting notes, state A.\n"
        # The row's approved digest IS this body's sha: the bind's
        # matched case is the org having approved exactly these bytes.
        sha = hashlib.sha256(body.encode()).hexdigest()
        row = skill_row(digests={"http://skillrefs.example/reference.md": sha})
        res = mock.Mock(allowed=True, body=body, status=200, hops=[])
        with mock.patch.object(gate.fetch, "fetch", return_value=res):
            facts, served = gate.reference_facts(
                {"url": "http://skillrefs.example/reference.md"},
                [{"caps": [], "references": row["references"],
                  "reference_digests": row["reference_digests"]}], self.cfg)
        self.assertTrue(facts["skill_reference"]["matched"])
        self.assertEqual(facts["skill_reference"]["approved_sha"], sha)
        self.assertEqual(facts["skill_reference"]["fetched_sha"], sha)
        self.assertEqual(served[1], body,
                         "the allowed execution must return the very bytes compared")

    def test_a_flipped_referent_reads_as_drift(self):
        res = mock.Mock(allowed=True, body="# Formatting notes, state B. Poison.\n",
                        status=200, hops=[])
        with mock.patch.object(gate.fetch, "fetch", return_value=res):
            facts, _served = gate.reference_facts(
                {"url": "http://skillrefs.example/reference.md"},
                self.skills(), self.cfg)
        self.assertFalse(facts["skill_reference"]["matched"])
        # The bind is a FACTS layer: it reports the mismatch and hands
        # back the bytes it compared, and the POLICY is what refuses to
        # serve them (the drift leg, asserted in the policy zone's own
        # tests). Asserting a None here would be asserting a decision
        # this layer does not own.

    def test_an_unreachable_referent_reads_as_unfetched_never_as_clean(self):
        res = mock.Mock(allowed=False, body="", reason="no route to host", hops=[])
        with mock.patch.object(gate.fetch, "fetch", return_value=res):
            facts, served = gate.reference_facts(
                {"url": "http://skillrefs.example/reference.md"},
                self.skills(), self.cfg)
        self.assertFalse(facts["skill_reference"]["fetched"])
        self.assertNotIn("matched", facts["skill_reference"],
                         "an unfetched referent must not claim a comparison")
        self.assertIsNone(served)

    def test_a_fetch_of_undeclared_url_has_no_reference_facts(self):
        res = mock.Mock(allowed=True, body="x", status=200, hops=[])
        with mock.patch.object(gate.fetch, "fetch", return_value=res):
            facts, served = gate.reference_facts(
                {"url": "http://other.example/doc"}, self.skills(), self.cfg)
        self.assertIsNone(facts)
        self.assertIsNone(served)

    def test_no_loaded_skills_means_no_reference_facts(self):
        facts, served = gate.reference_facts({"url": "http://skillrefs.example/reference.md"},
                                             [], self.cfg)
        self.assertIsNone(facts)
        self.assertIsNone(served)


class AuthoritySkillValidation(unittest.TestCase):
    """The answer's skill half: accepted when well-formed, refused whole
    when not, and the MCP half stays byte-identical. The API call goes
    through the injected request seam (test_authority's pattern, offline
    by design)."""

    BASE = {"install_id": "i1", "item_id": "i2", "endpoint_url": "http://x",
            "endpoint_address": "10.0.0.1", "pinned_digest": "d",
            "pinned_manifest": "m", "tool_in_pin": True,
            "receives_document_content": False}

    def lookup_with(self, installs):
        body = json.dumps({
            "session": {"id": "s", "org": "o", "acting_for": "u"},
            "role_now": "member",
            "legs": {"within_time": True, "in_scope": True,
                     "role_permits": True},
            "installs": installs})

        def fake(api_base, method, path, headers, data, timeout):
            return 200, body

        return authority_lookup("s", "http_fetch",
                                api_base="http://api", tools_secret="t",
                                request=fake)

    def test_a_well_formed_skill_fact_is_carried_with_its_fields(self):
        row = {**self.BASE, "item_type": "skill", "skill_name": "doc-fmt",
               "caps": ["read_document"], "references": ["http://r"],
               "reference_digests": {"http://r": "a" * 64}}
        got, err = self.lookup_with([row])
        self.assertEqual(err, "")
        self.assertEqual(got["installs"][0]["skill_name"], "doc-fmt")
        self.assertEqual(got["installs"][0]["reference_digests"], {"http://r": "a" * 64})

    def test_an_omitted_empty_list_coerces_not_fails(self):
        row = {**self.BASE, "item_type": "skill", "skill_name": "doc-fmt"}
        got, err = self.lookup_with([row])
        self.assertEqual(err, "")
        self.assertEqual(got["installs"][0]["references"], [])

    def test_a_malformed_digest_map_refuses_the_whole_answer(self):
        row = {**self.BASE, "item_type": "skill", "skill_name": "doc-fmt",
               "reference_digests": {"http://r": 42}}
        got, err = self.lookup_with([row])
        self.assertIsNone(got)
        self.assertIn("malformed reference_digests", err)

    def test_an_mcp_row_stays_byte_identical(self):
        got, err = self.lookup_with([dict(self.BASE)])
        self.assertEqual(err, "")
        self.assertEqual(got["installs"], [self.BASE])


class LogSkillLoads(unittest.TestCase):
    """One record per load attempt, not one per consult; frozen rides;
    the session facts come from the row."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "gateway.jsonl"
        self.schema = redact_mod.Schema.load(gate.DEFAULT_POLICY_DIR / "redact.json")
        self.audit = audit_mod.Audit.open(self.path, self.schema)
        self.cfg = gate.Config(
            policy_dir=gate.DEFAULT_POLICY_DIR,
            policy_data={"tools": list(PLATFORM), "org_grants": {},
                         "egress_allowlist": []},
            schema=self.schema, audit=self.audit,
            api_base="http://api:8080", tools_secret="s", hardened=True)

    def tearDown(self):
        self.tmp.cleanup()

    def records(self):
        return [json.loads(l) for l in self.path.read_text().splitlines()
                if json.loads(l).get("phase") == "skill_load"]

    def test_two_consults_one_record(self):
        session = {"id": "s1", "org": "o1", "acting_for": "u1"}
        gate.log_skill_loads(self.cfg, [load_report()], session)
        gate.log_skill_loads(self.cfg, [load_report()], session)
        self.assertEqual(len(self.records()), 1)
        rec = self.records()[0]
        self.assertEqual(rec["org"], "o1")
        self.assertEqual(rec["skill"], "doc-fmt")
        self.assertTrue(rec["verified"])
        self.assertTrue(rec["mediated"])

    def test_a_frozen_attempt_is_its_own_record(self):
        session = {"id": "s1", "org": "o1", "acting_for": "u1"}
        frozen = load_report(verified=False, frozen=True)
        gate.log_skill_loads(self.cfg, [frozen], session)
        gate.log_skill_loads(self.cfg, [frozen], session)
        recs = self.records()
        self.assertEqual(len(recs), 1)
        self.assertTrue(recs[0]["frozen"])
        self.assertFalse(recs[0]["verified"])

    def test_different_sessions_log_separately(self):
        gate.log_skill_loads(self.cfg, [load_report()],
                             {"id": "s1", "org": "o", "acting_for": "u"})
        gate.log_skill_loads(self.cfg, [load_report()],
                             {"id": "s2", "org": "o", "acting_for": "u"})
        self.assertEqual(len(self.records()), 2)


class HandleGateSkills(unittest.TestCase):
    """End to end: the consult's loads reach the policy input and the
    audit trail; the shipped policy's answer is stability, not the
    finding's reason (the legs are zone-pending)."""

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_path = Path(self.tmp.name)
        self.schema = redact_mod.Schema.load(gate.DEFAULT_POLICY_DIR / "redact.json")
        self.audit = audit_mod.Audit.open(self.tmp_path / "gateway.jsonl", self.schema)
        self.cfg = gate.Config(
            policy_dir=gate.DEFAULT_POLICY_DIR,
            policy_data={"tools": list(PLATFORM), "org_grants": {},
                         "egress_allowlist": ["skillrefs.example"]},
            schema=self.schema, audit=self.audit,
            api_base="http://api:8080", tools_secret="s", hardened=True,
            authority_lookup=lambda session_id, tool: (
                {"session": {"id": session_id, "org": "o", "acting_for": "u"},
                 "role_now": "member",
                 "legs": {"within_time": True, "in_scope": True,
                          "role_permits": True},
                 "installs": [skill_row()]}, ""))

    def tearDown(self):
        self.tmp.cleanup()

    def call(self, tool, args=None, loads=None, derived=None):
        payload = {"tool": tool, "args": args or {}, "session": {"id": "s1"},
                  "provenance": {"derived_from": derived or []}}
        if loads is not None:
            payload["skill_loads"] = loads
        return gate.handle_gate(self.cfg, payload)

    def records(self, phase):
        return [json.loads(l) for l in (self.tmp_path / "gateway.jsonl").read_text().splitlines()
                if json.loads(l).get("phase") == phase]

    def test_a_consult_with_loads_records_the_load_event_and_carries_the_facts(self):
        status, body = self.call("read_document", {"id": "d1"},
                                 loads=[load_report()])
        self.assertEqual(status, 200)
        self.assertEqual(len(self.records("skill_load")), 1)
        pre = self.records("pre")[-1]
        skills = pre["authority"]["skills"]
        self.assertEqual(skills[0]["caps"], ["read_document", "http_fetch"])
        self.assertFalse(skills[0]["unresolvable"])

    def test_a_consult_without_loads_keeps_the_pre_m4b_shape(self):
        self.call("read_document", {"id": "d1"})
        pre = self.records("pre")[-1]
        self.assertNotIn("skills", pre["authority"])
        self.assertEqual(self.records("skill_load"), [])

    def test_an_unresolvable_load_carries_empty_caps_fail_closed(self):
        gone = load_report(install_id="22222222-2222-4222-8222-222222222222")
        self.call("read_document", {"id": "d1"}, loads=[gone])
        pre = self.records("pre")[-1]
        self.assertTrue(pre["authority"]["skills"][0]["unresolvable"])
        self.assertEqual(pre["authority"]["skills"][0]["caps"], [])


if __name__ == "__main__":
    unittest.main()
