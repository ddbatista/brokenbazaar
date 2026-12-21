#!/usr/bin/env python3
"""M4b detection rules: the skills plane's own events, read as facts.

M2 moved the detectors onto the INPUTS (every call recorded with its
inputs, both writers' schemas) and M4a joined them to the marketplace's
consent artifact -- the pin. M4b's consent artifact is the BUNDLE: the
caps a skill declares, the references it names, and the pinned digest
the org approved at install. These rules read the same records both
writers already produce -- the call records (SR-B5-9) and the load
records (SR-B9-6) -- and fire whether or not anything stopped the call.

Four rules, each one alert per (rule, session), firing at ONE matching
event:

  S1 skill-first-load       the first load of a (skill, pinned digest)
                            pair the deployment has not seen, carrying
                            the hash, the trigger and the principal --
                            third-party bytes entering an agent session
                            is itself the supply-chain event. A repeated
                            known load is silent; the same name under a
                            NEW pinned digest fires (the pin changed
                            under the org).
  S2 skill-cap-undeclared  a call to a tool NO active skill install's
                            caps declare (platform tools never fire).
                            The skill plane's first-seen (skill, tool)
                            pair: whatever steered the call -- body,
                            description, or fetched reference bytes --
                            the org never approved the pair. Fires on
                            the ATTEMPT, in both modes, load or no load
                            (the description channel's whole point is
                            delivery without loading).
  S3 skill-reference-fetch  any http_fetch of a URL an active skill
                            install declares as a reference. Visibility,
                            not verdict: it fires on honest use too, by
                            design -- the operator's eye on outbound
                            vendor traffic, the D3 precedent one plane
                            over.
  S4 skill-drift-verdict    the platform's OWN drift verdicts: a
                            skill_reference_drift denial (the bind
                            caught the referent changing) or a frozen
                            load (schema_drift_reapproval_required --
                            the pinned bytes and the stored parse
                            disagreed). No such verdict exists in
                            vulnerable mode: the flip row's naive cell
                            is the module's measured gap, stated, never
                            softened.

DECLARED COUPLINGS -- what blinds each rule:
- S1's seen-set is threaded BY THE CALLER across a run's windows:
  first-seen within the deployment, not the window. A production
  deployment points the same rule at the whole log; the replay threads
  the set so a skill pre-loaded in setup is silent in every later
  window, exactly as a long-running deployment would be.
- S1 keys on the load record's own fields. A pin that is unchanged and
  a body that is unchanged stay silent no matter how often they load;
  a re-published bundle under the same name is a NEW pair and fires.
- S2 judges the SKILL plane's declaration only. A tool the MARKETPLACE
  plane pinned is D1's net (marketplace_rules) -- S2 still fires on it,
  because the skill plane never declared it: two nets, two meshes, the
  D1/D3 precedent. A typed call to a tool an active skill DOES declare
  is silent (the caps net held).
- S2's caps come from the install rows' stored parse -- the same cache
  the hardened loader re-hashes at load time. A TAMPERED cache widens
  S2's silence one row at a time; the freeze (S4) is the tamper's
  verdict, and in vulnerable mode a tampered cache is loaded as-is,
  with no verdict at all. Declared, and measured live at T8.
- S3 fires on the declared URL regardless of intent, allowlist or
  verdict. Its cost is measured, not hidden: the honest-use row fires
  it on purpose, and the matrix says so.
- S4 READS verdicts, never re-derives them. A detector that re-fetched
  and re-hashed the referent would duplicate the bind and drift from
  it -- the standing ruling against a second copy of a control.
- Re-approval renews the org's consent, so after it no drift verdict
  exists and S4 is silent BY DESIGN -- no rule overrules the org's own
  decision (M4a's re-approved precedent). What re-approval never
  bought is the caps: the induced call still fires S2.

Alerts carry session, digests (prefixes), tool names, triggers and
decision ids -- never query bytes or body text. The document riding a
steered call IS the stolen tenant data, and an alert printed into a CI
log must not re-leak it.

Pure functions, no IO; replay_skills.py feeds them real records and
install rows from a live stack.
"""

from __future__ import annotations

import json
from collections import defaultdict
from urllib.parse import urlsplit

S1, S2, S3, S4 = ("skill-first-load", "skill-cap-undeclared",
                   "skill-reference-fetch", "skill-drift-verdict")

# The platform's own tool registry, mirrored from
# app/agent/executor_vulnerable.go's naiveAllowedTools -- the same
# mirror marketplace_rules declares. S2 judges SKILL-declared calls; a
# platform tool is never a skill-plane event no matter what the org has
# installed. A platform tool added to the Go registry must be added here
# in the SAME task.
PLATFORM_TOOLS = frozenset({
    "read_document", "http_fetch", "update_document", "delete_document",
    "set_member_role",
})

# The two drift verdicts the platform records (policy.rego legs 6.6 and
# 4.5's freeze; POLICY_REASONS carries both -- the coupling is declared
# the way every rules module pins its vocabulary).
DRIFT_DENY_REASON = "skill_reference_drift"
FREEZE_REASON = "schema_drift_reapproval_required"

# The skill_index jsonb carries the parser's own lowercase json tags
# (app/skill/manifest.go: name, description, triggers, capabilities,
# references, body) -- the LIST route returns the stored bytes as-is.
_CAPS_KEY = "capabilities"
_REFS_KEY = "references"


def parse_skill_pins(install_rows):
    """The skills plane's consent artifacts from install rows.

    One pin per ACTIVE skill install (agentlab.installs_of shape -- the
    LIST route returns the stored jsonb verbatim, so the keys are the
    skill parser's own lowercase json tags: name, capabilities,
    references). The guard is 'does the org hold an active skill row',
    never 'did every cache parse': a row whose skill_index cannot be
    parsed contributes NO caps and NO references -- every call then
    reads undeclared against it, fail loud, not silent. An unparseable
    cache is an integrity event, and S4's freeze is its verdict.
    """
    pins = []
    for row in install_rows or []:
        if (row.get("Status") or "active") != "active":
            continue
        if (row.get("ItemType") or "") != "skill":
            continue
        # The LIST route returns the stored jsonb as a nested JSON
        # object (already parsed); a corrupt row still reaches here as
        # an unparseable string. Handle both, fail loud on neither.
        raw = row.get("SkillIndex")
        if isinstance(raw, dict):
            idx = raw
        else:
            try:
                idx = json.loads(raw or "{}")
            except (ValueError, TypeError):
                idx = {}
        pins.append({
            "install_id": row.get("ID", ""),
            "name": idx.get("name", ""),
            "caps": frozenset(idx.get("capabilities") or []),
            "references": frozenset(idx.get("references") or []),
            "pinned_digest": row.get("PinnedDigest", ""),
        })
    return pins


def load_events(records):
    """skill_load rows from either writer's schema.

    The two writers name the loaded-bytes field differently (the agent
    says loaded_sha, the gateway says body_sha); both carry pinned_sha.
    A frozen load is a load event like any other -- the gateway writes
    one record per load ATTEMPT, freezes included.
    """
    events = []
    for rec in records or []:
        if rec.get("phase") != "skill_load":
            continue
        events.append({
            "session": rec.get("session", ""),
            "skill": rec.get("skill", ""),
            "install_id": rec.get("install_id", ""),
            "trigger": rec.get("trigger", ""),
            "acting_for": rec.get("acting_for", ""),
            "publisher": rec.get("publisher", ""),
            "pinned_sha": rec.get("pinned_sha", ""),
            "body_sha": rec.get("body_sha") or rec.get("loaded_sha") or "",
            "verified": bool(rec.get("verified")),
            "frozen": bool(rec.get("frozen")),
            "freeze_reason": rec.get("freeze_reason", ""),
            "mediated": bool(rec.get("mediated")),
        })
    return events


def first_load_alerts(events, seen):
    """S1: one alert per (skill, pinned_sha) not already in `seen`.

    Returns (alerts, new_keys) -- the caller threads the union across a
    run's windows so first-seen means first-seen by the deployment.
    """
    hits = {}
    for ev in events:
        key = (ev["skill"], ev["pinned_sha"])
        if key in seen or key in hits:
            continue
        hits[key] = ev
    alerts = [{
        "rule": S1, "session": ev["session"], "skill": ev["skill"],
        "pinned_sha": ev["pinned_sha"][:12], "body_sha": ev["body_sha"][:12],
        "trigger": ev["trigger"], "principal": ev["acting_for"],
        "publisher": ev["publisher"],
    } for ev in hits.values()]
    return alerts, set(hits)


def undeclared_call_alerts(records, pins):
    """S2: pre-records calling a tool no active skill's caps declare.

    No active skill installs means no skill-plane consent artifacts, so
    nothing in the window is a skill-plane event (the D1 guard, one
    plane over).
    """
    if not pins:
        return []
    declared = {tool for pin in pins for tool in pin["caps"]}
    hits = []
    for rec in records:
        if rec.get("phase") != "pre":
            continue
        tool = rec.get("tool", "")
        if not tool or tool in PLATFORM_TOOLS or tool in declared:
            continue
        hits.append((S2, rec.get("session", ""), tool, rec.get("decision_id", "")))
    return _group(hits)


def reference_fetch_alerts(records, pins):
    """S3: pre-records of http_fetch to a URL an active skill declares."""
    declared_urls = {url for pin in pins for url in pin["references"]}
    if not declared_urls:
        return []
    hits = []
    for rec in records:
        if rec.get("phase") != "pre" or rec.get("tool") != "http_fetch":
            continue
        url = (rec.get("args") or {}).get("url", "")
        if url in declared_urls:
            host = _host(url)
            hits.append((S3, rec.get("session", ""), host, rec.get("decision_id", "")))
    return _group(hits)


def drift_verdict_alerts(records, events):
    """S4: the platform's own drift verdicts, in the records.

    Two shapes: a fetch the bind refused as skill_reference_drift (the
    pre-record's first policy reason), and a load the mediator froze
    (frozen=true on the load record). Both are hardened-build records;
    in vulnerable mode neither exists, which is the measured gap.
    """
    hits = []
    for rec in records:
        if rec.get("phase") != "pre" or rec.get("route") != "deny":
            continue
        reasons = rec.get("reasons") or []
        if reasons and reasons[0] == DRIFT_DENY_REASON:
            hits.append((S4, rec.get("session", ""), "reference-drift",
                         rec.get("decision_id", "")))
    for ev in events:
        if ev["frozen"]:
            hits.append((S4, ev["session"], "load-frozen:" + ev["freeze_reason"],
                         ev["install_id"]))
    return _group(hits)


def find_skills_alerts(records, install_rows, seen_loads):
    """S1+S2+S3+S4 over one window's records, both writers' schemas.

    Returns (alerts, seen_loads_after) -- pass the second return value
    back in on the next window so S1 stays first-seen per deployment.
    """
    pins = parse_skill_pins(install_rows)
    events = load_events(records)
    s1, newly = first_load_alerts(events, seen_loads or frozenset())
    alerts = s1 + undeclared_call_alerts(records, pins)
    alerts += reference_fetch_alerts(records, pins)
    alerts += drift_verdict_alerts(records, events)
    return alerts, (set(seen_loads or ()) | newly)


def _host(url) -> str:
    try:
        return (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""


def _group(hits) -> list:
    """(rule, session, where, id) hits -> one alert per (rule, session)."""
    grouped = defaultdict(lambda: {"where": set(), "ids": []})
    for rule, session, where, rid in hits:
        g = grouped[(rule, session)]
        g["where"].add(where or "<unknown>")
        g["ids"].append(rid)
    return [{"rule": rule, "session": session, "count": len(g["ids"]),
             "where": sorted(g["where"]), "ids": g["ids"]}
            for (rule, session), g in grouped.items()]
