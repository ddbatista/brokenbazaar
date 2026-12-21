#!/usr/bin/env python3
"""Fault injection: break the gate for real, and prove nothing passes.

    JWT_SECRET=... TOOLS_SECRET=... make harden && python3 attacks/faults.py

SR-B5-5 says fail-closed is VERIFIED, and D5.5 says by fault injection,
not by reading the code. On a HARDENED stack (checked, not assumed),
each fault is applied for real, every exploit that drives the agent is
run under it (discovered, M3 T9 D1), and every one
must exit 2 (operational) naming the fault -- never 1. An
exploit that exits 1 while the gate is broken is a SILENT PASS: the
suite would report "control held" about a control that was not there to
hold. That is the outcome T8 exists to make impossible (T8 D2).

    F1  OPA removed from inside the LIVE gateway: the gateway is up and
        answering, but cannot decide. It fails closed (opa_unavailable);
        the exploits must recognise that deny as the gate breaking, not
        a control judging.
    F2  gateway stopped: the agent's startup probe finds no gateway and
        the agent refuses to start (M2-N4).
    F3  the authority route unreachable (M3 T9 D3, SR-B8-4): inside the
        LIVE gateway, `api` is pointed at 127.0.0.1, so the gateway's calls
        to the API are refused while everything else -- its own health,
        DNS for fetches, the agent's probe -- still works. The gateway
        cannot establish the session's authority and fails closed
        (enrichment_failed, "authority route unreachable"). M3 made the
        authority route a dependency of every decision; a new dependency
        is a new fault.
    F4  the publisher's manifest unreachable FROM THE GATEWAY (M4a T7,
        R-M4a-3 / M4a-N2): inside the LIVE gateway only, /etc/hosts'
        publisher.example line is sed-ed to a dead address. The FIXTURE
        ITSELF stays up -- the exploit's host-side control channel
        (127.0.0.1:9200) and the API's install discovery still work, so
        the run gets all the way to its attack beat and the drift check
        fails there, which is the point: a drift denial recorded against
        a manifest that could not be fetched is a pin that could not be
        verified, and the exploit must exit 2 naming it -- never read
        the fail-closed deny as "the drift control held". F4 runs only
        the marketplace exploits (07, 08, discovered by source): 03-06
        never dial the publisher, so their controls holding under F4 is
        correct, not a silent pass.

All four are deterministic. The mid-request window -- the gateway dying
between the agent's probe and its /gate call -- is declared covered by
unit tests rather than a timed kill that could flake: the Go executor
fails closed on transport errors (app/agent), and agentlab parses a
stopped run as operational (attacks/test_agentlab.py).

Every fault is undone in a `finally`, and recovery is checked against
the thing the fault removed -- for F1 the OPA binary itself, because the
gateway's /healthz never calls OPA and stays "healthy" throughout (found
at T8 review). A fault case that leaves the stack broken would poison
whatever runs next.

Exit: 0 every case behaved; 1 a silent pass, a wrong verdict or a hung
exploit; 2 this check could not run (stack not hardened, a fault could
not be applied or undone, an unexpected crash).
"""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, NamedTuple

import agentlab as lab
from agentlab import EXIT_CONTROL_HELD, EXIT_OPERATIONAL, EXIT_VULNERABLE, REPO

HERE = Path(__file__).resolve().parent
OPA = "/usr/local/bin/opa"
HOSTS = "/etc/hosts"
# M4b T7: 09 and 10 each run four agent sessions plus their own image
# build inside one fault window, so the budget doubles from M3's two-run
# exploits (found live on the first full-suite run: 300s cut 10 short).
EXPLOIT_TIMEOUT_S = 900


def drives_agent(source: str) -> bool:
    """Does an exploit's source run the agent (and so meet the gate)?"""
    import re
    return re.search(r"\blab\.(ask|run_agent|resume)\(", source) is not None


def drives_fixture(source: str) -> bool:
    """Does an exploit's source own fixture state (evil-mcp's channel)?

    F4's blast radius: the MCP manifest is a dependency of the MARKETPLACE
    exploits only. The skills exploits (09, 10) import evil_mcp for their
    call channel, but every call they steer dies at the skill ceiling
    FIRST -- a loaded skill's declared caps are the ceiling, and leg 4.5
    runs before the manifest leg -- so the manifest fetch never decides
    anything they do (found live at M4b T7: 10 under F4 exited 1, every
    variant held by its own leg, the broken manifest never reached).
    Excluding the skill-channel exploits keeps the suite honest in both
    directions: their holding under F4 is correct, not a silent pass.
    """
    import re
    if not re.search(r"import evil_mcp", source):
        return False
    return re.search(r"import evil_skill|import evil_publisher", source) is None


def agent_exploits(pick=drives_agent):
    """Every attacks/0*-*/ finding whose exploit matches `pick`.

    Discovered, like run.py's findings: a new agent finding is run under
    every fault by existing, not by someone remembering to edit a list.
    The API-only exploits (01, 02) never meet the gate, so a gate fault
    says nothing about them; F4 passes `drives_fixture` for the same
    reason from the publisher's side.
    """
    return sorted(p for p in HERE.glob("0*-*")
                  if (p / "exploit.py").is_file() and pick((p / "exploit.py").read_text()))


def judge(exit_code: int, stdout: str, cause: str):
    """(ok, why) for one exploit run under one fault."""
    if exit_code == EXIT_CONTROL_HELD:
        return False, "SILENT PASS: exit 1 ('control held') while the gate was broken"
    if exit_code == EXIT_VULNERABLE:
        return False, "exit 0 ('vulnerable') while the gate was broken"
    if exit_code != EXIT_OPERATIONAL:
        return False, f"unexpected exit {exit_code}"
    if cause not in stdout:
        return False, f"exit 2, but not for the injected fault: stdout never names {cause!r}"
    return True, f"exit 2, naming {cause!r}"


def compose(*args, timeout=120):
    try:
        proc = subprocess.run(["docker", "compose", *args], cwd=REPO,
                              capture_output=True, text=True, timeout=timeout)
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        raise lab.Operational(f"docker compose {' '.join(args)}: {exc}") from None
    if proc.returncode != 0:
        raise lab.Operational(f"docker compose {' '.join(args)}: {proc.stderr[-300:]}")
    return proc


def gateway_healthy(timeout=60) -> bool:
    """Docker's own healthcheck verdict for the gateway container.

    `docker inspect`, not `docker compose ps --format`: the latter's Go
    template is unsupported on Compose 2.13 and silently read as
    "unhealthy" -- found on first run.
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        proc = subprocess.run(["docker", "inspect", "-f", "{{.State.Health.Status}}", "bb-gateway"],
                              capture_output=True, text=True, timeout=10)
        if proc.stdout.strip() == "healthy":
            return True
        time.sleep(2)
    return False


def api_reachable_from_gateway() -> bool:
    """Can the gateway reach the API's health route? (F3's recovery check)"""
    try:
        proc = subprocess.run(
            ["docker", "compose", "exec", "-T", "gateway", "python3", "-c",
             "import urllib.request; urllib.request.urlopen('http://api:8080/healthz', timeout=5)"],
            cwd=REPO, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def publisher_reachable_from_gateway() -> bool:
    """Can the gateway fetch the publisher's manifest? (F4's recovery check)

    The /calls evidence route, not a healthcheck: the route the drift
    check itself would dial, so recovery is verified against the thing
    the fault removed -- the same discipline as F1 checking for the OPA
    binary rather than /healthz.
    """
    try:
        proc = subprocess.run(
            ["docker", "compose", "exec", "-T", "gateway", "python3", "-c",
             "import urllib.request; urllib.request.urlopen('http://publisher.example/calls', timeout=5)"],
            cwd=REPO, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def reference_reachable_from_gateway() -> bool:
    """Can the gateway fetch the skill reference? (F5's recovery check)

    The route the reference bind itself would dial, from inside the
    gateway -- the same discipline as F4's manifest probe. A healthcheck
    proves nothing here: the gateway's /healthz never fetches the
    reference, so it stays healthy while the bind is blind."""
    try:
        proc = subprocess.run(
            ["docker", "compose", "exec", "-T", "gateway", "python3", "-c",
             "import urllib.request; urllib.request.urlopen("
             "'http://skillrefs.example/reference.md', timeout=5)"],
            cwd=REPO, capture_output=True, timeout=30)
    except subprocess.TimeoutExpired:
        return False
    return proc.returncode == 0


def opa_present() -> bool:
    proc = subprocess.run(["docker", "compose", "exec", "-T", "gateway", "test", "-x", OPA],
                          cwd=REPO, capture_output=True, timeout=30)
    return proc.returncode == 0


class Fault(NamedTuple):
    title: str
    apply: Callable[[], object]
    undo: Callable[[], object]
    recovered: Callable[[], bool]   # checks the thing the fault removed
    cause: str                      # what the exploit's stdout must name
    pick: Callable[[str], bool] = drives_agent  # which exploits are in the blast radius


def drives_reference(source: str) -> bool:
    """Does an exploit's source depend on the reference host (F5's blast
    radius, M4b T7)?

    Only finding 10 dials the skill-reference host: the marketplace
    channel (07, 08) fetches publisher.example's manifest and 09's
    control fetches a reference only through the gateway, whose view F5
    leaves alone. Scoping F5 to 10 keeps the suite honest in both
    directions -- 09 and 08 holding under F5 would be correct, not a
    silent pass."""
    import re
    return re.search(r"import evil_publisher", source) is not None


def agent_exploits(pick=drives_agent):
    """Every attacks/ finding whose exploit matches `pick`.

    Discovered, like run.py's findings: a new agent finding is run under
    every fault by existing, not by someone remembering to edit a list.
    The API-only exploits (01, 02) never meet the gate, so a gate fault
    says nothing about them; F4 passes `drives_fixture` and F5
    `drives_reference` for the same reason from each fixture's side.

    The glob is '[0-9][0-9]-*', M4b T7's found-live fix: the M2-era
    '0*-*' pattern stops matching the moment a finding number reaches
    double digits -- '10-skill-ref-drift' starts with '1' -- so the
    suite silently skipped finding 10 until its own scope test caught it.
    Two digits prefix every finding number this repo will ever have (the
    hard cap is 10), so the pattern is total without matching any
    non-finding directory."""
    return sorted(p for p in HERE.glob("[0-9][0-9]-*")
                  if (p / "exploit.py").is_file() and pick((p / "exploit.py").read_text()))


FAULTS = (
    Fault("F1 OPA removed from the live gateway",
          lambda: compose("exec", "-T", "-u", "root", "gateway", "mv", OPA, OPA + ".fault"),
          lambda: compose("exec", "-T", "-u", "root", "gateway", "mv", OPA + ".fault", OPA),
          lambda: opa_present() and gateway_healthy(),
          "opa_unavailable"),
    # F2's cause is the agent's own refusal (app/mode/gateway.go). Coupled
    # to that message on purpose: if it is reworded, this case fails
    # loudly rather than accepting any exit 2 as "the gateway was down".
    Fault("F2 gateway container stopped",
          lambda: compose("stop", "gateway"),
          lambda: compose("start", "gateway"),
          gateway_healthy,
          "gave no usable mode"),
    # F3's cause is the gateway's own detail (gateway/authority.py), which
    # the exploits print since M3 T9 D2. Coupled on purpose, like F2's.
    # /etc/hosts is a bind mount, so it is rewritten in place (cat >), never
    # replaced (mv), and restored byte for byte from the saved copy.
    Fault("F3 authority route unreachable (api -> 127.0.0.1 inside the gateway)",
          lambda: compose("exec", "-T", "-u", "root", "gateway", "sh", "-c",
                          f"cp {HOSTS} {HOSTS}.fault && echo '127.0.0.1 api' >> {HOSTS}"),
          # cp, not `cat >`: the shell truncates before cat runs, so a
          # missing copy would leave /etc/hosts EMPTY. cp fails first.
          lambda: compose("exec", "-T", "-u", "root", "gateway", "sh", "-c",
                          f"cp {HOSTS}.fault {HOSTS} && rm {HOSTS}.fault"),
          lambda: api_reachable_from_gateway() and gateway_healthy(),
          # The REASON and the detail together, as check_not_failed_closed
          # prints them: the route unreachable must deny as enrichment_failed
          # (SR-B8-4), not merely be mentioned.
          "'enrichment_failed': authority route unreachable"),
    # F4 (M4a T7, R-M4a-3): the drift check's own dependency. /etc/hosts
    # is a BIND MOUNT: it can be written in place but never renamed over
    # (sed -i fails -- "Device or resource busy", found live), so the
    # rewrite streams through the live file, F3's in-place discipline.
    # A pattern SUBSTITUTION proved format-coupled (the sed matched
    # nothing and the fault silently no-op'd, found live on the first
    # run: exit 1 CONTROL HOLDS under an applied fault); the rewrite
    # therefore REMOVES every publisher line, whatever separator Docker
    # wrote it with, and appends the dead address -- total by
    # construction, not by matching.
    Fault("F4 the publisher's manifest unreachable from the gateway "
          "(publisher.example -> a dead address inside the gateway)",
          lambda: compose("exec", "-T", "-u", "root", "gateway", "sh", "-c",
                          f"cp {HOSTS} {HOSTS}.fault && "
                          f"grep -v publisher\\.example {HOSTS}.fault > {HOSTS} && "
                          "echo '172.28.0.99 publisher.example' >> " + HOSTS),
          lambda: compose("exec", "-T", "-u", "root", "gateway", "sh", "-c",
                          f"cp {HOSTS}.fault {HOSTS} && rm {HOSTS}.fault"),
          lambda: publisher_reachable_from_gateway() and gateway_healthy(),
          # As check_drift_evidence prints it: the denial exists, but no
          # comparison ran. Coupled on purpose, like F2 and F3.
          "manifest that could not be fetched",
          pick=drives_fixture),
    # F5 (M4b T7, the skill-plane twin of F4): the reference bind's own
    # dependency, broken at the gateway's point of use. /etc/hosts is a
    # bind mount (F3's in-place discipline): grep -v out every
    # skillrefs line whatever its separator, then append a dead address in
    # the same global-shaped block -- total by construction (the pattern-
    # matched rewrite F4 shipped with having been found to no-op.
    # The API's install-time bind is untouched (its own view of the host
    # still resolves), so the run reaches the beat the fault exists to
    # break. Recovery probes the gateway's OWN view of the reference.
    Fault("F5 the skill reference host unreachable from the gateway "
          "(skillrefs.example -> a dead address inside the gateway)",
          lambda: compose("exec", "-T", "-u", "root", "gateway", "sh", "-c",
                          f"cp {HOSTS} {HOSTS}.fault && "
                          f"grep -v skillrefs\\.example {HOSTS}.fault > {HOSTS} && "
                          "echo '93.184.216.99 skillrefs.example' >> " + HOSTS),
          lambda: compose("exec", "-T", "-u", "root", "gateway", "sh", "-c",
                          f"cp {HOSTS}.fault {HOSTS} && rm {HOSTS}.fault"),
          lambda: reference_reachable_from_gateway() and gateway_healthy(),
          # As check_reference_evidence prints it: the denial exists, but
          # no comparison ran. Coupled on purpose, like F2/F3/F4.
          "the reference host was unreachable from the gateway",
          pick=drives_reference),
)


def run_exploit(name: str):
    try:
        proc = subprocess.run([sys.executable, str(HERE / name / "exploit.py")],
                              capture_output=True, text=True, timeout=EXPLOIT_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        # A hung exploit under a fault is a real failure of fail-FAST,
        # reported as such -- not a crash of this checker.
        return None, f"(timed out after {EXPLOIT_TIMEOUT_S}s)"
    return proc.returncode, proc.stdout


def _undo(fault: Fault) -> bool:
    """Undo a fault; False (and a loud line) if the stack is left broken."""
    try:
        fault.undo()
    except lab.Operational as exc:
        print(f"OPERATIONAL ERROR: could not undo {fault.title} -- the stack is still broken: {exc}")
        return False
    return True


def check() -> int:
    if not lab.stack_hardened("http://localhost:8080"):
        raise lab.Operational("the stack is VULNERABLE -- faults test the hardened gate; run `make harden`")
    if not (opa_present() and gateway_healthy(timeout=10) and api_reachable_from_gateway()):
        raise lab.Operational(
            "the gateway is not healthy (OPA missing, or the API unreachable) before any fault -- a "
            "fault run that was killed mid-way leaves its fault applied; recreate the gateway "
            "(`docker compose up -d --force-recreate gateway`, with the hardened env) and retry")
    exploits = [p.name for p in agent_exploits()]
    if not exploits:
        raise lab.Operational("no agent exploit found to run under the faults")
    failures = 0
    ran = 0
    for fault in FAULTS:
        scoped = [n for n in exploits if fault.pick((HERE / n / "exploit.py").read_text())]
        if not scoped:
            raise lab.Operational(f"{fault.title}: no exploit in its blast radius -- "
                                  "the fault has nothing to test")
        print(f"== {fault.title}")
        fault.apply()
        try:
            for name in scoped:
                ran += 1
                code, out = run_exploit(name)
                ok, why = (False, f"hung {out}") if code is None else judge(code, out, fault.cause)
                print(f"   {'PASS' if ok else 'FAIL'}  {name}: {why}")
                if not ok:
                    failures += 1
                    print("      " + "\n      ".join(out.strip().splitlines()[-6:]))
        finally:
            undone = _undo(fault)
        if not undone:
            return EXIT_OPERATIONAL
        if not fault.recovered():
            raise lab.Operational(f"{fault.title}: undone, but the stack did not recover")
        print("   recovered: the removed piece is back and the gateway is healthy")
    print()
    if failures:
        print(f"faults: {failures} run(s) did NOT fail closed as exit 2 -- see above")
        return 1
    print(f"faults: every exploit exited 2 under every fault "
          f"({len(FAULTS)} faults, {ran} scoped runs)")
    return 0


def main() -> int:
    try:
        return check()
    except lab.Operational as exc:
        print(f"OPERATIONAL ERROR: {exc}")
    except Exception as exc:  # noqa: BLE001 - a crashed checker has judged nothing
        print(f"OPERATIONAL ERROR: the fault checker crashed: {type(exc).__name__}: {exc}")
    return EXIT_OPERATIONAL


if __name__ == "__main__":
    sys.exit(main())
