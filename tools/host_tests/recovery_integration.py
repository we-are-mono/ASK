"""Exercise the shipped platform hooks without changing a host watchdog."""

from ask_orch.process import run_process
import os
from pathlib import Path
import shlex
import shutil
import signal
import stat
import time

import pytest

ROOT = Path(__file__).resolve().parents[2]
RECOVERY_UNIT = ROOT / "integration/systemd/ask-recovery.service"
REBOOT_UNIT = "ask-recovery-reboot.service"


def test_platform_recovery_hooks(tmp_path):
    env = {**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}", "TEST_ROOT": str(tmp_path)}
    log = tmp_path / "calls"
    uptime = tmp_path / "uptime"
    scripts = {
        "ask-flowtable": '''#!/bin/sh
echo "ask $*" >> "$TEST_ROOT/calls"
case "$1" in
 health)
  # One status per probe from HEALTH_SEQ, the last repeated; the first
  # probe moves the clock past the hour the budget clear waits for.
  n=$(($(cat "$TEST_ROOT/probed" 2>/dev/null || echo 0) + 1))
  echo "$n" > "$TEST_ROOT/probed"
  echo '3601.0 0.0' > "$TEST_ROOT/uptime"
  set -- ${HEALTH_SEQ:-0 1}
  [ "$n" -le "$#" ] && i=$n || i=$#
  eval "exit \\${$i}" ;;
 recovery-arm) exit "${ARM_STATUS:-0}" ;;
 recovery-clean) exit "${CLEAN_STATUS:-0}" ;;
esac
''',
        "systemd-notify": '#!/bin/sh\necho "notify $*" >> "$TEST_ROOT/calls"\n',
        "ubus": '''#!/bin/sh
echo "ubus $*" >> "$TEST_ROOT/calls"
case "$*" in *'"stop":false'*) echo "${WDT_START_STATUS:-offline}"; exit 0 ;; esac
echo "${WDT_STATUS:-running}"
''',
        "jsonfilter": '#!/bin/sh\ncat\n',
        "logger": '#!/bin/sh\necho "log $*" >> "$TEST_ROOT/calls"\n',
        "sleep": '#!/bin/sh\n[ "$1" = 5 ]\n',
        "reboot": '#!/bin/sh\necho unexpected-reboot >> "$TEST_ROOT/calls"\nexit 1\n',
    }
    for name, body in scripts.items():
        path = tmp_path / name
        path.write_text(body)
        path.chmod(0o755)
    monitor = tmp_path / "monitor"
    monitor.write_text((ROOT / "integration/ask-recovery-monitor").read_text().replace(
        "/proc/uptime", str(uptime)))
    def monitor_run(platform, sequence):
        uptime.write_text("0.0 0.0\n")
        (tmp_path / "probed").unlink(missing_ok=True)
        log.write_text("")
        result = run_process(["sh", str(monitor), platform], env={**env, "HEALTH_SEQ": sequence},
                             capture_output=True, timeout=5)
        return result, log.read_text()

    for platform in ("systemd", "openwrt"):
        # A failing datapath resets on its third consecutive miss, having
        # fed the watchdog through the first two.
        result, calls = monitor_run(platform, "0 1")
        assert result.returncode == 1, result.stderr
        assert calls.count("ask health") == 4 and calls.count("ask recovery-clear") == 1, calls
        assert calls.count("health check failed") == 2 and "unexpected-reboot" not in calls
        # No probe result resets at once: the datapath has no failure only a
        # reboot clears, so any status but success is a miss like another.
        result, other = monitor_run(platform, "0 2")
        assert result.returncode == 1 and other.count("ask health") == 4, other
        assert other.count("health check failed") == 2, other
        # A probe still waiting on RTNL within its bound (75) is no miss: it
        # forgives the misses before it as a success does, but proves too
        # little to clear the budget on.
        result, waiting = monitor_run(platform, "75 1 1 75 1 1 1")
        assert result.returncode == 1 and waiting.count("ask health") == 7, waiting
        assert waiting.count("health check failed") == 4, waiting
        assert "ask recovery-clear" not in waiting, waiting
        # Misses that a successful probe interrupts are forgiven, and the
        # budget is cleared only on a successful probe.
        result, recovered = monitor_run(platform, "1 1 0 1 1 2")
        assert result.returncode == 1 and recovered.count("ask health") == 6, recovered
        assert recovered.count("health check failed") == 4
        assert recovered.count("ask recovery-clear") == 1
        lines = recovered.splitlines()
        cleared = lines.index("ask recovery-clear")
        assert sum(line == "ask health" for line in lines[:cleared]) == 3, recovered
        if platform == "systemd":
            assert "notify --ready WATCHDOG=1" in calls
            assert "ask recovery-failed" not in calls  # the unit's reboot unit records it
        else:
            assert '"magicclose":false,"stop":true' in calls
            assert "ask recovery-failed" in calls

    # Model rc.common's discarded start_service status: service_started must
    # still reject unavailable watchdogs and an exhausted recovery budget.
    init = ROOT / "integration/openwrt/ask-recovery"
    state = tmp_path / "state"
    # The script's own path is fixed, so the state is moved after sourcing it.
    source = f". '{init}'\nSTATE='{state}'\n"
    wrapper = source + '''
procd_open_instance() { echo "instance opened $1" >> "$TEST_ROOT/calls"; }
procd_set_param() { echo "param $*" >> "$TEST_ROOT/calls"; }
procd_close_instance() { :; }
service_running() { return 0; }
start_service
true
service_started
'''
    for status, arm, start, allowed in [("running", "0", "offline", True), ("running", "2", "offline", False),
                                       ("offline", "0", "offline", False), ("offline", "0", "running", True)]:
        log.write_text("")
        result = run_process(["sh", "-c", wrapper],
                                env={**env, "WDT_STATUS": status, "ARM_STATUS": arm, "WDT_START_STATUS": start},
                                capture_output=True, timeout=5)
        assert (result.returncode == 0) == allowed, result.stderr
        assert ("instance opened monitor" in log.read_text()) == allowed
        # A spent budget schedules its one retry, a day out, and says so;
        # nothing else does.
        exhausted = status == "running" and arm == "2"
        assert ("instance opened retry" in log.read_text()) == exhausted
        if exhausted:
            assert "sleep 86400 && { ask-flowtable recovery-retry ||" in log.read_text()
        expected = "armed" if allowed else "exhausted" if exhausted else "unavailable"
        assert state.read_text().strip() == expected
        if status == "running":
            assert '"stop":false' not in log.read_text()
    # "armed" waits for the monitor procd runs: none running, none claimed.
    log.write_text("")
    result = run_process(["sh", "-c", wrapper.replace("service_running() { return 0; }",
                                                      "service_running() { return 1; }")],
                         env=env, capture_output=True, timeout=5)
    assert result.returncode != 0 and state.read_text().strip() == "unavailable", state.read_text()

    # Only a shutdown refunds, and only of a datapath that still passes its
    # health check -- not one whose RTNL has yet to answer (75), no miss but
    # no proof; a plain stop or restart leaves the budget unwritten and
    # records only "stopped". A refund that fails is logged.
    for action, health, refunded in [("shutdown", "0", True), ("shutdown", "1", False), ("shutdown", "75", False),
                                     ("stop", "0", False), ("restart", "0", False)]:
        log.write_text("")
        result = run_process(["sh", "-c", source + f"action={action}\nstop_service"],
                             env={**env, "HEALTH_SEQ": health}, capture_output=True, timeout=5)
        assert result.returncode == 0, result.stderr
        assert ("ask recovery-clean" in log.read_text()) == refunded, (action, health, log.read_text())
        assert state.read_text().strip() == "stopped"
    log.write_text("")
    (tmp_path / "probed").unlink(missing_ok=True)
    result = run_process(["sh", "-c", source + "action=shutdown\nstop_service"],
                         env={**env, "HEALTH_SEQ": "0", "CLEAN_STATUS": "1"},
                         capture_output=True, timeout=5)
    assert result.returncode == 0 and "could not refund" in log.read_text(), log.read_text()

    # Root writes the state into a directory only root can write, at the
    # script's own path: the environment does not choose it.
    shown = run_process(["sh", "-c", f". '{init}'\nprintf %s \"$STATE\""],
                        env={**env, "ASK_RECOVERY_STATE": str(tmp_path / "elsewhere")},
                        capture_output=True, text=True, timeout=5)
    assert shown.stdout == "/var/run/ask-recovery.state", shown
    # It is replaced whole, never rewritten in place: a reader sees one
    # state or the next and never an empty file, a link at the path is
    # replaced rather than followed, nothing is left beside it, and a UI
    # that is not root can still read it.
    run = tmp_path / "run"
    run.mkdir()
    victim = tmp_path / "victim"
    victim.write_text("keep\n")
    placed = run / "ask-recovery.state"
    placed.symlink_to(victim)
    in_run = f". '{init}'\nSTATE='{placed}'\n"
    result = run_process(["sh", "-c", in_run + "action=stop\nstop_service"], env=env,
                         capture_output=True, timeout=5)
    assert result.returncode == 0, result.stderr
    assert victim.read_text() == "keep\n"
    assert not placed.is_symlink() and placed.read_text() == "stopped\n"
    assert stat.S_IMODE(placed.stat().st_mode) == 0o644
    assert [p.name for p in run.iterdir()] == [placed.name]
    before = placed.stat().st_ino
    run_process(["sh", "-c", in_run + "action=stop\nstop_service"], env=env, timeout=5)
    assert placed.stat().st_ino != before and placed.read_text() == "stopped\n"
    assert [p.name for p in run.iterdir()] == [placed.name]


def test_systemd_units_parse(tmp_path):
    """systemd accepts every shipped unit: syntax, specifiers and the `$$`
    escapes in the shutdown refund. The binaries they name are not on this
    host, which is the one complaint allowed."""
    if not shutil.which("systemd-analyze"):
        pytest.skip("systemd-analyze is not installed")
    units = sorted((ROOT / "integration/systemd").glob("*.service")) + \
        sorted((ROOT / "integration/systemd").glob("*.timer"))
    for unit in units:
        shutil.copy(unit, tmp_path / unit.name)
    result = run_process(["systemd-analyze", "verify", "--man=no",
                          *[str(tmp_path / unit.name) for unit in units]],
                         capture_output=True, text=True, timeout=30)
    complaints = [line for line in (result.stdout + result.stderr).splitlines()
                  if line.strip() and "is not executable" not in line]
    assert not complaints, complaints


def test_systemd_refund_gate(tmp_path):
    """The budget unit's ExecStop, run as systemd runs it once `$$` is
    unescaped: a refund only while the system is stopping and the datapath
    passes its health check."""
    import re
    unit = (ROOT / "integration/systemd/ask-recovery-budget.service").read_text()
    command = re.search(r"^ExecStop=-/bin/sh -c '(.*)'$", unit, re.M).group(1).replace("$$", "$")
    calls = tmp_path / "calls"
    for name, body in {
        "systemctl": '#!/bin/sh\n[ "$1" = is-system-running ] && echo "$SYSTEM_STATE"\n',
        "ask-flowtable": '#!/bin/sh\necho "ask $*" >> "$TEST_ROOT/calls"\n'
                         '[ "$1" = health ] && exit "$HEALTH"\nexit 0\n',
    }.items():
        (tmp_path / name).write_text(body)
        (tmp_path / name).chmod(0o755)
    command = command.replace("/usr/sbin/ask-flowtable", str(tmp_path / "ask-flowtable"))
    for state, health, refunded in [("stopping", "0", True), ("stopping", "1", False), ("stopping", "75", False),
                                    ("running", "0", False), ("degraded", "0", False)]:
        calls.write_text("")
        run_process(["sh", "-c", command],
                    env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
                         "TEST_ROOT": str(tmp_path), "SYSTEM_STATE": state, "HEALTH": health},
                    capture_output=True, timeout=5)
        assert ("ask recovery-clean" in calls.read_text()) == refunded, (state, health, calls.read_text())


def unit_directives(path):
    """(section, key, value) for each of a unit file's directives, in order."""
    section, directives = None, []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            section = line.strip("[]")
            continue
        assert not line.endswith("\\"), line  # none of ours continues a line
        key, value = line.split("=", 1)
        directives.append((section, key.strip(), value.strip()))
    return directives


def reboot_requested(directives, result, calls):
    """Whether the monitor's unit, ended with $SERVICE_RESULT `result`, asked
    for the reset, by systemd's contract: OnFailure= starts its units whenever
    the unit fails -- ends with any result but success -- and ExecStopPost=
    asks for it itself (`calls`: what it ran systemctl with)."""
    on_failure = " ".join(v for _, k, v in directives if k == "OnFailure").split()
    return (result != "success" and REBOOT_UNIT in on_failure) or \
        f"start --no-block {REBOOT_UNIT}" in calls


# How the monitor's unit can end ($SERVICE_RESULT), and whether that is the
# monitor's own failure, which resets the board: it gave up on the datapath
# (exit-code, ready or not yet), hung (watchdog) or was killed (signal,
# core-dump, oom-kill). A stop or restart that outlasted its timeout is none
# (timeout), nor is a start that timed out before the monitor was ready, broke
# the readiness protocol, could not be spawned or was refused, which kept ASK's
# hardware off (timeout, protocol, resources, start-limit-hit), nor an
# ExecCondition= the unit does not have (exec-condition) (A497).
MONITOR_ENDS = {"success": False, "timeout": False, "protocol": False, "resources": False,
                "start-limit-hit": False, "exec-condition": False, "exit-code": True,
                "signal": True, "core-dump": True, "watchdog": True, "oom-kill": True}


def test_systemd_monitor_resets_on_its_own_failure_only(tmp_path):
    """Every way the monitor's unit can end, through the unit as systemd runs
    it: its ExecStopPost= commands with $SERVICE_RESULT set and `$$`
    unescaped, and OnFailure= taken at its word. Only the monitor's own
    failure asks for the reset; an operator's stop or restart that a child
    asleep in rtnl_lock() timed out cost a reset and a recovery attempt. A
    stop signals the monitor alone, so it does not wait for that child."""
    directives = unit_directives(RECOVERY_UNIT)
    assert ("Service", "KillMode", "process") in directives
    stop_post = [v for _, k, v in directives if k == "ExecStopPost"]
    calls = tmp_path / "calls"
    (tmp_path / "systemctl").write_text('#!/bin/sh\necho "$*" >> "$TEST_ROOT/calls"\n')
    (tmp_path / "systemctl").chmod(0o755)
    for result, resets in MONITOR_ENDS.items():
        calls.write_text("")
        for command in stop_post:
            argv = [arg.replace("$$", "$") for arg in shlex.split(command.lstrip("-@+!:"))]
            ran = run_process(argv, env={**os.environ, "PATH": f"{tmp_path}:{os.environ['PATH']}",
                                         "TEST_ROOT": str(tmp_path), "SERVICE_RESULT": result,
                                         "EXIT_CODE": "exited", "EXIT_STATUS": "1"},
                              capture_output=True, text=True, timeout=5)
            assert ran.returncode == 0, (result, ran.stderr)
        assert reboot_requested(directives, result, calls.read_text()) == resets, (result, calls.read_text())


# The monitor as its unit sees it. It leaves behind a child that systemd cannot
# end in time, as the probe's RTNL waiter is: asleep in rtnl_lock() however
# long RTNL takes, it acts on no signal until it wakes, and one ignoring
# SIGTERM keeps a stop that waits for it waiting as long. Then it runs on, gives
# up (three misses: exit 1) or hangs (feeds the watchdog no more).
STAND_IN_MONITOR = r'''#!/bin/sh
sh -c 'trap "" TERM; echo $$ >> "$1"; exec sleep 600' sh "$TEST_ROOT/children" &
systemd-notify --ready
case "$MONITOR" in
fail) sleep 0.3; exit 1 ;;
hang) exec sleep 600 ;;
esac
while :; do systemd-notify WATCHDOG=1; sleep 0.2; done
'''


def manager():
    """The systemd manager that answers here to run transient units, as its
    systemctl/systemd-run scope arguments and the runtime directory it finds
    unit files in; None if none does. As root -- a release run takes the whole
    suite under sudo, where root has no user manager -- the system manager;
    otherwise the user's."""
    if not shutil.which("systemd-run") or not shutil.which("systemctl"):
        return None
    if os.geteuid() == 0:
        scope, units = [], Path("/run/systemd/system")
    elif os.environ.get("XDG_RUNTIME_DIR"):
        scope, units = ["--user"], Path(os.environ["XDG_RUNTIME_DIR"]) / "systemd/user"
    else:
        return None
    state = run_process(["systemctl", *scope, "is-system-running"], capture_output=True,
                        text=True, timeout=10)
    return (scope, units) if state.stdout.strip() in {"running", "degraded"} else None


def test_systemd_monitor_stops_cleanly_past_an_unkillable_child(tmp_path):
    """The shipped monitor unit's service settings, run by a systemd manager
    (the user's, or the system's as root) around a stand-in monitor. A restart
    and a stop with a child the manager cannot end in time -- the RTNL waiter
    -- end clean, with no reset asked for, and leave the child to finish as the
    waiter must; the monitor giving up or hanging still asks for one (A497).
    The reset unit reboots: a stand-in with its own name takes its place in
    OnFailure= and ExecStopPost=, and only records that it ran -- started by
    OnFailure=, with the result the unit ended on, which only a unit it starts
    is given."""
    answered = manager()
    if not answered:
        pytest.skip("no systemd manager to run transient units in")
    scope, found = answered
    directives = unit_directives(RECOVERY_UNIT)
    tag = f"ask-recovery-test-{os.getpid()}"
    reboot = f"{tag}-reboot.service"
    monitor, children, requests = tmp_path / "monitor", tmp_path / "children", tmp_path / "requests"
    monitor.write_text(STAND_IN_MONITOR)
    monitor.chmod(0o755)
    # ExecStopPost='s systemctl, run in the same manager: a unit of its to start.
    (tmp_path / "systemctl").write_text(
        f'#!/bin/sh\nexec {shutil.which("systemctl")} {" ".join(scope)} "$@"\n')
    (tmp_path / "systemctl").chmod(0o755)
    # A unit file the manager finds there when OnFailure= first names it.
    made = not found.exists()
    found.mkdir(parents=True, exist_ok=True)
    (found / reboot).write_text(
        "[Service]\nType=oneshot\n"
        f"ExecStart=/bin/sh -c 'echo \"requested:$$MONITOR_SERVICE_RESULT\" >> \"{requests}\"'\n")
    units = []

    def text(path):
        return path.read_text() if path.exists() else ""

    def pids():
        return [int(pid) for pid in text(children).split()]

    def start(mode, watchdog=None):
        """The unit, ready, its monitor in `mode`."""
        unit = f"{tag}-{mode}.service"
        units.append(unit)
        settings = [f"OnFailure={v.replace(REBOOT_UNIT, reboot)}"
                    for section, k, v in directives if section == "Unit" and k == "OnFailure"]
        for section, key, value in directives:
            if section == "Service" and key != "ExecStart":
                if key == "WatchdogSec" and watchdog:
                    value = watchdog
                settings.append(f"{key}={value.replace(REBOOT_UNIT, reboot)}")
        settings += [f'Environment="PATH={tmp_path}:/usr/local/bin:/usr/bin:/bin"',
                     f'Environment="TEST_ROOT={tmp_path}"', f"Environment=MONITOR={mode}"]
        run_process(["systemd-run", *scope, "--quiet", f"--unit={unit}",
                     *[arg for setting in settings for arg in ("-p", setting)], str(monitor)],
                    check=True, timeout=30)
        return unit

    def requested(timeout):
        """The reset requests made by the time one is, or `timeout` ends."""
        deadline = time.monotonic() + timeout
        while not text(requests) and time.monotonic() < deadline:
            time.sleep(0.05)
        return text(requests).split()

    def show(unit):
        shown = run_process(["systemctl", *scope, "show", unit, "-p", "ActiveState", "-p", "Result"],
                            capture_output=True, text=True, check=True, timeout=30).stdout
        return dict(line.split("=", 1) for line in shown.splitlines())

    try:
        for mode, watchdog, result in (("fail", None, "exit-code"), ("hang", "2s", "watchdog")):
            requests.write_text("")
            unit = start(mode, watchdog)
            asked = requested(10)
            assert len(asked) == 1 and asked[0] in {"requested:", f"requested:{result}"}, (mode, asked)
            assert show(unit) == {"ActiveState": "failed", "Result": result}, show(unit)
        requests.write_text("")
        before = len(pids())
        unit = start("run")
        run_process(["systemctl", *scope, "restart", unit], check=True, timeout=30)
        run_process(["systemctl", *scope, "stop", unit], check=True, timeout=30)
        assert show(unit) == {"ActiveState": "inactive", "Result": "success"}, show(unit)
        # OnFailure= would have queued its start by the time stop returned.
        assert requested(1) == [], text(requests)
        deadline = time.monotonic() + 5
        while len(pids()) < before + 2:
            assert time.monotonic() < deadline, pids()
            time.sleep(0.05)
        left = pids()[before:]
        assert all(Path(f"/proc/{pid}").exists() for pid in left), left
    finally:
        for pid in pids():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        for unit in [*units, reboot]:
            run_process(["systemctl", *scope, "stop", unit], capture_output=True, timeout=30)
            run_process(["systemctl", *scope, "reset-failed", unit], capture_output=True, timeout=30)
        (found / reboot).unlink(missing_ok=True)
        if made:
            try:
                found.rmdir()
            except OSError:
                pass
