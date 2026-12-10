"""Common pytest reporting and hardware ownership for every ASK suite."""

import importlib.metadata
import json
import os
import random
import tempfile
import time
from pathlib import Path

import pytest

from ask_orch import kernel_line, release
from ask_orch.artifacts import artifact_dir, prune_runs, record, runs_root
from ask_orch.lifecycle import bench_lock
from ask_orch.provenance import checkout


def pytest_addoption(parser):
    parser.addoption(
        "--release",
        action="store_true",
        help="require hardware capabilities and reject unexpected skips",
    )
    parser.addoption(
        "--release-run", choices=sorted(release.MATRIX),
        help="run one release matrix entry exactly as declared and record it in the ledger "
             "(implies --release)",
    )
    parser.addoption(
        "--module-order-seed", type=int,
        help="shuffle modules reproducibly while preserving each module's test order "
             "(hardware runs pick a seed at random by default)",
    )
    parser.addoption(
        "--fixed-order", action="store_true",
        help="run modules in collection order instead of a random one",
    )


@pytest.hookimpl(tryfirst=True)
def pytest_configure(config):
    config._ask_broken = None
    config._ask_failed = set()
    # Every run is about one kernel line: its sources, its build tree, and
    # the DUT image the preflight expects.
    try:
        config._ask_line = kernel_line.current()
    except ValueError as error:
        raise pytest.UsageError(str(error)) from None
    if hasattr(config, "workerinput"):
        config._ask_run_dir = Path(config.workerinput["ask_run_dir"])
        os.environ["ASK_TEST_RUN_DIR"] = str(config._ask_run_dir)
        return
    run = config.getoption("--release-run")
    if run:
        config.option.release = True
        # The matrix variables select what an entry covers, and the gates
        # what it proves: a run with any of them other than declared would
        # count as an entry it is not.
        wrong = [name for name in release.variables()
                 if os.environ.get(name) != release.MATRIX[run].env.get(name)]
        if wrong or release.overrides(os.environ):
            raise pytest.UsageError(
                f"release run {run} needs "
                + ", ".join(f"{name}={release.MATRIX[run].env.get(name) or '(unset)'}" for name in wrong)
                + (", " if wrong and release.overrides(os.environ) else "")
                + ", ".join(f"{name} unset" for name in release.overrides(os.environ))
                + "; use make test-release RUN=" + run)
    config._ask_started = time.time()
    root = runs_root()
    root.mkdir(parents=True, exist_ok=True)
    prune_runs(root, keep_days=float(os.environ.get("ASK_TEST_ARTIFACT_DAYS", "3")),
               keep_runs=10, min_free=4 << 30)
    config._ask_run_dir = Path(
        tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=root)
    )
    os.environ["ASK_TEST_RUN_DIR"] = str(config._ask_run_dir)
    if not config.option.xmlpath:
        config.option.xmlpath = str(config._ask_run_dir / "junit.xml")
    versions = {
        d.metadata["Name"]: d.version for d in importlib.metadata.distributions()
    }
    source = config._ask_source = checkout(Path(__file__).resolve().parents[2])
    # Only bench settings: credentials and unrelated environment variables
    # never belong in a distributable test report.
    settings = {
        key: os.environ[key]
        for key in (
            "ASK_TARGET_IP",
            "ASK_TARGET_DEV",
            "ASK_TARGET_AGENT_DEV",
            "ASK_TARGET_LAN_IF",
            "ASK_TARGET_WAN_IF",
            "ASK_LAN_VM",
            "ASK_LAN_NIC",
            "ASK_WAN_IP",
            "ASK_WAN_IPERF_IP",
            "ASK_WAN_INJECT_IF",
            "ASK_LINE",
            "ASK_KERNEL_SOURCE",
            "ASK_FLOWTABLE_BASELINE",
            *release.variables(),
            *release.overrides(os.environ),
        )
        if os.environ.get(key)
    }
    record(
        "environment",
        {
            "revision": source["revision"],
            "checkout": source,
            "line": config._ask_line,
            "packages": versions,
            "bench": settings,
            "release": config.getoption("--release"),
            "release_run": run,
        },
        nodeid="session",
    )


@pytest.hookimpl(optionalhook=True)
def pytest_configure_node(node):
    node.workerinput["ask_run_dir"] = str(node.config._ask_run_dir)


@pytest.hookimpl(wrapper=True, tryfirst=True)
def pytest_collection_modifyitems(config, items):
    for item in items:
        suite = Path(item.path).parent.name
        item.add_marker("host" if suite == "host_tests" else "hardware")
        if suite == "startup_tests":
            item.add_marker("destructive")
        if item.path.name == "smoke.py":
            item.add_marker("smoke")
        if "pppoe_rig" in item.fixturenames:
            item.add_marker(pytest.mark.requires("pppd"))
        if "smcrouted" in item.fixturenames:
            item.add_marker(pytest.mark.requires("smcrouted"))
        if item.path.name.startswith("profile_") or item.path.name in {
            "flowtable_churn.py",
            "ipsec_vlan_iperf_probe.py",
            "reassembly_storm.py",
            "ipv6_reassembly_storm.py",
            "tcp_collapse_storm.py",
        }:
            item.add_marker("slow")
        if (
            (item.path.name == "flowtable_offload.py"
             and getattr(item, "originalname", None) == "test_cdx_unload")
            or item.path.name == "flowtable_unregister.py"
        ):
            item.add_marker("destructive")
        if item.path.name == "flowtable_churn.py":
            # Churn requires both a minimum soak and a complete tuple rotation.
            # UART round trips can make the latter longer than the soak. Leave
            # an hour for that coverage, including setup, drain and leak scans.
            item.add_marker(
                pytest.mark.timeout(
                    max(3600, int(os.environ.get("ASK_FLOWTABLE_CHURN_SECONDS", "900")) + 420),
                    func_only=True,
                )
            )
    # pytest applies -k/-m inside this hook. Mark first; validate only the
    # remaining selection so `-m host -n auto` never reserves the bench.
    result = yield
    # An explicit case -- a soak, a diagnostic run in one chosen mode, or a
    # lifecycle that needs a fresh boot afterwards -- belongs to a run only
    # when its variable selects it. Leaving it out is a selection, not a
    # skip, so a release run, which fails every skip, can still cover the
    # rest of the suite; the summary names each case left out.
    explicit = []
    for item in items:
        marker = item.get_closest_marker("explicit")
        if marker and os.environ.get(marker.args[0]) not in marker.args[1:]:
            explicit.append(item)
    if explicit:
        config.hook.pytest_deselected(items=explicit)
        left_out = set(explicit)
        items[:] = [item for item in items if item not in left_out]
    config._ask_explicit = [
        {"nodeid": item.nodeid, "variable": marker.args[0],
         "values": list(marker.args[1:]), "reason": marker.kwargs.get("reason", "")}
        for item in explicit
        for marker in [item.get_closest_marker("explicit")]
    ]
    if run := config.getoption("--release-run"):
        _release_selection(config, items, run)
    seed = config.getoption("--module-order-seed")
    # A state one module leaves behind for the next is only found by
    # changing who comes next, so every bench run draws a new order. Host
    # runs keep theirs: xdist workers must all collect the same one.
    if (seed is None and not config.getoption("--fixed-order")
            and any(item.get_closest_marker("hardware") for item in items)):
        seed = random.SystemRandom().randrange(1 << 32)
    config._ask_order_seed = seed
    if seed is not None:
        modules = {}
        for item in items:
            modules.setdefault(item.path, []).append(item)
        groups = list(modules.values())
        random.Random(seed).shuffle(groups)
        items[:] = [item for group in groups for item in group]
    record("selection", {"module_order_seed": seed,
                         "nodeids": [item.nodeid for item in items],
                         "explicit_not_selected": config._ask_explicit}, nodeid="session")
    if any(item.get_closest_marker("hardware") for item in items):
        if getattr(config.option, "numprocesses", None) or hasattr(
            config, "workerinput"
        ):
            raise pytest.UsageError(
                "hardware tests require one runner; use test-host for parallel host tests"
            )
    return result


def _release_selection(config, items, run):
    """A release run selects its entry exactly: the declared paths, nothing
    narrowed, every explicit case it leaves out run by another entry or
    waived, and either only cases that end their boot or none of them."""
    problems = []
    given = []
    for arg in config.args:
        path, sep, rest = arg.partition("::")
        resolved = (Path(config.invocation_params.dir) / path).resolve()
        given.append(os.path.relpath(resolved, release.TOOLS) + sep + rest)
    if sorted(given) != sorted(release.paths(run)):
        problems.append(f"selects {given}, not {release.paths(run)}")
    narrowed = [option for option in ("keyword", "markexpr", "deselect", "lf", "failedfirst",
                                      "newfirst", "stepwise")
                if getattr(config.option, option, None)]
    if narrowed:
        problems.append("narrows the selection with " + ", ".join(narrowed))
    for nodeid in release.uncovered(run, config._ask_explicit):
        problems.append(f"leaves out {nodeid}, which no other entry runs")
    ending = [item for item in items if item.get_closest_marker("destructive")]
    if ending and len(ending) != len(items):
        problems.append("mixes cases that end their boot with cases that need it: "
                        + ", ".join(item.nodeid for item in ending))
    if not items:
        problems.append("selects no case")
    if problems:
        raise pytest.UsageError(f"release run {run} " + "; ".join(problems))


@pytest.fixture(scope="session", autouse=True)
def hardware_bench(request):
    if not any(item.get_closest_marker("hardware") for item in request.session.items):
        yield
        return
    required = {"ASK_TARGET_DEV"}
    if any(Path(item.path).parent.name == "tests" for item in request.session.items):
        required.update(
            {"ASK_WAN_IPERF_IP", "ASK_LAN_VM", "ASK_LAN_NIC"}
        )
    if any(
        item.get_closest_marker("hardware")
        and any(
            group in item.path.name
            for group in ("mcast", "mroute", "multicast", "profile")
        )
        for item in request.session.items
    ):
        required.add("ASK_WAN_INJECT_IF")
    missing = sorted(key for key in required if not os.environ.get(key))
    if missing:
        pytest.fail(
            "missing bench settings: "
            + ", ".join(missing)
            + "; configure .ask-test.mk from .ask-test.mk.example or export ASK_* variables"
        )
    resources = ["serial:" + os.path.realpath(os.environ["ASK_TARGET_DEV"])]
    if os.environ.get("ASK_TARGET_AGENT_DEV"):
        resources.append("serial:" + os.path.realpath(os.environ["ASK_TARGET_AGENT_DEV"]))
    resources.extend(
        prefix + os.environ[key]
        for key, prefix in (
            ("ASK_TARGET_IP", "dut:"),
            ("ASK_LAN_VM", "lan:"),
            ("ASK_WAN_IPERF_IP", "wan:"),
        )
        if os.environ.get(key)
    )
    with bench_lock(resources):
        yield


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item):
    if item.get_closest_marker("hardware"):
        if item.config._ask_broken:
            pytest.skip("bench requires recovery: " + item.config._ask_broken)


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(item, call):
    report = yield
    if (
        report.skipped
        and item.config.getoption("--release")
        and not item.config._ask_broken
        and not getattr(report, "wasxfail", None)
    ):
        report.outcome = "failed"
        report.longrepr = (
            f"release run cannot skip required coverage: {report.longrepr}"
        )
    item._ask_failed = getattr(item, "_ask_failed", False) or report.failed
    if report.failed:
        item.config._ask_failed.add(item.nodeid)
    if (
        report.failed
        and report.when in {"setup", "teardown"}
        and item.get_closest_marker("hardware")
    ):
        item.config._ask_broken = item.nodeid
    # A destructive case ends its boot however it went, and nothing after it
    # in this session may use that boot.
    if (report.when == "teardown" and item.get_closest_marker("destructive")
            and item.get_closest_marker("hardware") and not item.config._ask_broken):
        item.config._ask_broken = item.nodeid
    path = artifact_dir(item.nodeid)
    report.user_properties.append(("artifacts", str(path)))
    record(
        report.when,
        {
            "nodeid": item.nodeid,
            "phase": report.when,
            "outcome": report.outcome,
            "duration_s": report.duration,
            "failure": str(report.longrepr) if report.longrepr else None,
            "sections": report.sections,
        },
        nodeid=item.nodeid,
    )
    return report


def pytest_sessionfinish(session, exitstatus):
    """A release run's outcome goes to the ledger with the kernel line, boot
    and image it ran on, as the session's DUT records left them."""
    config = session.config
    run = config.getoption("--release-run")
    # A refused invocation ran nothing, and a collection proves nothing.
    if (not run or hasattr(config, "workerinput") or config.option.collectonly
            or exitstatus == pytest.ExitCode.USAGE_ERROR):
        return

    def load(name):
        try:
            return json.loads((artifact_dir("session") / f"{name}.json").read_text())
        except (FileNotFoundError, ValueError):
            return {}

    release.append(release.ledger_path(config._ask_run_dir.parent), {
        "run": run,
        "revision": config._ask_source["revision"],
        "checkout": config._ask_source["sha256"],
        "line": config._ask_line,
        "started": config._ask_started,
        "finished": time.time(),
        "exitstatus": int(exitstatus),
        "selected": len(session.items),
        "failed": sorted(config._ask_failed),
        "boot_id": load("dut").get("boot_id"),
        "image": load("firmware").get("image"),
        "run_dir": str(config._ask_run_dir),
    })


def _order_line(config):
    seed = getattr(config, "_ask_order_seed", None)
    return None if seed is None else f"module order: seed {seed} (repeat with --module-order-seed={seed})"


def pytest_report_collectionfinish(config):
    return _order_line(config)


def pytest_terminal_summary(terminalreporter):
    for case in getattr(terminalreporter.config, "_ask_explicit", []):
        terminalreporter.write_line(
            f"explicit case not selected: {case['nodeid']} "
            f"({case['variable']}={'|'.join(case['values'])}: {case['reason']})")
    terminalreporter.write_line(f"Artifacts: {terminalreporter.config._ask_run_dir}")
    if line := _order_line(terminalreporter.config):
        terminalreporter.write_line(line)


def _duration(seconds):
    if seconds < 60:
        return f"{seconds:.1f}s"
    minutes, seconds = divmod(int(seconds), 60)
    if minutes < 60:
        return f"{minutes}m{seconds:02d}s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours}h{minutes:02d}m"


_elapsed = {}
_latest = None


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_logreport(report):
    """Time each test across its phases, ahead of the terminal reporter
    printing its line, so that line can carry it."""
    global _latest
    _elapsed[report.nodeid] = _elapsed.get(report.nodeid, 0.0) + report.duration
    _latest = report.nodeid


@pytest.hookimpl(trylast=True)
def pytest_sessionstart(session):
    """With console_output_style = count, a verbose line ends in the test's
    time as well as its place in the run: `PASSED  41.2s [ 27/514]`. pytest
    offers the time or the count but not both, so its count is extended
    here; the column keeps the reporter's colour, green while every test
    passes. It reaches into the reporter's private progress API, which a
    pytest upgrade has to keep in view."""
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is None or reporter._show_progress_info != "count" or reporter.verbosity <= 0:
        return
    count = reporter._get_progress_information_message

    def message():
        return f" {_duration(_elapsed.get(_latest, 0.0))}{count()}"

    reporter._get_progress_information_message = message
