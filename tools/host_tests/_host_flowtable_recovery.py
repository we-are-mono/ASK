"""Shared support for flowtable recovery."""

import json
import os
import re
import shutil
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import pytest
from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]
ENGINE = ROOT / "flowtable/src"
# What `ask-flowtable health` exits with while RTNL has yet to answer its
# request, within the bound it may take: no miss, and no proof either.
RTNL_WAITING = 75
POLICY = "enabled yes\ndevices eth3 eth4\nscope any\n"
AUTO = "enabled yes\ndevices auto\nscope any\n"


@pytest.fixture
def controller(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    replacements = {
        "/run/ask-flowtable": str(tmp_path),
        "/proc/ask_flowtable/status": str(tmp_path / "backend"),
        "/proc/ask_flowtable/stats": str(tmp_path / "stats"),
        "/proc/ask_flowtable/qos_ports": str(tmp_path / "qos_ports"),
        "/proc/ask_flowtable/qos_classes": str(tmp_path / "qos_classes"),
        "/proc/sys/kernel/random/boot_id": str(tmp_path / "boot_id"),
        "/sys/module/cdx": str(tmp_path / "cdx"),
        "/proc/sys/net/core/rtnl_hold_ms": str(tmp_path / "rtnl_hold_ms"),
        "/sys/module/ask_flowtable/parameters/multicast": str(tmp_path / "multicast"),
        "/sys/module/ask_flowtable/parameters/qos_mark_mask": str(tmp_path / "qos_mark_mask"),
        "/sys/module/ask_flowtable/parameters/route_mark_mask": str(tmp_path / "route_mark_mask"),
        "/run/ask-flowtable/policy.lock": str(tmp_path / "lock"),
        "/run/ask-flowtable/paused": str(tmp_path / "paused"),
        "/etc/ask/offload.conf": str(tmp_path / "policy"),
        "/run/ask-flowtable/daemon.lock": str(tmp_path / "daemon.lock"),
        "/run/ask-flowtable/service.lock": str(tmp_path / "service.lock"),
        "/run/ask-flowtable/control.lock": str(tmp_path / "control.lock"),
        "/run/ask-flowtable/service.sock": str(tmp_path / "service.sock"),
        "/run/ask-flowtable/worker.pid": str(tmp_path / "daemon.pid"),
        "/run/ask-flowtable/supervisor.pid": str(tmp_path / "supervisor.pid"),
        "/dev/log": str(tmp_path / "log.sock"),
        "/dev/console": str(tmp_path / "console"),
        # The supervisor's fixed PATH, with the stand-in nft found first.
        "/usr/sbin:/usr/bin:/sbin:/bin": f"{tmp_path}:/usr/sbin:/usr/bin:/sbin:/bin",
    }
    for path in ENGINE.iterdir():
        if path.suffix not in {".h", ".c"}:
            continue
        text = path.read_text()
        for before, after in replacements.items():
            text = text.replace('"' + before + '"', '"' + after + '"')
        (src / path.name).write_text(text)
    # No real host networking mutations or events. A pipe permits intentional
    # event storms as well as a provably quiet network.
    (src / "netlink.c").write_text('''
#include "runtime.h"
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>
int ft_nl_open(void) { return open(getenv("FT_TEST_EVENTS"), O_RDWR | O_NONBLOCK); }
int ft_nl_drain(int fd) { char b[4096]; return read(fd, b, sizeof(b)) > 0; }
''')
    # The up ports are whatever a test last published, eth3 and eth4 until then.
    (src / "enumerate.c").write_text('''
#include "runtime.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int ft_enumerate(struct ft_policy *p) {
    char path[4096], name[FT_IFNAME_MAX + 1];
    FILE *f;
    snprintf(path, sizeof(path), "%s/ports", getenv("FT_TEST_ROOT"));
    p->ndevices = 0;
    if (!(f = fopen(path, "r"))) {
        strcpy(p->devices[0], "eth3"); strcpy(p->devices[1], "eth4");
        return p->ndevices = 2;
    }
    while (p->ndevices < FT_MAX_DEVICES && fscanf(f, "%15s", name) == 1)
        strcpy(p->devices[p->ndevices++], name);
    fclose(f);
    return p->ndevices;
}
''')
    binary = tmp_path / "ask-flowtable"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-O1", "-g",
        "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
        "-fno-pie", "-no-pie", "-DFT_HEALTH_MS=100", "-DFT_RETRY_MIN_MS=50",
        "-DFT_RETRY_MAX_MS=400", "-DFT_DEBOUNCE_MS=20",
        "-DFT_NFT_TIMEOUT_MS=500", "-DFT_NFT_CLEANUP_MS=500",
        "-DFT_SUPERVISOR_MIN_MS=60", "-DFT_SUPERVISOR_MAX_MS=240",
        "-DFT_SUPERVISOR_STABLE_MS=600", "-DFT_SUPERVISOR_STOP_MS=100",
        "-DFT_SERVICE_WAIT_MS=1500", "-DFT_DRAIN_MS=1500",
        "-DFT_HEALTH_TIMEOUT_MS=500", "-DFT_HEALTH_RTNL_MS=3000",
        *map(str, sorted(src.glob("*.c"))), "-o", str(binary),
    ], check=True)
    shutil.copyfile(Path(__file__).with_name("_flowtable_nft.py"), tmp_path / "nft")
    (tmp_path / "nft").chmod(0o755)
    (tmp_path / "cdx/parameters").mkdir(parents=True)
    (tmp_path / "policy").write_text(POLICY)
    # The adapter as loaded: its status and stats files, in the layout the
    # kernel writes them in, its parameters at their defaults, and no port
    # of cdx's in its QoS rows.
    write_backend(tmp_path, **{key: 0 for key in STATUS + QOS_STATUS + STATS},
                  observe=0, mcast_enabled=1, qos_mark_mask=0, route_mark_mask=0)
    for name in QOS_ROWS:
        (tmp_path / name).write_text("")
    os.mkfifo(tmp_path / "events")
    return Controller(tmp_path, binary)


# RTNL as the health probe's RTM_GETLINK meets it, preloaded into the probe:
# each request waits rtnl-delay-ms, and for as long as rtnl-wedged exists,
# before it reaches the kernel, and every request and answer is logged with
# its process and time. A request killed while it waits would still wait in
# a real kernel -- rtnl_lock() sleeps uninterruptibly -- so one asked and
# never answered is a place RTNL still holds for the probe.
RTNL_STAND_IN = r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const char *path(const char *name)
{
    static char buf[4096];
    snprintf(buf, sizeof(buf), "%s/%s", getenv("FT_TEST_ROOT"), name);
    return buf;
}

static void note(const char *what)
{
    struct timespec now;
    char line[96];
    clock_gettime(CLOCK_MONOTONIC, &now);
    int n = snprintf(line, sizeof(line), "%s %ld %lld\n", what, (long)getpid(),
                     (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000);
    int fd = open(path("rtnl-log"), O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0 || write(fd, line, (size_t)n) != n) abort();
    close(fd);
}

static long delay_ms(void)
{
    long ms = 0;
    FILE *f = fopen(path("rtnl-delay-ms"), "r");
    if (f) { if (fscanf(f, "%ld", &ms) != 1) ms = 0; fclose(f); }
    return ms;
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *to, socklen_t tolen)
{
    ssize_t (*real)(int, const void *, size_t, int, const struct sockaddr *, socklen_t) =
        (ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t))
        dlsym(RTLD_NEXT, "sendto");
    if (!to || to->sa_family != AF_NETLINK)
        return real(fd, buf, len, flags, to, tolen);
    note("asked");
    struct timespec tick = {0, 10 * 1000000};
    long waited = 0, delay = delay_ms();
    while (waited < delay || !access(path("rtnl-wedged"), F_OK)) {
        nanosleep(&tick, NULL);
        waited += 10;
    }
    ssize_t n = real(fd, buf, len, flags, to, tolen);
    note("answered");
    return n;
}
'''


@pytest.fixture
def rtnl_stand_in(controller):
    """The controller, its health probe's RTNL requests made through
    RTNL_STAND_IN."""
    c = controller
    source = c.root / "rtnl_stand_in.c"
    source.write_text(RTNL_STAND_IN)
    library = c.root / "rtnl_stand_in.so"
    run_process([os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-O1", "-g", "-Wall", "-Wextra",
                 "-Werror", "-shared", "-fPIC", str(source), "-o", str(library), "-ldl"], check=True)
    # Preloaded ahead of the sanitizer runtime, which then must not insist on
    # coming first.
    c.env = {**c.env, "LD_PRELOAD": str(library),
             "ASAN_OPTIONS": c.env["ASAN_OPTIONS"] + ":verify_asan_link_order=0"}
    yield c
    # Let a request still waiting go, so nothing of the test outlives it.
    (c.root / "rtnl-wedged").unlink(missing_ok=True)
    (c.root / "rtnl-delay-ms").unlink(missing_ok=True)
    deadline = time.monotonic() + 5
    for _, pid, _ in rtnl_log(c):
        while alive(pid) and time.monotonic() < deadline:
            time.sleep(0.02)


def alive(pid):
    """Whether a process is still running: neither gone nor a zombie."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat[stat.rindex(")") + 2] != "Z"


def rtnl_log(c):
    """(what, pid, ms) for each request and answer the stand-in saw."""
    path = c.root / "rtnl-log"
    return [(what, int(pid), int(ms)) for what, pid, ms in
            (line.split() for line in path.read_text().splitlines())] if path.exists() else []


def rtnl_outstanding(c):
    """The process whose request RTNL has not answered, None if none; fails
    unless RTNL never held a place for two of the probe's requests at once:
    each was asked after the last one was answered, by a process that waited
    for its own answer."""
    outstanding = None
    log = rtnl_log(c)
    for what, pid, _ in log:
        if what == "asked":
            assert outstanding is None, f"a second RTNL waiter queued behind {outstanding}: {log}"
            outstanding = pid
        else:
            assert pid == outstanding, log
            outstanding = None
    return outstanding


# The keys the controller reads from /proc/ask_flowtable/status and stats.
STATUS = ("bindings", "entries", "handle_refs", "neighbour_refs", "quarantine", "fatal",
          "invalidated", "bypassed", "restarts", "resume_failures", "mcast_installed",
          "mroute_installed")
STATS = ("installs", "deletes", "rearms", "errors")
# The hardware QoS budget's keys in status, which only `status` reads, beside
# the two row files that describe each port and class.
QOS_STATUS = ("qos_channels", "qos_channels_used", "qos_channels_held", "qos_channels_free",
              "qos_policers", "qos_policers_used", "qos_policers_free", "qos_leaves_per_port",
              "qos_mark_shift", "qos_mark_bits",
              *(f"qos_class_{field}_{part}" for field in
                ("queue", "channel", "policer", "remark", "dscp") for part in ("shift", "bits")))
QOS_ROWS = ("qos_ports", "qos_classes")
# And where each module parameter it reads stands in this tree, as written.
PARAMETERS = {
    "observe": ("cdx/parameters/flowtable_observe", lambda v: "Y" if v else "N"),
    "mcast_enabled": ("multicast", lambda v: "Y" if v else "N"),
    "qos_mark_mask": ("qos_mark_mask", str),
    "route_mark_mask": ("route_mark_mask", str),
}


def write_backend(root, **changes):
    """Change what the fake adapter reports. A status or stats key is
    rewritten in its file, laid out as the kernel lays it out; a parameter in
    its own file."""
    for name, keys in (("backend", STATUS + QOS_STATUS), ("stats", STATS)):
        mine = {k: v for k, v in changes.items() if k in keys}
        if not mine:
            continue
        path = root / name
        fields = {}
        if path.exists():
            fields = {k.strip(): v.strip() for k, v in
                      (line.split(":", 1) for line in path.read_text().splitlines())}
        fields.update({k: str(v) for k, v in mine.items()})
        tmp = path.with_suffix(".update")
        tmp.write_text("".join(f"{k + ':':<36}{v:>12}\n" for k, v in fields.items()))
        tmp.replace(path)
    for key, value in changes.items():
        if key in PARAMETERS:
            name, render = PARAMETERS[key]
            (root / name).write_text(render(value) + "\n")
        else:
            assert key in STATUS + QOS_STATUS + STATS, key


class Controller:
    def __init__(self, root, binary):
        self.root, self.binary = root, binary
        self.env = {**os.environ, "PATH": f"{root}:{os.environ['PATH']}",
                    "FT_TEST_ROOT": str(root), "FT_TEST_EVENTS": str(root / "events"),
                    "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
                    "UBSAN_OPTIONS": "halt_on_error=1"}

    def run(self, *args, check=True):
        result = run_process([str(self.binary), *args], env=self.env,
                                capture_output=True, text=True, timeout=5)
        if check:
            assert result.returncode == 0, result.stderr
        return result

    def status(self):
        return json.loads(self.run("status").stdout)

    def ready(self):
        return self.status()["admission_ready"]

    def wait(self, predicate, timeout=3):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        pytest.fail("controller did not converge; " + (self.root / "daemon.log").read_text())

    def calls(self, verb=None):
        path = self.root / "calls"
        calls = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        return [c for c in calls if verb is None or c["args"][0] == verb]

    def backend(self, **changes):
        write_backend(self.root, **changes)

    def ports(self, *names):
        """Publish the ports `devices auto` finds up."""
        tmp = self.root / "ports.update"
        tmp.write_text(" ".join(names) + "\n")
        tmp.replace(self.root / "ports")

    def log(self):
        return (self.root / "daemon.log").read_text()

    @contextmanager
    def daemon(self):
        with (self.root / "daemon.log").open("a") as log:
            process = subprocess.Popen([str(self.binary), "daemon"], env=self.env,
                                       stdout=log, stderr=log)
            try:
                yield process
            finally:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
                text = (self.root / "daemon.log").read_text()
                assert "AddressSanitizer" not in text and "runtime error:" not in text, text


def statements(call):
    """(verb, devices) for each statement of a device membership update."""
    return [(verb, re.findall(r'"([^"]+)"', names)) for verb, names in
            re.findall(r"^(add|delete) flowtable inet ask_flowtable fast \{.*?devices = \{([^}]*)\}",
                       call["script"], re.M)]


def following(c, ports):
    status = c.status()
    return (sorted(status["devices"] or []) == sorted(ports) and status["admission_ready"]
            and status["backend"]["bindings"] == len(ports))


def relist(c, name, listed):
    """Make nft list a device under another name than the one installed."""
    table = c.root / "table"
    table.write_text(table.read_text().replace(f'"{name}"', f'"{listed}"'))
