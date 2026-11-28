"""What the router's own output and postrouting hooks make of the outer packets
an offload sends in its place, as the flowtable adapter judges it
(ask_flowtable_outer.c), compiled with the rulesets' walks, conntrack and cdx
stood in for. The walks themselves are run on local streams by
xt_port_probe.py (x_tables) and nft_local_probe.py (nf_tables).

WireGuard's sealed frames and a 6o4 or 4o6 tunnel's inserted header are
packets the router itself sends in software, through ip_local_out(), and a
rule at output or postrouting applies to each of them (A472). The adapter asks
the x_tables and nf_tables walks of patch 148 about them as a local stream --
every field known but what each packet carries -- as later packets of the
outer conntrack entry, which it looks up: none, one that translates, one with a
helper, or a netfilter BPF program at either hook keep the offload off whatever
the rules say. For WireGuard it judges every header cdx noted, and gives cdx
the answer with the ruleset it holds under; for a tunnel, admission and the
recheck of an installed direction ask it, and the answer is kept per tunnel
for as long as its ruleset stands and HZ at most.

The other way is the mirror (A498): a WireGuard peer's datagrams, which cdx
steers from the port straight to WireGuard, and a tunnel remote's outer
packets, whose header the classifier strips, cross prerouting and input in
software. The same walks are asked of them as an input stream -- arriving on
the port, no output, later packets of the same outer entry, the reply way
round when the router opened it -- with BPF programs looked for at those two
hooks, and their answers kept apart from the sent packets'.
"""

import os
from pathlib import Path
import re

from ask_orch import kernel_line
from ask_orch.process import run_process

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "cdx/ask_flowtable_outer.c"
HEADER = ROOT / "cdx/cdx_wg.h"


def _patched_struct(patch, name):
    match = re.search(r"^\+struct " + name + r" \{\n(?:\+.*\n)*?\+\};\n", patch, re.M)
    assert match, name
    return "".join(line[1:] + "\n" for line in match.group().splitlines())


def test_the_adapter_judges_the_outer_packets(tmp_path):
    source = SOURCE.read_text()
    body = source[source.index("#include <net/netfilter/nf_conntrack_timeout.h>\n"):]
    body = body[body.index("\n") + 1:]
    header = HEADER.read_text()
    declared = re.search(r"^#define CDX_WG_OUTERS\b.*?^static inline bool cdx_wg_ruleset_eq\(.*?^\}\n",
                         header, re.M | re.S)
    assert declared, "the outer headers' declarations in cdx_wg.h"
    probe = (kernel_line.patches() / "148-netfilter-port-probe.patch").read_text()
    (tmp_path / "flowtable_outer_hooks_types.inc").write_text(
        _patched_struct(probe, "nft_probe_conntrack") + _patched_struct(probe, "nft_port_probe")
        + declared.group())
    (tmp_path / "flowtable_outer_hooks_production.inc").write_text(body)
    binary = tmp_path / "flowtable_outer_hooks"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("flowtable_outer_hooks.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "outer packets judged" in result.stdout


def _code(path):
    return re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S)


def test_admission_and_the_recheck_ask_of_a_tunnel():
    """Admission refuses a tunnel direction the hooks could act on, counted,
    and the recheck of an installed one retires it; a WireGuard registration
    starts the judging, and unload stops it -- after the tc sample's worker,
    on both exit paths. cdx's seal may ask for a pass once WireGuard devices
    can register, every failure past that point unwinding through the exit;
    flowtable.c proves the counter pass pushes the outer entry out."""
    core = _code(ROOT / "cdx/ask_flowtable_core.c")
    parse = core[core.index("static int ft_parse("):core.index("static bool ft_same_key(")]
    assert re.search(r"if \(!ft_tunnel_outer_clear\(&out->out_tunnel, false\)\) \{\s*"
                     r"ft_outer_refused\+\+;", parse)
    # The strip's outer packets, at prerouting and input (A498), asked of a
    # strip and of the insert whose sibling it is; flowtable.c proves the
    # refusals and the retirements.
    assert re.search(r"if \(!ft_tunnel_received_clear\(&out->in_tunnel, false\) \|\|\s*"
                     r"!ft_tunnel_received_clear\(&out->out_tunnel, false\)\) \{\s*"
                     r"ft_outer_refused\+\+;", parse)
    start = core.index("static bool ft_entry_bounded(")
    bounded = core[start:core.index("static int ft_delta_read(", start)]
    assert re.search(r"if \(!ft_tunnel_outer_clear\(&entry->rule\.out_tunnel, true\) \|\|\s*"
                     r"!ft_tunnel_received_clear\(&entry->rule\.in_tunnel, true\) \|\|\s*"
                     r"!ft_tunnel_received_clear\(&entry->rule\.out_tunnel, true\)\) \{\s*"
                     r"ft_owner_invalidate\(entry->owner, &ft_outer_invalidations\);", bounded)
    wg = _code(ROOT / "cdx/ask_flowtable_wg.c")
    assert wg.count("ft_wg_outer_kick();") == 2
    main = _code(ROOT / "cdx/ask_flowtable_main.c")
    assert len(re.findall(r"ft_tc_exit\(\);\s*ft_outer_exit\(\);", main)) == 2
    init = main[main.index("static int __init ask_flowtable_init("):]
    assert re.search(r"register_netdevice_notifier\(&ft_netdev_nb\);\s*if \(rc\)\s*goto egress;\s*"
                     r"ft_outer_init\(\);", init)
    # The netdev notifier's own unwind runs the exit.
    unwind = init[init.index("\nnetdev:"):init.index("\negress:")]
    assert "ft_outer_exit();" in unwind
    assert '"outer_refused"' in main and '"outer_invalidations"' in main
    assert "ask_flowtable_outer.o" in (ROOT / "cdx/Kbuild").read_text()
