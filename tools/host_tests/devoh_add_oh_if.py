"""cdx's offline port interface from its device name, compiled from devoh.c:
a name whose FMan or port number is outside the offline port table is refused
before it names the procfs directory or the port's record."""

from ask_orch.process import run_process

import os
import re
from pathlib import Path

from _host_policer import function as lift

ROOT = Path(__file__).resolve().parents[2]


def test_offline_port_name_bounds(tmp_path):
    devoh = (ROOT / "cdx/devoh.c").read_text()
    common = (ROOT / "cdx/cdx_common.h").read_text()
    types = (ROOT / "cdx/types.h").read_text()
    (tmp_path / "devoh_limits.inc").write_text(
        "\n".join(re.findall(r"^#define\s+MAX_(?:FRAME_MANAGERS|OF_PORTS)\s.*$", common, re.M))
        + "\n" + re.search(r"^#define\s+IF_NAME_SIZE\s.*$", types, re.M).group() + "\n")
    (tmp_path / "devoh_add_oh_if.inc").write_text(lift(devoh, "dpa_add_oh_if"))
    binary = tmp_path / "devoh_add_oh_if"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
        # As the kernel builds it.
        "-Wno-pointer-sign",
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("devoh_add_oh_if.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30,
                         env={**os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
                              "UBSAN_OPTIONS": "halt_on_error=1"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "offline port interface" in result.stdout
