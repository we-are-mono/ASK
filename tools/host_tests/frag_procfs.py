"""The files /proc/ucode_frag holds, compiled from cdx_ehash.c with and
without the test image's CDX_DEBUG_FLOWTABLE: the buffer-pool test hook is
the test image's only."""

from ask_orch.process import run_process

import os
from pathlib import Path

import pytest

from _host_qos_lifecycle import function as lift

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("debug", [False, True], ids=["production", "test-image"])
def test_ucode_frag_files(tmp_path, debug):
    source = (ROOT / "cdx/cdx_ehash.c").read_text()
    init = lift(source, "cdx_init_frag_procfs")
    start = source.index("#define PROC_FRAG_DIR")
    (tmp_path / "frag_procfs.inc").write_text(
        source[start:source.index(init.strip())] + init)
    binary = tmp_path / "frag_procfs"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        *(["-DCDX_DEBUG_FLOWTABLE=1"] if debug else []),
        "-fsanitize=address,undefined", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("frag_procfs.c")), "-o", str(binary),
    ], check=True)
    result = run_process([str(binary)], text=True, capture_output=True, timeout=30,
                         env={**os.environ, "ASAN_OPTIONS": "abort_on_error=1",
                              "UBSAN_OPTIONS": "halt_on_error=1"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("ucode_frag test image" if debug else "ucode_frag production") in result.stdout
