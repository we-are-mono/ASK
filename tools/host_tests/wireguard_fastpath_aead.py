"""WireGuard's fast-path AEAD and its boot self-test, compiled from the kernel.

The fast path (kernel patch 180) seals and opens a tunnel's packets with its
own ChaCha20-Poly1305, wg_fp_aead(), in one of two branches picked per
message: general registers for a short one or wherever NEON is unusable (a
hard interrupt, interrupts off), NEON for the rest. The library's own calls
stay in use unless the boot self-test, wg_fastpath_init(), matched the
library, so it has to run each branch the fast path can take, at every
length it tries, and a branch it could not run must never be taken.
It leaves nothing of a message's tag, tail or keystream behind on the stack:
the tag it computes to compare with a forged one is the valid tag for that
forgery. The library's chacha_crypt_generic() leaves its last keystream
block in its frame, and so does the harness's stand-in for it.
"""

import os
from pathlib import Path
import re

import pytest

from ask_orch.process import run_process
from _kernel_source import kernel_source

FASTPATH = Path("drivers/net/wireguard/fastpath.c")


@pytest.fixture(scope="module")
def binary(tmp_path_factory):
    source = (kernel_source() / FASTPATH).read_text()
    block = re.search(r"^#if IS_ENABLED\(CONFIG_ARM64\)(?:[^\n\\]|\\\n)*\n(.*?)"
                      r"^#else\n#define wg_fp_aead_ready false\n", source, re.M | re.S)
    assert block, "wg_fp_aead() and wg_fastpath_init() in fastpath.c"
    code = re.sub(r"^#include [^\n]*\n", "", block.group(1), flags=re.M)
    tmp = tmp_path_factory.mktemp("wireguard_fastpath_aead")
    (tmp / "wireguard_fastpath_aead_production.inc").write_text(code)
    # 6.16 gave ChaCha its own state type; the library's calls changed with it.
    (tmp / "wireguard_fastpath_aead_api.inc").write_text(
        "#define WG_FP_CHACHA_STATE 1\n" if "struct chacha_state" in code else "")
    path = tmp / "wireguard_fastpath_aead"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
        # Nothing inlined, so the AEAD keeps a frame of its own that the
        # harness reads once it has returned.
        "-fno-inline", "-fno-omit-frame-pointer",
        "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter", "-Wno-unused-function",
        "-fsanitize=undefined", "-fno-sanitize-recover=all", "-I", str(tmp),
        str(Path(__file__).with_name("wireguard_fastpath_aead.c")), "-o", str(path),
    ], check=True)
    return path


def _run(binary, scenario):
    result = run_process([str(binary), scenario], text=True, capture_output=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def test_both_branches_match_the_library(binary):
    """A self-test that matches the library turns the fast path on, and each
    branch then seals and opens as the library does, at every length."""
    assert "both branches match the library" in _run(binary, "match")


def test_self_test_runs_the_generic_branch_at_every_length(binary):
    """The general-register branch runs any message where NEON is unusable,
    9000 bytes too; one wrong past 128 bytes fails the self-test."""
    assert "a wrong generic branch is refused" in _run(binary, "generic")


def test_self_test_runs_the_neon_branch(binary):
    assert "a wrong NEON branch is refused" in _run(binary, "neon")


def test_a_branch_the_self_test_did_not_run_is_never_taken(binary):
    """NEON unusable while the self-test runs leaves its branch untried, and
    the fast path then keeps to the general registers."""
    assert "an untested NEON branch is never taken" in _run(binary, "untested")


def test_nothing_of_the_tag_tail_or_keystream_is_left_on_the_stack(binary):
    """After a seal or an open, in either branch, neither the tail block nor
    the tag computed to check a forged one is still in the AEAD's frame, and
    no keystream block is where the block function wrote it -- the AEAD's
    buffer or a helper's, which chacha_crypt_generic()'s would be."""
    assert "no tag, tail or keystream is left on the stack" in _run(binary, "residue")
