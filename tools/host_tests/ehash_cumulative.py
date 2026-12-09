"""Compile the ehash add and delete from the line's SDK copy and check what a
failed barrier or a failed allocation leaves behind in a bucket whose keys
collide."""

from ask_orch import kernel_line
from ask_orch.process import run_process

from _host_ehash_cumulative import (HEADER, PCD, declaration, function)

import os
from pathlib import Path
import re


def test_ehash_cumulative(tmp_path):
    # The line's SDK copy, so the types and the code are the shipped ones.
    header = (kernel_line.sdk() / HEADER).read_text()
    pcd = (kernel_line.sdk() / PCD).read_text()
    (tmp_path / "ehash_types.inc").write_text(
        "\n".join(re.findall(r"^#define\s+(?:MAX_EN_EHASH_(?:EXT_)?ENTRY_SIZE|EN_EHASH_ENTRY_ALIGN|"
                             r"EN_CUMULATIVE_NODE(?:_MAX_SIZE)?|EN_INVALID_CUMULATIVE_NODE|"
                             r"EN_NEXT_CUMULATIVE_NODE|EN_CU_HASH_TABLE_ENTRY_ADDR_SIZE|"
                             r"EN_CU_FIXED_ELEMENTS_SIZE|EN_EHASH_DELETE_UNSYNCED|"
                             r"EHASH_ADD_BUCKET_FULL)\s.*$",
                             header, re.M)) + "\n"
        + "".join(declaration(header, name) for name in (
            "en_ehash_entry", "en_cumulative_entry", "en_cumulative_tbl_entry", "en_exthash_node",
            "en_exthash_info", "en_exthash_tbl_entry", "en_exthash_bucket")))
    (tmp_path / "ehash_production.inc").write_text(
        # The parked list's own state, as declared, and the delete's private
        # return code and the search's bound.
        pcd[pcd.index("static DEFINE_SPINLOCK(ehash_parked_lock);"):pcd.index("static void ehash_park_node(")]
        + re.search(r"^#define\s+EHASH_DELETE_NEEDS_NODE\s.*$", pcd, re.M).group() + "\n"
        + re.search(r"^#define\s+EHASH_CHAIN_MAX\s.*$", pcd, re.M).group() + "\n"
        + re.search(r"^#define\s+EHASH_BUCKET_KEYS_MAX\s.*$", pcd, re.M).group() + "\n"
        # The buckets' counts of unlinked keys, as declared.
        + pcd[pcd.index("#define EHASH_BUCKET_FREE_SLOTS"):pcd.index("static uint32_t ehash_bucket_slot(")]
        + "".join(function(pcd, name) for name in (
            "ehash_bucket_slot", "ExternalHashTableKeySlot", "ExternalHashTableSlotFrees",
            "find_entry_in_bucket", "ehash_bucket_keys", "ehash_node_entry",
            "ExternalHashTableAllocCumulativeEntry",
            "ExternalHashTableCumulativeEntryFree", "ehash_node_take_spare", "ehash_node_alloc",
            "ehash_node_release",
            "ehash_park_node", "ehash_barrier", "ehash_unpark_table", "ExternalHashTableAddKey",
            "ExternalHashTableFmPcdHcSync", "ehash_delete_key", "ehash_delete",
            "ExternalHashTableDeleteKey", "ExternalHashTableUnlinkKey", "ExternalHashTableDeleteSync",
            "ehash_bucket_links", "ExternalHashTableFindEntry")))
    binary = tmp_path / "ehash_cumulative"
    run_process([
        os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1", "-Wall", "-Wno-unused-function",
        "-Wno-unused-but-set-variable", "-Werror", "-fsanitize=address,undefined",
        # A cumulative node packs its entry addresses at odd offsets, which is
        # the microcode's format; the SoC loads them unaligned without fault.
        "-fno-sanitize=alignment",
        "-fno-omit-frame-pointer", "-fno-pie", "-no-pie", "-I", str(tmp_path),
        str(Path(__file__).with_name("ehash_cumulative.c")), "-o", str(binary),
    ], check=True)
    run_process([str(binary)], check=True, timeout=30, env={
        **os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
        "UBSAN_OPTIONS": "halt_on_error=1",
    })
