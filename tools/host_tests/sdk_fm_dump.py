"""The FMan sysfs register dumps: who may read them, and the KeyGen and
policer dumps run as production code against host commands in flight and an
indirect access that never completes."""

from ask_orch.process import run_process
from pathlib import Path
import os
import re
import shutil

from _host_sdk_scheme_delete import (function)
from _kernel_source import (kernel_source)

# The attributes that report counters, not registers: anyone may read those.
COUNTERS = {"show_fm_stats", "show_fm_dma_stats", "show_fm_pcd_stats", "show_fm_muram_free_sz",
            "show_fm_port_stats", "show_fm_port_ipv4_options"}


def define(source, name):
    match = re.search(rf"^#define\s+{name}\b.*$", source, re.M)
    assert match, name
    return match.group(0) + "\n"


def test_sdk_fm_dump_modes():
    """Every other FMan attribute dumps or drives registers: root's alone."""
    wrapper = kernel_source() / "drivers/net/ethernet/freescale/sdk_fman/src/wrapper"
    attributes = []
    for name in ["lnxwrp_sysfs_fm.c", "lnxwrp_sysfs_fm_port.c"]:
        attributes += re.findall(r"DEVICE_ATTR\((\w+),\s*([^,]+?),\s*(\w+),",
                                 (wrapper / name).read_text())
    assert len(attributes) > 150, len(attributes)
    open_to_all = [(name, mode) for name, mode, show in attributes
                   if show not in COUNTERS and mode.strip() != "0400"]
    assert not open_to_all, open_to_all


def test_mac_dump_modes():
    """A DPAA port's MAC register dump is root's as well; its statistics are
    counters."""
    sysfs = (kernel_source() / "drivers/net/ethernet/freescale/sdk_dpaa/dpaa_eth_sysfs.c").read_text()
    modes = {name: mode.strip() for name, mode in re.findall(r"__ATTR\((mac_\w+),\s*([^,]+?),", sysfs)}
    assert modes.keys() == {"mac_regs", "mac_rx_stats", "mac_tx_stats"}, modes
    assert modes["mac_regs"] == "0400", modes


def test_sdk_fm_dump(tmp_path):
    kernel = kernel_source()
    sdk = kernel / "drivers/net/ethernet/freescale/sdk_fman"
    sysfs = (sdk / "src/wrapper/lnxwrp_sysfs_fm.c").read_text()
    header = (sdk / "src/wrapper/lnxwrp_sysfs_fm.h").read_text()
    hc = (sdk / "Peripherals/FM/HC/hc.c").read_text()
    kg = (sdk / "Peripherals/FM/Pcd/fm_kg.c").read_text()
    flib = (sdk / "Peripherals/FM/Pcd/fman_kg.c").read_text()
    (tmp_path / "dump_hc_layout.inc").write_text(
        hc[hc.index("#define DEFAULT_dataMemId"):hc.index("static t_Error FillBufPool")])
    (tmp_path / "dump_macros.inc").write_text(
        header[header.index("#define FM_DMP_PGSZ_ERR"):header.index("#endif /* LNXWRP_SYSFS_FM_H_ */")])
    production = define(flib, "FM_KG_AR_WAIT_US")
    production += "".join(define(sysfs, name) for name in ["FM_DUMP_HC_TRIES", "FM_DUMP_HC_SLEEP_US"])
    production += "\n".join(function(hc, name) for name in [
        "GetBuf", "PutBuf", "HcAnswered", "EnQFrm", "FmHcTxConf", "FmHcPcdSync",
        "FmHcDirectAccessLock", "FmHcDirectAccessUnlock",
    ])
    production += "\n".join(function(kg, name) for name in [
        "FmPcdKgBuildReadSchemeActionReg", "FmPcdKgBuildReadPortSchemeBindActionReg", "KgInit",
    ])
    production += "\n".join(function(flib, name) for name in [
        "build_ar_bind_scheme", "build_ar_bind_cls_plan", "fman_kg_write_sp", "fman_kg_write_cpp",
        "wait_ar_idle", "fman_kg_write_ar_wait", "clear_pe_all_scheme", "clear_pe_all_cls_plan",
        "fman_kg_init",
    ])
    production += "\n".join(function(sysfs, name) for name in [
        "fm_window_lock", "fm_window_unlock", "fm_window_read", "fm_plcr_par_idle", "fm_dump_cls_plan",
        "fm_profile_dump_regs", "fm_dump_scheme", "fm_kg_pe_dump_regs", "fm_kg_pe_dump",
        "fm_dump_between_hc",
    ])
    (tmp_path / "dump_production.inc").write_text(production)
    shutil.copyfile(Path(__file__).with_name("sdk_types_linux.h"), tmp_path / "types_linux.h")
    binary = tmp_path / "fm_dump"
    command = [os.environ.get("HOSTCC", "cc"), "-std=gnu11", "-g", "-O1",
               "-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-fno-pie", "-no-pie",
               "-Werror=implicit-function-declaration", "-include", str(sdk / "ls1043_dflags.h"),
               "-I", str(tmp_path)]
    for inc in ["inc", "inc/etc", "inc/Peripherals", "inc/flib", "inc/integrations/LS1043",
                "Peripherals/FM/inc", "Peripherals/FM/Pcd"]:
        command.extend(["-I", str(sdk / inc)])
    command.extend([str(Path(__file__).with_name("sdk_fm_dump.c")), "-o", str(binary)])
    run_process(command, check=True)
    run_process([str(binary)], check=True, timeout=30,
                env={**os.environ, "ASAN_OPTIONS": "detect_leaks=1:abort_on_error=1",
                     "UBSAN_OPTIONS": "halt_on_error=1"})
