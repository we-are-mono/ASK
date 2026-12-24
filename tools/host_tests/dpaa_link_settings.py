from _kernel_source import kernel_source
from sdk_of_refs import FREESCALE, compile_and_run, function


def test_fixed_10g_settings_after_carrier_recovery(tmp_path):
    source = kernel_source() / FREESCALE / "sdk_dpaa/dpaa_ethtool.c"
    compile_and_run(tmp_path, "dpaa_link_settings",
                    function(source.read_text(), "dpa_get_ksettings"),
                    "DPAA link settings")
