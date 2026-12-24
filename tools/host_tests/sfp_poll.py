from _kernel_source import kernel_source
from sdk_of_refs import compile_and_run, function


def test_gateway_skips_only_software_transmit_faults(tmp_path):
    source = kernel_source() / "drivers/net/phy/sfp.c"
    compile_and_run(tmp_path, "sfp_poll", function(source.read_text(), "sfp_soft_start_poll"),
                    "SFP status polling")
