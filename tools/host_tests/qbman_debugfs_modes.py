"""QMan's and BMan's debugfs files are root's: their writes reach the
portals' management commands and CCSR, and their reads dump frame queue
descriptors. A file is 0600, or 0400 where it only reads; a vendor merge that
brings back S_IRUGO/S_IWUGO fails here."""

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]
QBMAN = ROOT / "sdk/linux/drivers/staging/fsl_qbman"

# The file-creating calls and the macros that wrap them, with the mode as the
# second argument; `mode` itself is a macro's parameter passed through.
CREATE = re.compile(r"\b(?:debugfs_create_file|QMAN_DBGFS_ENTRY_(?:ROOT|FQDROOT))\(\s*"
                    r"(?:\"[^\"]*\"|\w+)\s*,\s*([^,]+?)\s*,", re.S)


def test_qbman_debugfs_files_root_only():
    modes = {}
    for path in sorted(QBMAN.glob("*debugfs*.c")):
        for match in CREATE.finditer(path.read_text()):
            mode = match.group(1).replace("\\", "").strip()
            line = path.read_text().count("\n", 0, match.start()) + 1
            modes[f"{path.name}:{line}"] = mode
    assert modes, "no debugfs files found"
    wrong = {where: mode for where, mode in modes.items() if mode not in ("0600", "0400", "mode")}
    assert not wrong, wrong
