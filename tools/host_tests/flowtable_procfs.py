"""The /proc/ask_flowtable contract, read off the source and its reference.

docs/flowtable/procfs.md says what each file holds and under which lock; these
keep the code and that page from drifting apart."""

import re

from _host_flowtable import ROOT, flowtable_source, function

DOC = ROOT / "docs/flowtable/procfs.md"
# What a status or stats line's key may be: the column it is padded to holds
# the key, its colon and at least one space.
KEY_MAX = 34
# Module parameters, read from /sys/module/*/parameters and never repeated.
PARAMETERS = ("observe", "transit", "mcast_enabled", "multicast", "qos_mark_mask",
              "qos_default_class", "route_mark_mask")
# The CDX accessors that assert the transaction is held.
HELD = ("cdx_ft_failed(", "cdx_ft_bypassed(", "cdx_ft_restarts(", "cdx_ft_resume_failures(",
        "cdx_ft_restart_budget_ms(",
        "cdx_ft_pending(", "cdx_ft_owed(", "cdx_ft_stats_retention(", "cdx_mc_group_ids(",
        "ft_can_rearm(", "cdx_ft_begin(")


def keys(body):
    return re.findall(r'ft_kv\(seq, "([a-z0-9_]+)"', body)


def refusal_classes(source):
    table = source[source.index("} ft_sec_refusal[CDX_SEC_REFUSAL_CLASSES] = {"):]
    table = table[:table.index("\n};")]
    return re.findall(r'=\s*\{ "([a-z0-9_]+)"', table)


def files():
    source = flowtable_source()
    status = (function(source, "ft_status_show") + function(source, "ft_l2_status")
              + function(source, "ft_xlat_status") + function(source, "ft_qos_status"))
    stats = (function(source, "ft_stats_show") + function(source, "ft_l2_stats")
             + function(source, "ft_xlat_stats") + function(source, "ft_sec_refusal_stats"))
    return source, status, stats


def test_every_key_is_short_unique_and_documented():
    source, status, stats = files()
    names = keys(status) + keys(stats)
    names += ["ipsec_sec_refused_" + name for name in refusal_classes(source)]
    assert len(names) == len(set(names)), sorted(n for n in names if names.count(n) > 1)
    doc = DOC.read_text()
    for name in names:
        assert len(name) <= KEY_MAX, name
        if not name.startswith("ipsec_sec_refused_"):
            assert f"`{name}`" in doc, f"{name} is not in {DOC.name}"
    # Every class's key, through the one pattern the page names them by.
    assert "`ipsec_sec_refused_<class>`" in doc
    assert "ft_sec_refusal_stats(seq);" in function(source, "ft_stats_show")
    assert "ft_l2_status(seq);" in function(source, "ft_status_show")
    assert "ft_l2_stats(seq);" in function(source, "ft_stats_show")
    assert "ft_xlat_status(seq);" in function(source, "ft_status_show")
    assert "ft_xlat_stats(seq);" in function(source, "ft_stats_show")


def test_levels_under_the_transaction_counts_without_it():
    _, status, stats = files()
    show = function(flowtable_source(), "ft_status_show")
    assert show.index("cdx_ft_begin();") < show.index("ft_kv(") and \
        show.rindex("ft_kv(") < show.index("cdx_ft_end();")
    # The translated sessions' levels are read in the same hold.
    assert show.index("cdx_ft_begin();") < show.index("ft_xlat_status(seq);") < \
        show.index("cdx_ft_end();")
    # The hardware QoS budget comes last, read after the transaction is let
    # go: cdx's QoS mutex is no part of what the health probe times.
    assert show.index("cdx_ft_end();") < show.index("ft_qos_status(seq);")
    qos = function(flowtable_source(), "ft_qos_status")
    assert "cdx_qos_budget(" in qos and "cdx_ft_begin(" not in qos
    for accessor in HELD:
        assert accessor not in stats, accessor
    # Each count is loaded once, marked; none is read plain.
    for line in stats.splitlines():
        if "ft_kv(seq, " in line and "ft_kv(seq, key" not in line:
            value = line.split(",", 2)[2]
            assert re.search(r"READ_ONCE\(|atomic64_read\(|detour\.|cdx_ft_qos_|total", value), line


def test_parameters_are_not_repeated():
    _, status, stats = files()
    for name in PARAMETERS:
        assert name not in keys(status) + keys(stats), name


def test_the_directory_and_its_files():
    init = function(flowtable_source(), "ft_proc_init")
    assert 'proc_mkdir("ask_flowtable", NULL)' in init
    made = re.findall(r'proc_create(?:_single|_seq)?\("([a-z0-9_]+)", 0400, dir, ', init)
    assert made == ["status", "stats", "devices", "flows", "l2", "mcast", "mroute",
                    "qos_ports", "qos_classes"], made
    doc = DOC.read_text()
    for name in made:
        assert re.search(rf"^  {name}\s", doc, re.M), name
    # A failure takes the directory back with whatever was made in it.
    assert "proc_remove(dir);" in init
    # Nothing outside the directory.
    source = flowtable_source()
    assert source.count("proc_mkdir(") == 1
    assert len(re.findall(r"\bproc_create(?:_single|_seq)?\(", source)) == 9


def test_qos_rows_and_the_class_width():
    """The two QoS row files are documented field by field, take neither the
    transaction nor RTNL, and the flows rows print the class at the width of
    all its twenty-three bits, as the class rows do."""
    source = flowtable_source()
    doc = DOC.read_text()
    for tag, show, fields in (
        ("port", "ft_qos_ports_show",
         ("dev", "tree", "channels", "spare", "held", "leaves", "leaves_free", "policers")),
        ("class", "ft_qos_classes_show",
         ("dev", "classid", "parent", "kind", "channel", "queue", "slot", "depth", "qos", "mark")),
    ):
        body = function(source, show)
        assert "cdx_ft_begin(" not in body and "rtnl_lock(" not in body, show
        rendered = body + (function(source, "ft_qos_class_row") if tag == "class" else "")
        printed = re.findall(r"\b([a-z_]+)=%", rendered)
        assert printed == list(fields), (tag, printed)
        assert f'"{tag} dev=' in rendered, tag
        entry = re.search(rf"^- \*\*`qos_{tag}[a-z]*`\*\*: `{tag} (.*?)`\.$", doc, re.M | re.S)
        assert entry, f"qos_{tag}... has no fields line in {DOC.name}"
        assert entry.group(1).split() == [f + "=" for f in fields], entry.group(1)
    flows = function(source, "ft_flows_show")
    assert flows.count("qos=%06x") == 2 and "qos=%05x" not in flows
    assert '"%06x"' in function(source, "ft_qos_class_row")


# How far a read is followed for the transaction: from the function a file's
# read runs -- its show, or what its operations table names, which counts for
# nothing -- through the helpers that calls.
READ_DEPTH = 8
TRANSACTION = re.compile(r"\bcdx_ft_begin\(|mutex_lock\(&cdx_info->ctrl\.mutex\)")
DEFINITION = re.compile(r"^(static )?(?:inline )?(?:const )?(?:struct (?:proc_ops|seq_operations) "
                        r"(\w+)\s*=\s*|\w[^\n;(]*\b(\w+)\([^;]*?\)\s*)\{", re.M)
PROC_CREATE = re.compile(r"\bproc_create(?:_net)?(?:_single|_seq)?(?:_data|_private)?\(\s*([^,]+?)\s*,"
                         r"\s*(\w+)\s*,\s*[^,]+,\s*&?(\w+)")


def _definitions(cdx):
    """cdx's definitions -- functions, and the proc_ops and seq_operations
    tables -- as each file sees them: its own first, then another file's
    that is not static, and a header's from every file."""
    sources = {path.name: re.sub(r"/\*.*?\*/", "", path.read_text(), flags=re.S)
               for path in sorted(cdx.glob("*.[ch]"))}
    local, shared = {}, {}
    for file, source in sources.items():
        for match in DEFINITION.finditer(source):
            end, depth = match.end(), 1
            while depth:
                depth += (source[end] == "{") - (source[end] == "}")
                end += 1
            name = match.group(2) or match.group(3)
            entry = (file, source[match.start():end], bool(match.group(2)))
            local.setdefault(file, {}).setdefault(name, entry)
            if file.endswith(".h") or not match.group(1):
                shared.setdefault(name, entry)
    return sources, local, shared


def _takes_transaction(local, shared, file, name):
    """Whether a read that runs `name`, as `file` names it, takes the CDX
    transaction within READ_DEPTH calls. A function is looked at again when
    a shorter way reaches it, which leaves it more depth to go."""
    best, todo = {}, [(file, name, READ_DEPTH)]
    while todo:
        file, name, depth = todo.pop()
        found = local.get(file, {}).get(name) or shared.get(name)
        if not found or best.get((found[0], name), 0) >= depth:
            continue
        where, body, table = found
        best[(where, name)] = depth
        if TRANSACTION.search(body):
            return True
        if table or depth > 1:
            todo += [(where, callee, depth if table else depth - 1)
                     for callee in dict.fromkeys(re.findall(r"\b(\w+)\b", body)) if callee != name]
    return False


def _transaction_reads(cdx):
    """Every procfs file cdx and the adapter create whose read takes the
    transaction, as (name, mode)."""
    sources, local, shared = _definitions(cdx)
    created = [(file, *made) for file, source in sources.items() if file.endswith(".c")
               for made in PROC_CREATE.findall(source)]
    assert any(name == '"cdx_wireguard"' for _, name, _, _ in created), created
    return [(name, mode) for file, name, mode, entry in created
            if _takes_transaction(local, shared, file, entry)]


def test_a_read_that_takes_the_transaction_is_root_only():
    """Each read of a procfs file whose show takes the CDX transaction holds it
    for as long as it renders, and a reader on a loop keeps a waiter on it
    for good: every batched job (the stats pass, multicast and routed
    retirement) then waits out cdx_ft_let_waiters()' bound between all its
    batches. Such a file is root's to read, as /proc/ask_flowtable/ is."""
    taking = _transaction_reads(ROOT / "cdx")
    assert taking
    for name, mode in taking:
        assert re.fullmatch(r"0[0-7]{3}", mode), (name, mode)
        assert not int(mode, 8) & 0o077, f"{name} is mode {mode}: its read takes the transaction"


def test_flows_rows_are_documented():
    """Both families' flows rows print the fields the page lists, in its
    order."""
    flows = function(flowtable_source(), "ft_flows_show")
    formats = re.findall(r'seq_printf\(seq, "flow (.*?)\\n"', flows)
    assert len(formats) == 2, formats
    rows = [re.findall(r"\b([a-z_]+)=", row) for row in formats]
    assert rows[0] == rows[1], rows
    entry = re.search(r"^- \*\*`flows`\*\*: `flow (.*?)`\.$", DOC.read_text(), re.M | re.S)
    assert entry, f"flows has no fields line in {DOC.name}"
    assert entry.group(1).split() == [f + "=" for f in rows[0]], entry.group(1)
