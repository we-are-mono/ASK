"""A QMan or BMan portal's interrupt is kept on the portal's CPU.

A portal is one CPU's. What drives it outside its interrupt handler --
enqueues and releases, management commands, its interrupt sources -- excludes
the handler by masking that CPU's interrupts only (PORTAL_IRQ_LOCK), while the
handler issues management commands of its own (a congestion or depletion state
query), moves BMan's release ring cursor and schedules QMan's NAPI where it
runs. Moved to another CPU by /proc/irq/N/smp_affinity or irqbalance, it races
all of that (A434). So each portal interrupt is requested IRQF_NOBALANCING,
which refuses those moves, and is steered to its CPU unconditionally:
irq_can_set_affinity() answers false for a NOBALANCING interrupt, so a steer
it guards would leave every portal's interrupt on the CPU the GIC starts it
on. The DUT side is tools/tests/portal_irq_affinity.py.
"""

import re

from _kernel_source import kernel_source

QBMAN = "drivers/staging/fsl_qbman"
# Each portal's handler, by the file that requests it. Named here so the check
# cannot pass by finding no request at all.
EXPECTED = {("qman_high.c", "portal_isr"), ("bman_high.c", "portal_isr")}
DEFINITION = re.compile(r"^(?:\w[^\n;]*?[\s*])?(\w+)\s*\([^;{]*\)\s*\{", re.M)
REQUEST = re.compile(r"\b(?:devm_)?request_(?:threaded_)?irq\s*\(")
# Comments and string and character literals, in one pass so that neither can
# hide the start of the other.
NOISE = re.compile(r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.S)


def code(text):
    """The source without its comments and literals, which name these calls
    too ("request_irq() failed")."""
    return NOISE.sub(lambda m: m.group(0)[0] * 2 if m.group(0)[0] in "\"'" else " ", text)


def squash(expr):
    return re.sub(r"\s+", "", expr)


def arguments(text, start):
    """The top-level arguments of the call whose '(' is at start."""
    depth, args, current = 0, [], ""
    for i in range(start, len(text)):
        char = text[i]
        if char == "(":
            depth += 1
            if depth == 1:
                continue
        elif char == ")":
            depth -= 1
            if depth == 0:
                args.append(current.strip())
                return args
        elif char == "," and depth == 1:
            args.append(current.strip())
            current = ""
            continue
        current += char
    raise AssertionError(f"unbalanced call at {start}")


def enclosing(text, at):
    """The text of the function definition that contains offset `at`."""
    heads = [m.start() for m in DEFINITION.finditer(text)]
    start = max(h for h in heads if h < at)
    later = [h for h in heads if h > at]
    return text[start:later[0] if later else len(text)]


def portal_requests(sources):
    """(file, handler, flags, irq, the requesting function) for each IRQ
    requested with a portal as its cookie."""
    found = []
    for name, text in sources.items():
        for call in REQUEST.finditer(text):
            args = arguments(text, call.end() - 1)
            if call.group(0).startswith("devm_"):
                args = args[1:]
            irq, handler, flags, cookie = args[0], args[1], args[-3], args[-1]
            if cookie != "portal":
                continue
            found.append((name, handler, squash(flags), squash(irq),
                          enclosing(text, call.start())))
    return found


def check(kernel):
    sources = {path.name: code(path.read_text()) for path in (kernel / QBMAN).glob("*.c")}
    found = portal_requests(sources)
    assert EXPECTED <= {(name, handler) for name, handler, *_ in found}, found
    balanced = [(name, handler, flags) for name, handler, flags, _, _ in found
                if "IRQF_NOBALANCING" not in flags.split("|")]
    assert not balanced, ("portal interrupts a write to smp_affinity or irqbalance can move "
                          "off their CPU", balanced)
    for name, handler, _, irq, body in found:
        steer = f"irq_set_affinity({irq},cpumask_of(config->public_cfg.cpu))"
        assert steer in squash(body), (name, "the portal's interrupt is not steered to its CPU")
    # A NOBALANCING interrupt's irq_can_set_affinity() is false: whatever it
    # guards on a portal interrupt -- the steer at creation, a hotplug move --
    # never runs.
    guarded = sorted(name for name, text in sources.items() if "irq_can_set_affinity(" in text)
    assert not guarded, ("a portal interrupt's affinity guarded by irq_can_set_affinity(), "
                         "which a NOBALANCING interrupt fails", guarded)


def test_portal_interrupts_stay_on_their_cpus():
    check(kernel_source())
