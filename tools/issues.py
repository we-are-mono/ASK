"""ASK's issue log: one file per issue, issues/<id>.md.

    tools/issues.py list [--closed | --all]   open issues (the default), closed and
                                              wontfix ones, or every one
    tools/issues.py show A123                 print an issue's file
    tools/issues.py next                      the next free number
    tools/issues.py check                     validate the log; exits 1 on a problem

A file is a front matter header, a blank line and the body:

    ---
    id: A123                      the file's name, without .md
    status: open                  open | closed | wontfix
    title: one line
    ---

    body

`label:` keeps an older entry's label where it is not just its id: two numbers
filed as one entry (A280 / A287), an annotation (H7 (partial)), or a number
used twice, whose later entry is filed as <number>-2. A value that would not
read back as plain YAML is double-quoted, with JSON's escapes. issues/README.md
has the rules for what a body holds.
"""

import argparse
import json
import re
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ISSUES = ROOT / "issues"

STATUSES = ("open", "closed", "wontfix")
KEYS = ("id", "status", "label", "title")

# A numbers, the other letter series of the first security review (C, H, M,
# L by severity, G gating, X corrections, N found after it), their parts
# (A1a, C9b), residues (H2-r) and <number>-2 for a number's second use.
ID = re.compile(r"(?:[A-Z][0-9]+[a-z]?(?:-r)?(?:-2)?|Bonus)")
NUMBER = re.compile(r"\bA([0-9]+)")

# An issue number cited in code, docs or tests. NXP errata (A050385,
# A006320) have six digits, so the pattern leaves them out.
CITED = re.compile(rb"\bA[0-9]{3,4}\b")
# Tokens of that shape that are not issue numbers. None so far.
NOT_ISSUES = frozenset()
CITING = ("cdx", "sdk", "flowtable", "tools", "docs", "integration", "patches",
          "meta-ask", "dts", "config", "build", "issues", "AGENTS.md", "README.md",
          "Makefile")

# A closed (or wontfix) body is at most this many lines: the verdict and the
# commit ref, under the title.
CLOSED_LINES = 2
# Closed before the log was split, with longer bodies than the cap. Listed so
# the cap holds for every other entry; check flags one that has come to fit.
LONG_CLOSED = frozenset("""
    A3e-r A9 A9-2 A15 A21 A22 A24 A27 A28 A29 A30 A31 A32 A34 A35 A40 A41 A42
    A43 A44 A46 A47 A49 A50 A52 A53 A54 A55 A56 A57 A58 A59 A60 A61 A62 A63 A64
    A65 A67 A68 A69 A69-2 A70 A70-2 A71 A72 A73 A74 A75 A76 A77 A78 A80 A81 A83
    A85 A86 A87 A88 A89 A90 A91 A92 A93 A94 A95 A96 A97 A98 A99 A100 A101 A102
    A104 A105 A140 A141 A143 A144 A145 A146 A147 A148 A149 A150 A151 A152 A153
    A155 A156 A157 A158 A159 A161 A162 A165 A167 A168 A169 A171 A172 A173 A174
    A175 A176 A177 A178 A182 A183 A184 A185 A189 A276 A280 A382 A383 A384 A386
    A387 A389 A390 A391 A392 A402 A411 A412 A414 A415 A417 A418 A421 A425 A426
    A436 A439 A441 A448 A457 C10 H2-r H7-r H11 M15-r N2 N3 N6 N7 N8 N9 N10 N11
    N12 N13 N14 N15 N16 N17 N18 N19 N20
""".split())
# Every entry from A364 on was filed with a title; older ones may carry their
# summary in the body's first line instead.
TITLED_FROM = 364

# A commit ref: the subject prefix of the commit that closed the entry,
# (_:/^cdx: retire flowtable entries in batches_), with or without the slash.
REF = re.compile(r"_:/\^(.+?)/?_(?=[,)])", re.S)


class Issue:
    def __init__(self, path, fields, body):
        self.path = path
        self.id = fields.get("id", "")
        self.status = fields.get("status", "")
        self.label = fields.get("label")
        self.title = fields.get("title")
        self.body = body

    def numbers(self):
        """The ids this entry holds: its own and any other its label names
        (A287 for A280 / A287; not A69 for A69-2, which A69.md holds)."""
        found = [self.id]
        if self.label:
            found += [m.group(0) for m in re.finditer(r"\b" + ID.pattern + r"\b", self.label)
                      if m.group(0) != reused(self.id)]
        return list(dict.fromkeys(found))

    def summary(self):
        return self.title if self.title is not None else self.body.split("\n", 1)[0]


class Problem(Exception):
    pass


def plain(value):
    """Whether YAML reads value back unchanged as a plain scalar; one that it
    would not (a leading backtick, a ': ') is double-quoted instead."""
    return not (
        not value
        or value[0] in "-?:,[]{}#&*!|>'\"%@`"
        or value != value.strip()
        or ": " in value
        or " #" in value
        or value.endswith(":")
        or any(ord(c) < 0x20 for c in value)
    )


def parse(path):
    """The Issue in path; Problem if it is not one."""
    text = path.read_text(encoding="utf-8")
    lines = text.split("\n")
    if lines[0] != "---" or "---" not in lines[1:]:
        raise Problem("no front matter between --- lines")
    end = lines.index("---", 1)
    fields = {}
    for line in lines[1:end]:
        key, sep, value = line.partition(": ")
        if not sep or key not in KEYS:
            raise Problem(f"not a known 'key: value' line: {line!r}")
        if key in fields:
            raise Problem(f"{key} given twice")
        if value != value.strip() or not value:
            raise Problem(f"{key}: empty or padded value")
        if value.startswith('"'):
            try:
                value = json.loads(value)
            except ValueError as err:
                raise Problem(f"{key}: bad quoted value ({err})") from None
            if not isinstance(value, str) or "\n" in value:
                raise Problem(f"{key}: not a one-line string")
        elif not plain(value):
            raise Problem(f"{key}: YAML would misread this plain; double-quote it")
        fields[key] = value
    for key in ("id", "status"):
        if key not in fields:
            raise Problem(f"no {key}")
    if not text.endswith("\n") or text.endswith("\n\n"):
        raise Problem("must end in exactly one newline")
    rest = lines[end + 1:-1]
    if len(rest) < 2 or rest[0] != "" or rest[1] == "":
        raise Problem("the front matter must be followed by one blank line and the body")
    body = "\n".join(rest[1:])
    if body != body.rstrip():
        raise Problem("trailing whitespace at the end of the body")
    return Issue(path, fields, body)


def number(ident):
    m = NUMBER.match(ident)
    return int(m.group(1)) if m else None


def reused(ident):
    """The number as written of a number's second use (A69 for A69-2)."""
    return ident[:-2] if ident.endswith("-2") else ident


def sort_key(ident):
    m = re.match(r"([A-Za-z]+?)([0-9]*)(.*)$", ident)
    return (m.group(1) != "A", m.group(1), int(m.group(2) or 0), m.group(3))


def load(directory=ISSUES):
    """(issues, problems) for every file in directory but README.md."""
    issues, problems = [], []
    for path in sorted(directory.iterdir(), key=lambda p: sort_key(p.stem)):
        if path.name == "README.md":
            continue
        if path.suffix != ".md" or not path.is_file():
            problems.append(f"{path.name}: not an issue file")
            continue
        try:
            issues.append(parse(path))
        except (Problem, UnicodeDecodeError) as err:
            problems.append(f"{path.name}: {err}")
    return issues, problems


def check_files(issues):
    """Problems in the files themselves: names, statuses, titles, lengths."""
    problems = []
    owner = {}
    for issue in issues:
        name = issue.path.name
        if issue.id != issue.path.stem:
            problems.append(f"{name}: id {issue.id} is not the file's name")
        if not ID.fullmatch(issue.id):
            problems.append(f"{name}: id {issue.id!r} is not an issue id")
        if issue.status not in STATUSES:
            problems.append(f"{name}: status {issue.status!r} is not one of {', '.join(STATUSES)}")
        n = number(issue.id)
        if issue.title is None and (issue.status == "open" or (n or 0) >= TITLED_FROM):
            problems.append(f"{name}: no title")
        for ident in issue.numbers():
            if ident in owner and owner[ident] != name:
                problems.append(f"{name}: {ident} is also {owner[ident]}")
            owner.setdefault(ident, name)
        if issue.status != "open":
            lines = len(issue.body.split("\n"))
            if lines > CLOSED_LINES and issue.id not in LONG_CLOSED:
                problems.append(f"{name}: a {issue.status} body of {lines} lines; "
                                f"the cap is {CLOSED_LINES}, the verdict and the commit ref")
            if lines <= CLOSED_LINES and issue.id in LONG_CLOSED:
                problems.append(f"{name}: fits the cap now; drop it from LONG_CLOSED")
    return problems


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)


def in_git_checkout():
    try:
        return git("rev-parse", "--is-inside-work-tree").stdout.strip() == "true"
    except OSError:
        return False


def full_history():
    """Whether HEAD's whole history is here to resolve commit refs in: a git
    checkout that is not shallow."""
    return in_git_checkout() and git("rev-parse", "--is-shallow-repository").stdout.strip() == "false"


def check_refs(issues):
    """Problems with closed entries' commit refs: each must name a commit in
    HEAD's history. A file changed in the working tree may name the commit
    being made, so its refs are not judged until it is committed."""
    subjects = git("log", "--format=%s", "HEAD").stdout.split("\n")
    changed = set()
    for line in git("status", "--porcelain", "--untracked-files=all", "--", "issues").stdout.splitlines():
        changed.add(Path(line[3:].split(" -> ")[-1]).name)
    problems = []
    for issue in issues:
        if issue.status == "open" or issue.path.name in changed:
            continue
        for ref in REF.findall(issue.body):
            if any(subject.startswith(ref) for subject in subjects):
                continue
            # git's own reading of :/^…, a regex over the whole message.
            if git("rev-parse", "--verify", "-q", f"HEAD^{{/^{ref}}}").returncode == 0:
                continue
            problems.append(f"{issue.path.name}: no commit in HEAD's history matches :/^{ref}")
    return problems


def cited_files():
    """Paths whose issue numbers must resolve: tracked and untracked files
    where git knows the checkout, else a walk past build output."""
    if in_git_checkout():
        out = git("ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", *CITING).stdout
        return [ROOT / name for name in sorted(set(out.split("\0"))) if name]
    paths = []
    for top in CITING:
        base = ROOT / top
        if base.is_file():
            paths.append(base)
        elif base.is_dir():
            paths += [p for p in base.rglob("*") if p.is_file() and not p.is_symlink()
                      and not any(part.startswith(".") or part in ("build", "__pycache__")
                                  for part in p.relative_to(base).parts[:-1])]
    return sorted(paths)


def check_citations(issues):
    """Problems: issue numbers cited where no file answers to them."""
    known = {ident for issue in issues for ident in issue.numbers()}
    missing = {}
    for path in cited_files():
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for token in set(CITED.findall(data)):
            ident = token.decode()
            if ident not in known and ident not in NOT_ISSUES:
                missing.setdefault(ident, []).append(str(path.relative_to(ROOT)))
    return [f"{ident} is cited ({', '.join(where[:3])}) but has no file"
            for ident, where in sorted(missing.items(), key=lambda kv: sort_key(kv[0]))]


def next_number(issues):
    numbers = [number(ident) for issue in issues for ident in issue.numbers()]
    return f"A{max([n for n in numbers if n is not None] + [0]) + 1}"


def find(issues, ident):
    """The issues answering to ident (A123, a123 or 123)."""
    ident = ident.strip()
    if ident.isdigit():
        ident = "A" + ident
    ident = ident[0].upper() + ident[1:] if ident else ident
    return [issue for issue in issues if ident in issue.numbers() or reused(issue.id) == ident]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    lister = sub.add_parser("list", help="one line per issue: id, status, title")
    which = lister.add_mutually_exclusive_group()
    which.add_argument("--closed", action="store_true", help="closed and wontfix issues")
    which.add_argument("--all", action="store_true", help="every issue")
    shower = sub.add_parser("show", help="print an issue's file")
    shower.add_argument("id")
    sub.add_parser("next", help="the next free number")
    sub.add_parser("check", help="validate the log")
    args = parser.parse_args(argv)

    issues, problems = load()
    if args.command == "list":
        for issue in issues:
            shown = args.all or (issue.status != "open" if args.closed else issue.status == "open")
            if shown:
                print(f"{issue.id:<7} {issue.status:<7} {issue.summary()}")
        return 0
    if args.command == "show":
        found = find(issues, args.id)
        if not found:
            print(f"no issue {args.id}", file=sys.stderr)
            return 1
        print("\n".join(f"{issue.path.relative_to(ROOT)}\n{issue.path.read_text(encoding='utf-8')}"
                        for issue in found), end="")
        return 0
    if args.command == "next":
        print(next_number(issues))
        return 0
    problems += check_files(issues) + check_citations(issues)
    if full_history():
        problems += check_refs(issues)
    else:
        print("commit refs not checked: not a git checkout with its whole history", file=sys.stderr)
    for problem in problems:
        print(problem)
    counts = ", ".join(f"{sum(i.status == s for i in issues)} {s}" for s in STATUSES)
    print(f"{len(issues)} issues: {counts}; {len(problems) or 'no'} problem{'' if len(problems) == 1 else 's'}",
          file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    # A pager or head closing the pipe ends the listing quietly.
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    sys.exit(main())
