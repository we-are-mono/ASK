"""The issue log, one file per issue under issues/, holds together.

Every file parses and its id is its name; a status is open, closed or wontfix;
a closed or wontfix body keeps to the 1-2 line cap of verdict and commit ref
(the entries listed in issues.LONG_CLOSED predate the split); every commit ref
names a commit in HEAD's history; and every issue number cited in code, docs
and tests has a file. The checks are tools/issues.py's own, so `tools/issues.py
check` and this suite cannot disagree; the last test plants each defect to
prove the checks see it.
"""

import pytest

import issues


@pytest.fixture(scope="module")
def log():
    files, problems = issues.load()
    return files, problems


def test_every_issue_file_parses(log):
    files, problems = log
    assert files, f"no issue files in {issues.ISSUES}"
    assert not problems, "\n".join(problems)


def test_ids_statuses_titles_and_closed_lengths(log):
    problems = issues.check_files(log[0])
    assert not problems, "\n".join(problems)


def test_closed_entries_name_commits_in_history(log):
    if not issues.full_history():
        pytest.skip("not a git checkout with its whole history")
    problems = issues.check_refs(log[0])
    assert not problems, "\n".join(problems)


def test_every_cited_issue_number_has_a_file(log):
    problems = issues.check_citations(log[0])
    assert not problems, "\n".join(problems)


def test_the_issues_md_list_stays_retired():
    old = [line for line in (issues.ROOT / "ISSUES.md").read_text(encoding="utf-8").splitlines()
           if line.startswith("- [")]
    assert not old, f"entries belong in issues/<id>.md, not ISSUES.md: {old}"


def test_the_checks_find_planted_defects(tmp_path):
    # Numbers built at run time: a literal one here would be a citation
    # without a file.
    n = 9000

    def write(name, head, body="One line (_:/^tests: x_)."):
        (tmp_path / f"{name}.md").write_text("---\n" + head + "---\n\n" + body + "\n", encoding="utf-8")

    good = f"A{n}"
    write(good, f"id: {good}\nstatus: closed\ntitle: fine\n")
    write(f"A{n + 1}", f"id: A{n + 2}\nstatus: closed\ntitle: misnamed\n")
    write(f"A{n + 3}", f"id: A{n + 3}\nstatus: done\ntitle: bad status\n")
    write(f"A{n + 4}", f"id: A{n + 4}\nstatus: closed\ntitle: long\n", "one\ntwo\nthree")
    write(f"A{n + 5}", f"id: A{n + 5}\nstatus: open\n", "**Where:** here.")
    write(f"A{n + 6}", f"id: A{n + 6}\nstatus: closed\nlabel: A{n + 6} / {good}\ntitle: dup\n")
    write("A280", "id: A280\nstatus: closed\ntitle: now short\n")
    (tmp_path / f"A{n + 7}.md").write_text("no front matter\n", encoding="utf-8")
    write(f"A{n + 8}", f"id: A{n + 8}\nstatus: open\ntitle: YAML: reads a map here\n")
    (tmp_path / "README.md").write_text("not an issue\n", encoding="utf-8")

    files, problems = issues.load(tmp_path)
    problems += issues.check_files(files)
    flagged = {line.split(":", 1)[0] for line in problems}
    assert flagged == {f"A{n + k}.md" for k in (1, 3, 4, 5, 6, 7, 8)} | {"A280.md"}, "\n".join(problems)
    assert issues.next_number(files) == f"A{n + 7}"
    assert [i.id for i in issues.find(files, str(n))] == [good, f"A{n + 6}"]
