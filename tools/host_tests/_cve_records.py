"""Synthetic kernel CNA records, Kbuild trees and stable histories for the
CVE tooling's tests."""

import json
import os
import subprocess

ENV = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1",
       "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
       "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.invalid"}


def git(repo, *args, date="2026-01-01T00:00:00+00:00"):
    env = {**os.environ, **ENV, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
    return subprocess.run(["git", "-C", str(repo), *args], env=env, capture_output=True, text=True,
                          check=True).stdout.strip()


def commit(repo, files, message, date="2026-01-01T00:00:00+00:00"):
    for name in files:
        path = repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"{message}\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message, date=date)
    return git(repo, "rev-parse", "HEAD")


def record(vulns, cid, files, pairs, sha1=(), vector=None, score=None):
    """A published CVE record: pairs are (vulnerable version, fixed version,
    fixed sha) .dyad lines."""
    year = vulns / "cve" / "published" / "2026"
    year.mkdir(parents=True, exist_ok=True)
    cna = {"title": f"{cid} title", "descriptions": [{"lang": "en", "value": "description"}],
           "affected": [{"programFiles": list(files), "versions": [
               {"version": "0" * 40, "lessThan": sha, "status": "affected", "versionType": "git"}
               for _, _, sha in pairs if len(sha) == 40 and sha != "0" * 40]}]}
    if vector:
        cna["metrics"] = [{"cvssV3_1": {"vectorString": vector, "baseScore": score}}]
        (year / f"{cid}.cvss").write_text(f"org {vector}\n\nscenario\n")
    (year / f"{cid}.json").write_text(json.dumps({"containers": {"cna": cna}}))
    (year / f"{cid}.dyad").write_text("# dyad version: test\n" + "".join(
        f"{vuln}:{'0' * 40 if vuln == '0' else 'b' * 40}:{fixed}:{sha}\n" for vuln, fixed, sha in pairs))
    if sha1:
        (year / f"{cid}.sha1").write_text("\n".join(sha1) + "\n")


def kbuild(build, objects, release=None, modules=None, sources=(), external=None):
    """A finished Kbuild tree: objects maps each object to the files it read;
    modules maps a module's .mod path to the objects linked into it; sources
    are files the tree holds without compiling them. A kernel tree (release
    given) gets vmlinux, .config, kernel.release and its top-level Kconfig.
    `external` writes the paths as an external module build (M=) does, made
    absolute under that directory."""
    def path(name):
        return f"{external}/{name}" if external else name

    for obj, deps in objects.items():
        directory, name = os.path.split(obj)
        (build / directory).mkdir(parents=True, exist_ok=True)
        (build / directory / f".{name}.cmd").write_text(
            f"savedcmd_{path(obj)} := gcc\n\nsource_{path(obj)} := {path(obj[:-2] + '.c')}\n\n"
            f"deps_{path(obj)} := \\\n" + "".join(f"  {dep} \\\n" for dep in deps)
            + "  $(wildcard include/config/X) \\\n\n")
    for name in [obj[:-2] + ".c" for obj in objects] + list(sources):
        (build / name).parent.mkdir(parents=True, exist_ok=True)
        if not (build / name).exists():
            (build / name).write_text("/* source */\n")
    for mod, objs in (modules or {}).items():
        (build / mod).parent.mkdir(parents=True, exist_ok=True)
        (build / mod).write_text("".join(f"{path(obj)}\n" for obj in objs))
    if release:
        (build / "vmlinux").write_text("")
        (build / "Kconfig").write_text("source \"arch/Kconfig\"\n")
        (build / ".config").write_text("CONFIG_NET=y\n")
        (build / "include" / "config").mkdir(parents=True, exist_ok=True)
        (build / "include" / "config" / "kernel.release").write_text(f"{release}\n")
