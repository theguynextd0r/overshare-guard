#!/usr/bin/env python3
"""Labelled benchmark on made-up files, comparing the first rules with the current ones.

    python3 benchmark/run.py          summary, plus every mistake the current rules make on fresh files
    python3 benchmark/run.py --all    every fresh file

The real scanner (guard/agent.py) runs against an in-memory Box, so this needs no account.
"""
import os
import sys
from collections import Counter
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.dirname(HERE)]
import files_first
import files_fresh
import rules_v1
from files_first import COMPANY, IN_CO, IN_OPEN, INVITED, OPEN
from guard import agent, rules
from guard.box import FakeBox, _link


def build(files):
    box = FakeBox()
    box.items = {("folder", "0"): dict(type="folder", id="0", name="All Files", parent=None, shared_link=None, size=0)}
    for fid, name, access in (("1", "Shared folder", OPEN), ("2", "Company folder", COMPANY)):
        box.items[("folder", fid)] = dict(type="folder", id=fid, name=name, parent="0", shared_link=_link(access), size=0)
    cases, n = {}, 100
    for label, group in (("sensitive", files.SENSITIVE), ("harmless", files.HARMLESS), ("not shared", files.PRIVATE)):
        for name, share, text in group:
            n += 1
            raw = text if isinstance(text, bytes) else text.encode()
            parent = {IN_OPEN: "1", IN_CO: "2"}.get(share, "0")
            link = _link(share) if share in (OPEN, COMPANY, INVITED) else None
            box.items[("file", str(n))] = dict(type="file", id=str(n), name=name, parent=parent,
                                               shared_link=link, text=raw, size=len(raw))
            cases[f"file-{n}"] = (label, name)
    return box, cases


def run(files, which):
    box, cases = build(files)
    with mock.patch.object(agent, "rules", which):
        found = {f["key"]: f["level"] for f in agent.Guard(box, use_claude=False).scan()["findings"]}
    out = []
    for key, (label, name) in cases.items():
        level = found.get(key)
        out.append((label, name, "quiet" if level is None else "to a person" if level == "review" else "flagged"))
    return out


def main():
    print(f"{'':34}{'sensitive files':^33}   {'harmless or not shared':^33}")
    print(f"{'':34}{'flagged':>9}{'to a person':>13}{'missed':>9}   {'left alone':>12}{'to a person':>13}{'false alarm':>13}")
    for title, files, which in (("First files, first rules", files_first, rules_v1),
                                ("First files, current rules *", files_first, rules),
                                ("Fresh files, first rules", files_fresh, rules_v1),
                                ("Fresh files, current rules", files_fresh, rules)):
        c = Counter((label == "sensitive", got) for label, _, got in run(files, which))
        print(f"{title:34}{c[True, 'flagged']:>9}{c[True, 'to a person']:>13}{c[True, 'quiet']:>9}   "
              f"{c[False, 'quiet']:>12}{c[False, 'to a person']:>13}{c[False, 'flagged']:>13}")
    print("\n* The rules were improved using these files, so this row is not a fair score.\n")
    everything = "--all" in sys.argv
    print("Every fresh file, current rules:" if everything else "Mistakes on fresh files, current rules:")
    for label, name, got in run(files_fresh, rules):
        wrong = got == ("quiet" if label == "sensitive" else "flagged")
        if wrong or everything:
            print(f"  {'WRONG' if wrong else 'ok   '} {label:11}{got:12}{name}")


if __name__ == "__main__":
    main()
