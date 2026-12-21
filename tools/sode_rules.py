#!/usr/bin/env python3
"""
sode-rules v0.1 - is the public rule collection in place, at the right version?

From Week 5 the lab uses the public Sigma rule collection (SigmaHQ) next to
your own rules. Everyone works with ONE fixed version of it, so that a count
means the same on every laptop. The collection is fetched with Git into the
folder "sigma" (three commands, see below or the README). Git names a version
by a fingerprint of its whole content, so the right version cannot be a
different set of files.

This tool downloads nothing. It looks at the folder and says whether it is
the version the lab expects.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_rules.py
"""

import os
import sys

SOURCE = "https://github.com/SigmaHQ/sigma.git"
VERSION = "76e3698604b4a183c12c8f358bd106b099cc4fda"
FOLDER = "sigma"
RULES_WINDOWS = 2426   # rule files under rules/windows at this version
RULES_ALL = 3163       # rule files under rules/ at this version

HOW = """  To fetch it, in a terminal in the sode-lab folder (not inside a container):
    git clone --filter=blob:none --no-checkout %s %s
    git -C %s sparse-checkout set rules
    git -C %s checkout %s""" % (SOURCE, FOLDER, FOLDER, FOLDER, VERSION)


def count(folder):
    total = 0
    for _root, _dirs, files in os.walk(folder):
        total += sum(1 for name in files if name.endswith(".yml"))
    return total


def main():
    folder = sys.argv[1] if len(sys.argv) > 1 else FOLDER
    print("")
    print("sode-rules: the public rule collection (SigmaHQ)")
    print("  expected version : %s" % VERSION[:12])
    head = os.path.join(folder, ".git", "HEAD")
    if not os.path.isfile(head):
        print("  folder %-10s: not here yet" % folder)
        print("  result           : MISSING")
        print(HOW)
        return 1
    with open(head, "r", encoding="utf-8") as handle:
        found = handle.read().strip()
    windows = count(os.path.join(folder, "rules", "windows"))
    everything = count(os.path.join(folder, "rules"))
    print("  version here     : %s" % (found[:12] if len(found) == 40 else found))
    print("  rule files       : %d for Windows, %d in all (expected %d and %d)"
          % (windows, everything, RULES_WINDOWS, RULES_ALL))
    if found != VERSION:
        print("  result           : WRONG VERSION")
        print("  To repair, in a terminal in the sode-lab folder:")
        print("    git -C %s fetch origin %s" % (folder, VERSION))
        print("    git -C %s checkout %s" % (folder, VERSION))
        return 1
    if windows != RULES_WINDOWS or everything < RULES_ALL:
        print("  result           : INCOMPLETE - files are missing or were added")
        print("  To repair, in a terminal in the sode-lab folder:")
        print("    git -C %s sparse-checkout set rules" % folder)
        print("    git -C %s checkout --force %s" % (folder, VERSION))
        return 1
    if everything > RULES_ALL:
        print("  note             : more rule files than expected under rules/ outside rules/windows")
    print("  result           : OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
