#!/usr/bin/env python3
"""
sode-load v0.1 - fetch a dataset from the catalogue and load it into the lab.

One command for the two steps that otherwise take two:
  1. tools/sode_fetch.py downloads the dataset and checks its fingerprint
     (nothing is downloaded again if the file is already here);
  2. tools/sode_replay.py loads each of its files under the dataset name
     the course materials use (for example "apt29-day1-host").

Loading a dataset again replaces the earlier copy of it. Other datasets
are not touched.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_load.py            (list)
  docker compose run --rm tools python tools/sode_load.py NAME ...   (load)
"""

import argparse
import os
import subprocess
import sys

import sode_fetch


def main():
    parser = argparse.ArgumentParser(description="Fetch and load datasets of the SODE lab.")
    parser.add_argument("names", nargs="*", help="dataset name(s) from the catalogue")
    args = parser.parse_args()

    if not args.names:
        sode_fetch.show_catalog()
        return
    for name in args.names:
        if name not in sode_fetch.CATALOG:
            sode_fetch.fail("there is no dataset named '%s'. Run the command without a name "
                            "to see the list." % name)

    here = os.path.dirname(os.path.abspath(__file__))
    loaded = []
    for name in args.names:
        sode_fetch.fetch(name)
        for entry in sode_fetch.CATALOG[name]["files"]:
            path = os.path.join(sode_fetch.DATASETS_DIR, entry["save_as"])
            dataset = entry.get("dataset") or name
            sys.stdout.flush()
            done = subprocess.run([sys.executable, os.path.join(here, "sode_replay.py"),
                                   path, "--name", dataset])
            if done.returncode != 0:
                print("")
                print("sode-load: STOPPED - loading '%s' failed; see the lines above." % dataset)
                sys.exit(done.returncode)
            loaded.append(dataset)
    print("")
    print("sode-load: %d dataset(s) loaded: %s" % (len(loaded), ", ".join(loaded)))


if __name__ == "__main__":
    main()
