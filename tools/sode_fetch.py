#!/usr/bin/env python3
"""
sode-fetch v0 - download the public datasets used in the SODE lab.

What it does, in order:
  1. Looks up the dataset you name in a fixed list (the CATALOG below).
  2. Downloads each file from one pinned version of the public OTRF
     Security Datasets repository, so everyone gets identical data.
  3. Checks every file against a recorded SHA-256 fingerprint. A file
     that does not match is deleted and reported, never used.
  4. Unpacks zip archives into the datasets folder.

It only fetches recorded logs: host event logs and ready-made Zeek network
logs. It never fetches raw packet captures or any program files.

It uses only the Python standard library, so there is nothing to install.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_fetch.py            (list)
  docker compose run --rm tools python tools/sode_fetch.py NAME       (fetch one)
  docker compose run --rm tools python tools/sode_fetch.py --all      (fetch all)
"""

import argparse
import hashlib
import os
import sys
import urllib.error
import urllib.request
import zipfile

# --------------------------------------------------------------------------
# Where the data comes from
# --------------------------------------------------------------------------
# OTRF Security Datasets (MIT licence), https://github.com/OTRF/Security-Datasets
# Pinned to one exact version of that repository. Do not change this value
# without also updating every fingerprint in the CATALOG.
SOURCE_REPO = "OTRF/Security-Datasets"
SOURCE_COMMIT = "d9d40ef123d2c87d5d3df28c96bcab4f0faccc87"
BASE_URL = "https://raw.githubusercontent.com/%s/%s/" % (SOURCE_REPO, SOURCE_COMMIT)

DATASETS_DIR = "datasets"
CHUNK = 1024 * 1024

# Each dataset is a list of files. For every file:
#   path    where it sits in the source repository
#   sha256  fingerprint of the downloaded file
#   bytes   size of the downloaded file
#   save_as final file name in the datasets folder
# Zip archives also carry "unzip": the one file expected inside, with its
# own size and fingerprint. The final file is then the unpacked one.
CATALOG = {
    "lsass-comsvcs": {
        "title": "Credential dumping with comsvcs.dll (one host, 184 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/credential_access/host/"
                        "psh_lsass_memory_dump_comsvcs.zip",
                "sha256": "0af9e920220d746432f0972be83ad057629695540aecd68c15869d190786e1ae",
                "bytes": 17957,
                "unzip": {
                    "member": "psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json",
                    "sha256": "264d9048698e79bb7dbca12a770edd9ed947ea8a518965af747ed64e57f176e5",
                    "bytes": 286839,
                },
                "save_as": "psh_lsass_memory_dump_comsvcs_2020-10-18T19500924.json",
            },
        ],
    },
    "apt29-day1": {
        "title": "Multi-stage intrusion, ATT&CK Evaluations round 2, scenario 1 "
                 "(four hosts, 196,081 host events, plus Zeek network logs)",
        "files": [
            {
                "path": "datasets/compound/apt29/day1/apt29_evals_day1_manual.zip",
                "sha256": "98a073140860560d70080ace9142961be4f64b4862bae892d62d0f254d0fdbe5",
                "bytes": 13944973,
                "unzip": {
                    "member": "apt29_evals_day1_manual_2020-05-01225525.json",
                    "sha256": "dce651806007a20f6f4bac806dd6054e3361e0dd57a74ddd2f7cb5665d98c954",
                    "bytes": 385334029,
                },
                "save_as": "apt29_evals_day1_manual_2020-05-01225525.json",
            },
            {
                "path": "datasets/compound/apt29/day1/zeek/combined_zeek.log",
                "sha256": "2b3268dd04f54e0bc3d6b11fdec85e821a0be7b4754b71d7fd7c9595a7d235d1",
                "bytes": 1243861,
                "save_as": "apt29_day1_zeek_combined.log",
            },
        ],
    },
}


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def fail(message):
    print("")
    print("sode-fetch: STOPPED - " + message)
    sys.exit(2)


def human(size):
    if size >= 1024 * 1024:
        return "%.1f MB" % (size / (1024.0 * 1024.0))
    if size >= 1024:
        return "%.1f KB" % (size / 1024.0)
    return "%d bytes" % size


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(CHUNK)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def final_spec(entry):
    """Size and fingerprint of the file that ends up in the datasets folder."""
    inner = entry.get("unzip")
    if inner:
        return inner["bytes"], inner["sha256"]
    return entry["bytes"], entry["sha256"]


def is_present(entry):
    """True if the final file is already there and intact."""
    target = os.path.join(DATASETS_DIR, entry["save_as"])
    size, digest = final_spec(entry)
    if not os.path.isfile(target) or os.path.getsize(target) != size:
        return False
    return sha256_of(target) == digest


def remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def download(url, dest, expected_bytes, expected_sha):
    """Download url to dest, checking size and fingerprint. Returns nothing;
    stops the program with a clear message on any problem."""
    part = dest + ".part"
    digest = hashlib.sha256()
    received = 0
    next_mark = 25
    request = urllib.request.Request(url, headers={"User-Agent": "sode-fetch/0"})
    try:
        with urllib.request.urlopen(request, timeout=60) as response, open(part, "wb") as out:
            while True:
                block = response.read(CHUNK)
                if not block:
                    break
                received += len(block)
                if received > expected_bytes:
                    break
                out.write(block)
                digest.update(block)
                percent = received * 100 // expected_bytes
                while expected_bytes > 5 * CHUNK and percent >= next_mark and next_mark < 100:
                    print("      ... %d%%" % next_mark)
                    next_mark += 25
    except urllib.error.HTTPError as err:
        remove(part)
        fail("the server answered HTTP %s for %s" % (err.code, url))
    except (urllib.error.URLError, OSError) as err:
        remove(part)
        fail("could not download %s (%s). Check the internet connection and run "
             "the same command again." % (url, getattr(err, "reason", err)))
    if received != expected_bytes:
        remove(part)
        fail("%s has the wrong size (got %d bytes, expected %d). Nothing was kept."
             % (os.path.basename(dest), received, expected_bytes))
    if digest.hexdigest() != expected_sha:
        remove(part)
        fail("%s does not match its recorded fingerprint. Nothing was kept."
             % os.path.basename(dest))
    os.replace(part, dest)


def unpack(archive, inner, dest):
    """Unpack the one expected file from a zip archive, checking it first."""
    part = dest + ".part"
    try:
        with zipfile.ZipFile(archive) as bundle:
            names = [i for i in bundle.infolist() if not i.is_dir()]
            if len(names) != 1 or names[0].filename != inner["member"]:
                fail("%s does not contain exactly the expected file. Nothing was unpacked."
                     % os.path.basename(archive))
            info = names[0]
            if info.file_size != inner["bytes"]:
                fail("the file inside %s has an unexpected size. Nothing was unpacked."
                     % os.path.basename(archive))
            digest = hashlib.sha256()
            written = 0
            with bundle.open(info) as source, open(part, "wb") as out:
                while True:
                    block = source.read(CHUNK)
                    if not block:
                        break
                    written += len(block)
                    if written > inner["bytes"]:
                        break
                    out.write(block)
                    digest.update(block)
    except zipfile.BadZipFile:
        remove(part)
        fail("%s is not a readable zip archive." % os.path.basename(archive))
    if written != inner["bytes"] or digest.hexdigest() != inner["sha256"]:
        remove(part)
        fail("the file unpacked from %s does not match its recorded fingerprint. "
             "Nothing was kept." % os.path.basename(archive))
    os.replace(part, dest)


def fetch(name):
    spec = CATALOG[name]
    print("")
    print("sode-fetch: dataset '%s'" % name)
    print("  %s" % spec["title"])
    print("  source             : %s at version %s" % (SOURCE_REPO, SOURCE_COMMIT[:12]))
    os.makedirs(DATASETS_DIR, exist_ok=True)
    for entry in spec["files"]:
        target = os.path.join(DATASETS_DIR, entry["save_as"])
        size, _ = final_spec(entry)
        if is_present(entry):
            print("  already here       : %s (%s, fingerprint OK)" % (target, human(size)))
            continue
        url = BASE_URL + entry["path"]
        inner = entry.get("unzip")
        if inner:
            archive = os.path.join(DATASETS_DIR, os.path.basename(entry["path"]))
            print("  downloading        : %s (%s)" % (os.path.basename(archive), human(entry["bytes"])))
            download(url, archive, entry["bytes"], entry["sha256"])
            print("  unpacking          : %s (%s)" % (entry["save_as"], human(inner["bytes"])))
            unpack(archive, inner, target)
            remove(archive)
        else:
            print("  downloading        : %s (%s)" % (entry["save_as"], human(entry["bytes"])))
            download(url, target, entry["bytes"], entry["sha256"])
        print("  saved              : %s (%s, fingerprint OK)" % (target, human(size)))
    print("  result             : OK")


def show_catalog():
    print("")
    print("sode-fetch: datasets available")
    for name in sorted(CATALOG):
        spec = CATALOG[name]
        total = sum(final_spec(e)[0] for e in spec["files"])
        have = all(is_present(e) for e in spec["files"])
        print("  %-15s %-9s %s" % (name, "[here]" if have else "[missing]", human(total)))
        print("  %-15s %s" % ("", spec["title"]))
    print("")
    print("To fetch one:  docker compose run --rm tools python tools/sode_fetch.py NAME")


def main():
    parser = argparse.ArgumentParser(description="Download the public datasets used in the SODE lab.")
    parser.add_argument("names", nargs="*", help="dataset name(s) from the list")
    parser.add_argument("--all", action="store_true", help="fetch every dataset in the list")
    args = parser.parse_args()

    names = sorted(CATALOG) if args.all else args.names
    if not names:
        show_catalog()
        return
    for name in names:
        if name not in CATALOG:
            fail("there is no dataset named '%s'. Run the command without a name "
                 "to see the list." % name)
    for name in names:
        fetch(name)


if __name__ == "__main__":
    main()
