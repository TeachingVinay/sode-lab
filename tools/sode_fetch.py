#!/usr/bin/env python3
"""
sode-fetch v0.3 - download the datasets used in the SODE lab.

What it does, in order:
  1. Looks up the dataset you name in a fixed list (the CATALOG below).
  2. Downloads each file from one pinned version of the public OTRF
     Security Datasets repository, so everyone gets identical data.
     One dataset, "workstation-baseline", is the lab's own recording of an
     ordinary Windows machine; it comes from a release of this lab's own
     repository instead.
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
  docker compose run --rm tools python tools/sode_fetch.py --labels NAME
                                (fetch the answer labels of one dataset)

Answer labels say, for some records of a dataset, whether they are attack,
benign or unknown. The rule tester (tools/sode_validate.py) counts a rule's
matches against them. A label file is published during the course, in the
week that uses it; before that week this tool reports that it is not there yet.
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

# The lab's own recording is published as a file of one release of the lab's
# repository. A release file is fixed by its tag, like a pinned version.
OWN_REPO = "TeachingVinay/sode-lab"
OWN_RELEASE = "datasets-2026-12"
OWN_URL = "https://github.com/%s/releases/download/%s/" % (OWN_REPO, OWN_RELEASE)

DATASETS_DIR = "datasets"
CHUNK = 1024 * 1024

# Each dataset is a list of files. For every file:
#   path    where it sits in the source repository
#   url     (only for the lab's own recording) the full download address;
#           "path" then only gives the file name
#   sha256  fingerprint of the downloaded file
#   bytes   size of the downloaded file
#   save_as final file name in the datasets folder
#   dataset the name the file is loaded under in the lab (tools/sode_load.py)
#   benign  true if nothing in the file is an attack: every match of a rule
#           on it is then a false alarm (tools/sode_validate.py says so)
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
                "dataset": "lsass-comsvcs",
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
                "dataset": "apt29-day1-host",
            },
            {
                "path": "datasets/compound/apt29/day1/zeek/combined_zeek.log",
                "sha256": "2b3268dd04f54e0bc3d6b11fdec85e821a0be7b4754b71d7fd7c9595a7d235d1",
                "bytes": 1243861,
                "save_as": "apt29_day1_zeek_combined.log",
                "dataset": "apt29-day1-net",
            },
        ],
    },
    # Small recordings of one technique each (Week 6 onwards).
    "remote-service-1": {
        "title": "Remote service creation, first tool (three hosts, 4,348 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/lateral_movement/host/"
                        "empire_psexec_dcerpc_tcp_svcctl.zip",
                "sha256": "8f40e7fc86bbbf31ebd50b3ba537cf0f4378392ae3e74de84bee00aeb0de1fa5",
                "bytes": 656179,
                "unzip": {
                    "member": "empire_psexec_dcerpc_tcp_svcctl_2020-09-20121608.json",
                    "sha256": "968c4b699f7239d106577b2b8e206edfaf812f193a60e663966258af67a56acc",
                    "bytes": 12650959,
                },
                "save_as": "empire_psexec_dcerpc_tcp_svcctl_2020-09-20121608.json",
                "dataset": "remote-service-1",
            },
        ],
    },
    "remote-service-2": {
        "title": "Remote service creation, second tool (three hosts, 3,390 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/lateral_movement/host/"
                        "covenant_sharpsc_create_dcerpc_smb_svcctl.zip",
                "sha256": "77487bbd1fc7954adbc9ba07bfeeeb9d57192b0f0e0f54e1ee5a05c71a5be84a",
                "bytes": 276984,
                "unzip": {
                    "member": "covenant_sharpsc_create_dcerpc_smb_svcctl_2020-08-06022635.json",
                    "sha256": "e958724950b4363db2ae2bd868b91c3d728045e7704a49f45026b0077f3838b6",
                    "bytes": 7282299,
                },
                "save_as": "covenant_sharpsc_create_dcerpc_smb_svcctl_2020-08-06022635.json",
                "dataset": "remote-service-2",
            },
        ],
    },
    "remote-service-3": {
        "title": "Remote service creation, third tool (three hosts, 7,504 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/lateral_movement/host/"
                        "empire_smbexec_dcerpc_smb_svcctl.zip",
                "sha256": "c0fc435c9ce0ecdc7cd57b4055977b949ac6b1cae9d7f4ce7aa0f0e5eae7d7f1",
                "bytes": 753172,
                "unzip": {
                    "member": "empire_smbexec_dcerpc_smb_svcctl_2020-09-20025716.json",
                    "sha256": "04411a61f42eb9723d4e4abaa1ef9bba9883d118d0e55091993e577e6cb49ff7",
                    "bytes": 20686465,
                },
                "save_as": "empire_smbexec_dcerpc_smb_svcctl_2020-09-20025716.json",
                "dataset": "remote-service-3",
            },
        ],
    },
    "remote-management-1": {
        "title": "Remote command over Windows Remote Management (three hosts, 4,284 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/lateral_movement/host/"
                        "covenant_psremoting_command.zip",
                "sha256": "4a2e0f9688c87a90b17b608ff38fb2230ceb7305ea0368703dcfe53269e3f096",
                "bytes": 359550,
                "unzip": {
                    "member": "covenant_psremoting_command_2020-08-06115603.json",
                    "sha256": "2e749fa04bf44837d8bf78db303cdd1937b05e15f89f5cd67bb982f14f103de2",
                    "bytes": 9592189,
                },
                "save_as": "covenant_psremoting_command_2020-08-06115603.json",
                "dataset": "remote-management-1",
            },
        ],
    },
    "share-copy-1": {
        "title": "File copied to another machine over a file share (three hosts, 506 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/lateral_movement/host/"
                        "covenant_copy_smb_CreateRequest.zip",
                "sha256": "a43e5f20cb412fc068c9e2449e5a7bd0cf8456ebe6a782e69301ea0905590871",
                "bytes": 25786,
                "unzip": {
                    "member": "covenant_copy_smb_CreateRequest_2020-09-22145302.json",
                    "sha256": "62ef44eb2cac434d9f26ae762f42defe253f0bc1dd61b0d09e17f5b715b4d2d3",
                    "bytes": 665742,
                },
                "save_as": "covenant_copy_smb_CreateRequest_2020-09-22145302.json",
                "dataset": "share-copy-1",
            },
        ],
    },
    "wmi-process-1": {
        "title": "Process started on another machine through WMI (three hosts, 2,343 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/lateral_movement/host/"
                        "covenant_sharpwmi_create_dcerpc_wmi.zip",
                "sha256": "6ff5d99660a2ce3691d198e63398ea50d8112472c469c756eeb82b83440ce626",
                "bytes": 195240,
                "unzip": {
                    "member": "covenant_sharpwmi_create_dcerpc_wmi_2020-08-06035621.json",
                    "sha256": "679715addd91990b31db353ecc1952de8ff9aadbdf7a23cb7b1a1de37a823930",
                    "bytes": 4416879,
                },
                "save_as": "covenant_sharpwmi_create_dcerpc_wmi_2020-08-06035621.json",
                "dataset": "wmi-process-1",
            },
        ],
    },
    "scheduled-task-1": {
        "title": "Scheduled task created on another machine (two hosts, 1,041 events)",
        "files": [
            {
                "path": "datasets/atomic/windows/lateral_movement/host/"
                        "schtask_create.zip",
                "sha256": "74394c64b660d5b229936d00ea8b3ceb900126cd9e261f58fa2be766579ec5de",
                "bytes": 126281,
                "unzip": {
                    "member": "schtask_create_2020-12-1907003032.json",
                    "sha256": "b206c5200ccbe96eecf99d6f96c2362fa45035df2d3a6417f3ae11a1779473d8",
                    "bytes": 2036014,
                },
                "save_as": "schtask_create_2020-12-1907003032.json",
                "dataset": "scheduled-task-1",
            },
        ],
    },
    # The lab's own recording: one ordinary Windows 11 machine, no attack.
    "workstation-baseline": {
        "title": "Ordinary Windows 11 workstation, no attack: ten days of idle running, "
                 "Windows updates and one session of administration work "
                 "(one host, 179,623 events)",
        "source": "%s, release %s (the lab's own recording)" % (OWN_REPO, OWN_RELEASE),
        "files": [
            {
                "path": "workstation-baseline.zip",
                "url": OWN_URL + "workstation-baseline.zip",
                "sha256": "8ff0ca9b7765a58296f84f7b815e4c361566ebd7ae6a7e2256b9bba96758d99e",
                "bytes": 8001570,
                "unzip": {
                    "member": "workstation_baseline_2026-12.json",
                    "sha256": "d65b3e30812c413c7a727229b2a828b82bb0ceafc57171620acc8d5b36280c31",
                    "bytes": 186849058,
                },
                "save_as": "workstation_baseline_2026-12.json",
                "dataset": "workstation-baseline",
                "benign": True,
            },
        ],
    },
}


# Answer labels, one file for one dataset. They are release files of the
# lab's own repository, published in the week that uses them.
#   week    the teaching week from which the file is available
LABELS = {
    "apt29-day1-host": {
        "title": "the 23 records of Security event 4697 (a service was installed): "
                 "attack, benign or unknown",
        "url": "https://github.com/%s/releases/download/labels-apt29-day1-host-v1/"
               "apt29-day1-host.labels.yml" % OWN_REPO,
        "sha256": "7707d9e7529680c08ea7571c9c27bd30f9bfc7de6ffbf272dd00a50055c9558f",
        "bytes": 5637,
        "week": 6,
    },
}


def labels_path(dataset):
    """Where the label file of a dataset is kept once it has been fetched."""
    return os.path.join(DATASETS_DIR, "%s.labels.yml" % dataset)


def benign_datasets():
    """Datasets in which nothing is an attack."""
    return {entry.get("dataset") or name
            for name, spec in CATALOG.items()
            for entry in spec["files"] if entry.get("benign")}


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


def download(url, dest, expected_bytes, expected_sha, if_missing=None):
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
        if err.code == 404 and if_missing:
            fail(if_missing)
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
    print("  source             : %s" % (spec.get("source")
                                        or "%s at version %s" % (SOURCE_REPO, SOURCE_COMMIT[:12])))
    os.makedirs(DATASETS_DIR, exist_ok=True)
    for entry in spec["files"]:
        target = os.path.join(DATASETS_DIR, entry["save_as"])
        size, _ = final_spec(entry)
        if is_present(entry):
            print("  already here       : %s (%s, fingerprint OK)" % (target, human(size)))
            continue
        url = entry.get("url") or BASE_URL + entry["path"]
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


def fetch_labels(dataset):
    spec = LABELS[dataset]
    target = labels_path(dataset)
    print("")
    print("sode-fetch: answer labels for '%s'" % dataset)
    print("  %s" % spec["title"])
    os.makedirs(DATASETS_DIR, exist_ok=True)
    if os.path.isfile(target) and os.path.getsize(target) == spec["bytes"] \
            and sha256_of(target) == spec["sha256"]:
        print("  already here       : %s (fingerprint OK)" % target)
    else:
        print("  downloading        : %s (%s)" % (os.path.basename(target), human(spec["bytes"])))
        download(spec["url"], target, spec["bytes"], spec["sha256"],
                 if_missing="the answer labels for '%s' are not published yet. They are made "
                            "available in Week %d of the course." % (dataset, spec["week"]))
        print("  saved              : %s (fingerprint OK)" % target)
    print("  result             : OK")


def show_catalog():
    print("")
    print("sode-fetch: datasets available")
    for name in sorted(CATALOG):
        spec = CATALOG[name]
        total = sum(final_spec(e)[0] for e in spec["files"])
        have = all(is_present(e) for e in spec["files"])
        print("  %-20s %-9s %s" % (name, "[here]" if have else "[missing]", human(total)))
        print("  %-20s %s" % ("", spec["title"]))
    print("")
    print("sode-fetch: answer labels (published during the course)")
    for name in sorted(LABELS):
        have = os.path.isfile(labels_path(name))
        print("  %-20s %-9s from Week %d: %s" % (name, "[here]" if have else "[missing]",
                                               LABELS[name]["week"], LABELS[name]["title"]))
    print("")
    print("To fetch one:  docker compose run --rm tools python tools/sode_fetch.py NAME")
    print("To load one :  docker compose run --rm tools python tools/sode_load.py NAME")


def main():
    parser = argparse.ArgumentParser(description="Download the public datasets used in the SODE lab.")
    parser.add_argument("names", nargs="*", help="dataset name(s) from the list")
    parser.add_argument("--all", action="store_true", help="fetch every dataset in the list")
    parser.add_argument("--labels", metavar="NAME", action="append", default=[],
                        help="fetch the answer labels of this dataset")
    args = parser.parse_args()

    for dataset in args.labels:
        if dataset not in LABELS:
            fail("there are no answer labels for '%s'. Labels exist for: %s."
                 % (dataset, ", ".join(sorted(LABELS))))
    for dataset in args.labels:
        fetch_labels(dataset)
    if args.labels and not (args.all or args.names):
        return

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
