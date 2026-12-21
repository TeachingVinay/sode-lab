#!/usr/bin/env python3
"""
sode tag data v0.1 - the two lists that the Sigma rule checker needs.

"sigma check" compares the tags of a rule (attack.t1569.002, attack.execution,
...) with two public lists: MITRE ATT&CK and MITRE D3FEND. The Sigma library
downloads both the first time a tag is checked and keeps them in a folder of
the user. A tools container is thrown away after every command, so without
this file the lists (about 55 MB) would be downloaded at every run.

This file puts both lists into the tools image when the image is built:
  - ATT&CK at one fixed version, checked against a recorded fingerprint, so
    that everyone's checker knows the same techniques;
  - D3FEND as published on the day of the build (no rule in the lab uses it;
    the checker only needs the list to be there).

If a download fails, the image is still built: the rest of the lab does not
need these lists. The line printed at the end says what is in the image.

Usage:
  python tools/tag_data.py            (what is in the image now)
  python tools/tag_data.py --build    (used by tools/Dockerfile)
"""

import hashlib
import os
import sys
import tempfile
import time
import urllib.request

ATTACK_VERSION = "20.1"  # published 5 November 2026
ATTACK_URL = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
              "enterprise-attack/enterprise-attack-%s.json" % ATTACK_VERSION)
ATTACK_SHA256 = "539a843a7b53ed9749740b2123dddae3726b1a4831841c32aca740b011b910b5"
ATTACK_BYTES = 55277605


def stored(module, key, version_key):
    """The version of a list kept in the image, or None. Never downloads."""
    try:
        data = module._get_cache().get(key)
    except Exception:
        return None
    return (data or {}).get(version_key) if isinstance(data, dict) else None


def download_attack(dest):
    last = None
    for attempt in (1, 2, 3):
        try:
            digest, size = hashlib.sha256(), 0
            with urllib.request.urlopen(ATTACK_URL, timeout=120) as response, open(dest, "wb") as out:
                while True:
                    block = response.read(1024 * 1024)
                    if not block:
                        break
                    out.write(block)
                    digest.update(block)
                    size += len(block)
            if size != ATTACK_BYTES or digest.hexdigest() != ATTACK_SHA256:
                raise OSError("the file does not match its recorded fingerprint")
            return None
        except Exception as err:  # any network or file problem: try again, then give up
            last = err
            time.sleep(3 * attempt)
    return last


def build():
    from sigma.data import mitre_attack, mitre_d3fend
    print("sode tag data: putting the rule checker's lists into the image")
    path = os.path.join(tempfile.gettempdir(), "enterprise-attack.json")
    problem = download_attack(path)
    if problem is None:
        try:
            mitre_attack.clear_cache()
            mitre_attack.set_url(path)
            print("  ATT&CK  : version %s stored" % mitre_attack.mitre_attack_version)
        except Exception as err:
            problem = err
    if problem is not None:
        print("  ATT&CK  : WARNING - not stored (%s)" % problem)
    if os.path.exists(path):
        os.remove(path)
    try:
        print("  D3FEND  : version %s stored" % mitre_d3fend.mitre_d3fend_version)
    except Exception as err:
        print("  D3FEND  : WARNING - not stored (%s)" % err)


def status():
    from sigma.data import mitre_attack, mitre_d3fend
    attack = stored(mitre_attack, "mitre_attack_data", "mitre_attack_version")
    d3fend = stored(mitre_d3fend, "mitre_d3fend_data", "mitre_d3fend_version")
    print("")
    print("sode tag data: the rule checker's lists in this tools image")
    print("  ATT&CK  : %s" % ("version %s%s" % (attack, "" if str(attack) == ATTACK_VERSION
                                                 else " (the lab expects %s)" % ATTACK_VERSION)
                              if attack else "MISSING"))
    print("  D3FEND  : %s" % ("version %s" % d3fend if d3fend else "MISSING"))
    if attack and d3fend:
        print("  result  : OK")
        return 0
    print("  result  : INCOMPLETE - \"sigma check\" will try to download what is missing at every run,")
    print("            and stops with an error if it cannot.")
    print("            To repair, with a working internet connection:")
    print("            docker compose build --no-cache tools")
    if attack and not d3fend:
        print("            Until then the checker works with:  sigma check -x d3_fendtag rules/")
    return 1


if __name__ == "__main__":
    if "--build" in sys.argv[1:]:
        build()
        sys.exit(0)
    sys.exit(status())
