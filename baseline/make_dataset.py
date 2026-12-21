#!/usr/bin/env python3
"""
make_dataset.py - turn the converted baseline export into the dataset
"workstation-baseline" that the lab loads.

The baseline is the lab's own recording of one ordinary Windows 11 machine
(a virtual machine named WS-BASELINE): several days of idle running and
Windows updating, and a scripted session of legitimate administration work
(see Invoke-AdminDay.ps1). Nothing in it is an attack. It is what detection
rules should stay quiet on.

Steps that produced the published dataset:
  1. In the virtual machine:  wevtutil epl  for the four event logs
     (Sysmon, Security and the two PowerShell logs).
  2. evtx2json.py turns the .evtx files into one JSON event per line.
  3. This script keeps the events that belong to the recording and makes
     the few values neutral that would identify the computer it was made on.

What this script keeps:
  - events of the computer WS-BASELINE only (the Windows setup phase ran
    under two other computer names and a wrong clock);
  - events from the official start of the recording up to the moment before
    the instructor signed in to make the export.

What this script changes (and nothing else):
  - the name of the laptop that hosted the virtual machine  -> HV-HOST
  - addresses of other computers on the campus network (10.83.x.x), which
    Windows contacted for update sharing             -> 10.99.1.1, 10.99.1.2, ...
  - true / false values are written as the text "true" / "false", as they
    are in the event itself (the converter writes them as JSON booleans).

Usage:
  python3 evtx2json.py events.json sysmon.evtx security.evtx powershell-operational.evtx powershell-classic.evtx
  python3 make_dataset.py events.json workstation_baseline_2026-12.json
"""

import collections
import json
import re
import sys

COMPUTER = "WS-BASELINE"
START = "2026-12-08T10:12:28"        # UTC: official start of the recording
END = "2026-12-18T07:20:00"          # UTC: just before the export session

HOST_REAL = re.compile(r"CCDS-6201019707(\.staff\.main\.ntu\.edu\.sg)?", re.IGNORECASE)
HOST_NEUTRAL = "HV-HOST"
HOST_NEUTRAL_CAMPUS = "HV-HOST.campus.example"

CAMPUS_FORWARD = re.compile(r"(?<![\d.])10\.83\.(\d{1,3})\.(\d{1,3})(?![\d.])")
CAMPUS_REVERSE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.83\.10\.in-addr\.arpa", re.IGNORECASE)


def main():
    if len(sys.argv) != 3:
        print(__doc__)
        sys.exit(2)
    source, target = sys.argv[1], sys.argv[2]

    numbers = {}                      # (third, fourth) part of a campus address -> its neutral number
    kept = collections.Counter()
    dropped = collections.Counter()
    changed = collections.Counter()

    def number_of(third, fourth):
        key = (third, fourth)
        if key not in numbers:
            numbers[key] = len(numbers) + 1
        return numbers[key]

    def host(match):
        changed["host name"] += 1
        return HOST_NEUTRAL_CAMPUS if match.group(1) else HOST_NEUTRAL

    def forward(match):
        changed["campus address"] += 1
        return "10.99.1.%d" % number_of(match.group(1), match.group(2))

    def reverse(match):
        changed["campus address (reverse lookup)"] += 1
        return "%d.1.99.10.in-addr.arpa" % number_of(match.group(2), match.group(1))

    first = last = None
    with open(source, "r", encoding="utf-8") as events, \
            open(target, "w", encoding="utf-8", newline="\n") as out:
        for line in events:
            ev = json.loads(line)
            if ev.get("Hostname") != COMPUTER:
                dropped["other computer name (Windows setup phase)"] += 1
                continue
            when = (ev.get("TimeCreated") or "")[:19]
            if when < START:
                dropped["before the start of the recording"] += 1
                continue
            if when >= END:
                dropped["after the end of the recording"] += 1
                continue
            for key, value in ev.items():
                if value is True:
                    ev[key] = "true"
                elif value is False:
                    ev[key] = "false"
            text = json.dumps(ev, ensure_ascii=False)
            text = HOST_REAL.sub(host, text)
            text = CAMPUS_REVERSE.sub(reverse, text)
            text = CAMPUS_FORWARD.sub(forward, text)
            out.write(text + "\n")
            kept[ev.get("Channel")] += 1
            first = when if first is None or when < first else first
            last = when if last is None or when > last else last

    print("make_dataset: %s" % target)
    print("  events kept        : %d" % sum(kept.values()))
    for channel, count in sorted(kept.items()):
        print("    %-45s %d" % (channel, count))
    print("  first and last     : %sZ  and  %sZ" % (first, last))
    for reason, count in sorted(dropped.items()):
        print("  dropped            : %d  %s" % (count, reason))
    for what, count in sorted(changed.items()):
        print("  made neutral       : %d  %s" % (count, what))
    print("  campus addresses   : %d different ones" % len(numbers))


if __name__ == "__main__":
    main()
