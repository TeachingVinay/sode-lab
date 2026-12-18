#!/usr/bin/env python3
"""
sode-setup v0.2 - prepare Elasticsearch for the SODE lab data.

Elasticsearch decides how each field is stored when it first sees it. For
most fields the built-in choice for logs is right: an exact, case-sensitive
"keyword". Two kinds of field need a different choice:

  - Very long values (PowerShell script text, call traces). A keyword field
    silently skips values over 1,024 characters, so searches miss them.
    These are stored as "wildcard" instead, which has no length limit and
    is still exact and case-sensitive.
  - Zeek's own address fields (id.orig_h, id.resp_h). Stored as "ip", so
    that address-range conditions in rules work.

This tool installs that choice as a small template named logs@custom, the
customisation point Elastic documents for the logs-*-* data streams.
Nothing else is changed: every other field keeps the built-in mapping.

A template only applies to data loaded after it. Data already loaded keeps
its old mapping, so the lab datasets must be removed and loaded again.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_setup.py           (show status)
  docker compose run --rm tools python tools/sode_setup.py --apply   (install the template)
  docker compose run --rm tools python tools/sode_setup.py --reset   (remove the loaded lab data)
"""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sode_replay import NAMESPACE, Elastic, fail

TEMPLATE_NAME = "logs@custom"
OWNER = "sode-lab"
VERSION = 1

LONG_TEXT = {"type": "wildcard"}

TEMPLATE = {
    "template": {
        "mappings": {
            "properties": {
                "id": {"properties": {
                    "orig_h": {"type": "ip"},
                    "resp_h": {"type": "ip"},
                    "orig_p": {"type": "long"},
                    "resp_p": {"type": "long"},
                }},
                "powershell": {"properties": {
                    "file": {"properties": {"script_block_text": LONG_TEXT}},
                }},
                "winlog": {"properties": {"event_data": {"properties": {
                    "CallTrace": LONG_TEXT,
                    "ScriptBlockText": LONG_TEXT,
                    "Payload": LONG_TEXT,
                    "ContextInfo": LONG_TEXT,
                    "Data": LONG_TEXT,
                    "HostApplication": LONG_TEXT,
                    "CommandLine": LONG_TEXT,
                    "ParentCommandLine": LONG_TEXT,
                }}}},
            }
        }
    },
    "version": VERSION,
    "_meta": {"managed_by": OWNER,
              "description": "SODE lab: long text fields as wildcard, Zeek address fields as ip"},
}

# Fields whose stored type is reported, with the type the lab expects.
EXPECTED = [
    ("powershell.file.script_block_text", "wildcard"),
    ("winlog.event_data.CallTrace", "wildcard"),
    ("winlog.event_data.ScriptBlockText", "wildcard"),
    ("winlog.event_data.ContextInfo", "wildcard"),
    ("id.resp_h", "ip"),
    ("process.command_line", "wildcard"),
    ("process.name", "keyword"),
    ("host.name", "keyword"),
    ("event.code", "keyword"),
    ("service.name", "keyword"),
    ("winlog.event_data.ServiceFileName", "keyword"),
    ("winlog.channel", "keyword"),
    ("winlog.event_data.Company", "keyword"),
    ("source.ip", "ip"),
    ("destination.port", "long"),
    ("labels.sode_original_time", None),    # None = shown, no fixed expectation
    ("winlog.logon.id", None),
    ("message", None),
]


def current_template(es):
    status, result = es.call("GET", "/_component_template/" + TEMPLATE_NAME)
    if status == 404:
        return None
    if status != 200:
        fail("could not read the template (HTTP %s): %s" % (status, json.dumps(result)[:300]))
    found = result.get("component_templates") or []
    return found[0].get("component_template") if found else None


def lab_streams(es):
    status, result = es.call("GET", "/_data_stream/logs-*-%s" % NAMESPACE)
    if status != 200:
        return []
    return sorted(d.get("name") for d in result.get("data_streams", []))


def show_status(es):
    template = current_template(es)
    print("")
    print("sode-setup: status")
    if template is None:
        print("  template %s : not installed" % TEMPLATE_NAME)
    else:
        meta = template.get("_meta") or {}
        owner = meta.get("managed_by") or "someone else"
        print("  template %s : installed (by %s, version %s)"
              % (TEMPLATE_NAME, owner, template.get("version")))
    streams = lab_streams(es)
    status, count = es.call("GET", "/logs-*-%s/_count?ignore_unavailable=true&allow_no_indices=true" % NAMESPACE)
    total = count.get("count", 0) if status == 200 else 0
    print("  lab data streams       : %d, holding %d events" % (len(streams), total))
    if not streams:
        return
    # The stored type is read from the mapping itself. The "field capabilities"
    # request would not do: it reports keyword, constant_keyword and wildcard
    # all as "keyword".
    names = ",".join(name for name, _ in EXPECTED)
    status, mapping = es.call("GET", "/logs-*-%s/_mapping/field/%s?ignore_unavailable=true" % (NAMESPACE, names))
    if status != 200:
        print("  field types            : could not be read (HTTP %s)" % status)
        return
    fields = {}
    for index in mapping.values():
        for name, entry in (index.get("mappings") or {}).items():
            for leaf in (entry.get("mapping") or {}).values():
                if leaf.get("type"):
                    fields.setdefault(name, set()).add(leaf["type"])
    print("  field types in the loaded data:")
    problems = 0
    for name, wanted in EXPECTED:
        kinds = sorted(fields.get(name) or [])
        if not kinds:
            print("    %-40s not present in the loaded data" % name)
            continue
        if wanted is None:
            verdict = "(shown for information)"
        else:
            verdict = "as expected" if kinds == [wanted] else "EXPECTED %s" % wanted
            if kinds != [wanted]:
                problems += 1
        print("    %-40s %-10s %s" % (name, "/".join(kinds), verdict))
    if problems:
        print("  %d field(s) differ. If the template was installed after the data was loaded," % problems)
        print("  run this tool with --reset and load the datasets again.")


def apply_template(es, force):
    existing = current_template(es)
    if existing is not None:
        owner = (existing.get("_meta") or {}).get("managed_by")
        if owner != OWNER and not force:
            fail("a template named %s already exists and was not made by this tool. "
                 "Nothing was changed. Tell your instructor, or run again with --force "
                 "to replace it." % TEMPLATE_NAME)
    status, result = es.call("PUT", "/_component_template/" + TEMPLATE_NAME, TEMPLATE)
    if status != 200 or not result.get("acknowledged"):
        fail("Elasticsearch did not accept the template (HTTP %s): %s"
             % (status, json.dumps(result)[:500]))
    print("")
    print("sode-setup: template %s installed" % TEMPLATE_NAME)
    if lab_streams(es):
        print("  Lab data is already loaded and still uses the old mapping.")
        print("  Next: run this tool with --reset, then load the datasets again.")
    else:
        print("  No lab data is loaded yet. Load the datasets as usual.")


def reset_data(es):
    streams = lab_streams(es)
    print("")
    if not streams:
        print("sode-setup: no lab data streams to remove")
        return
    status, result = es.call("DELETE", "/_data_stream/logs-*-%s" % NAMESPACE, timeout=300)
    if status != 200 or not result.get("acknowledged"):
        fail("could not remove the lab data streams (HTTP %s): %s"
             % (status, json.dumps(result)[:500]))
    print("sode-setup: removed %d lab data streams" % len(streams))
    for name in streams:
        print("  - %s" % name)
    print("  Next: load the datasets again with tools/sode_replay.py.")


def main():
    parser = argparse.ArgumentParser(description="Prepare Elasticsearch for the SODE lab data.")
    parser.add_argument("--apply", action="store_true", help="install the logs@custom template")
    parser.add_argument("--reset", action="store_true", help="remove the loaded lab data (logs-*-sode)")
    parser.add_argument("--force", action="store_true", help="replace a logs@custom template made by someone else")
    args = parser.parse_args()

    es = Elastic(os.environ.get("ES_URL", "http://elasticsearch:9200"),
                 os.environ.get("ES_USER", "elastic"),
                 os.environ.get("ES_PASSWORD", ""))
    status, info = es.call("GET", "/")
    if status != 200:
        fail("cannot reach Elasticsearch (HTTP %s): %s" % (status, json.dumps(info)[:300]))

    if args.apply:
        apply_template(es, args.force)
    if args.reset:
        reset_data(es)
    show_status(es)


if __name__ == "__main__":
    main()
