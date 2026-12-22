#!/usr/bin/env python3
"""
sode-setup v0.5 - prepare Elasticsearch and Kibana for the SODE lab data.

It does two things.

1. Field settings in Elasticsearch. Elasticsearch decides how each field is
   stored when it first sees it. For most fields the built-in choice for logs
   is right: an exact, case-sensitive "keyword". Two kinds of field need a
   different choice:

   - Long values (PowerShell script text, call traces, command lines). A
     keyword field silently skips values over 1,024 characters, so searches
     miss them. These are stored as "wildcard" instead, which is still exact
     and case-sensitive and keeps values up to 8,191 characters searchable
     (Elasticsearch's limit for logs data; longer values are stored but
     cannot be searched).
   - Zeek's own address fields (id.orig_h, id.resp_h). Stored as "ip", so
     that address-range conditions in rules work.

   This choice is installed as a small template named logs@custom, the
   customisation point Elastic documents for the logs-*-* data streams.
   Nothing else is changed: every other field keeps the built-in mapping.

   A template only applies to data loaded after it. Data already loaded keeps
   its old mapping, so install the template BEFORE loading any dataset.

2. The data view in Kibana. Kibana shows data through a "data view": a named
   pattern that says which data to search. The lab's data view is named
   "SODE logs" and covers every lab dataset (logs-*-sode). The tool creates
   it and makes it Kibana's default data view.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_setup.py           (show status)
  docker compose run --rm tools python tools/sode_setup.py --apply   (install the template, create the data view)
  docker compose run --rm tools python tools/sode_setup.py --reset   (remove the loaded lab data)

Running --apply again is safe: what is already in place is left as it is.
"""

import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sode_replay import NAMESPACE, Elastic, fail

TEMPLATE_NAME = "logs@custom"
OWNER = "sode-lab"
VERSION = 1

# The Kibana data view of the lab
VIEW_ID = "sode-logs"
VIEW_NAME = "SODE logs"
VIEW_PATTERN = "logs-*-%s" % NAMESPACE

# The largest public Sigma rule for Windows at the lab's pin (SigmaHQ 76e3698,
# "Vulnerable Driver Load") converts to a query with 4,432 conditions.
LARGEST_RULE = 4432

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
    ("destination.ip", "ip"),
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


class Kibana:
    """The few Kibana requests this tool needs. Kibana runs beside
    Elasticsearch and accepts the same user and password."""

    def __init__(self, url, user, password):
        self.url = url.rstrip("/")
        token = base64.b64encode((user + ":" + password).encode()).decode()
        self.auth = "Basic " + token

    def call(self, method, path, body=None, timeout=30, version=None):
        data = None
        headers = {"Authorization": self.auth, "kbn-xsrf": "true"}
        if version:
            headers["elastic-api-version"] = version
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                try:
                    return resp.status, json.loads(raw or b"{}")
                except ValueError:
                    return resp.status, {"text": raw.decode(errors="replace")[:300]}
        except urllib.error.HTTPError as err:
            raw = err.read()
            try:
                return err.code, json.loads(raw)
            except ValueError:
                return err.code, {"error": raw.decode(errors="replace")[:300]}
        except (urllib.error.URLError, OSError) as err:
            # Kibana is not running, or is still starting
            return None, {"error": str(getattr(err, "reason", err))}


def find_view(kb):
    """Return (state, view): state is "found", "missing" or "unreachable"."""
    status, result = kb.call("GET", "/api/data_views")
    if status != 200:
        return "unreachable", {"status": status, "detail": result}
    for view in result.get("data_view") or []:
        if view.get("title") == VIEW_PATTERN:
            return "found", view
    return "missing", None


def default_view(kb):
    status, result = kb.call("GET", "/api/data_views/default")
    return result.get("data_view_id") if status == 200 else None


def unreachable_text(info):
    if info.get("status") is None:
        return "Kibana does not answer yet"
    if info.get("status") == 503:
        return "Kibana is still starting"
    return "Kibana answered HTTP %s: %s" % (info.get("status"), json.dumps(info.get("detail"))[:200])


def apply_view(kb):
    print("")
    state, view = find_view(kb)
    if state == "unreachable":
        print("sode-setup: the data view was NOT created (%s)." % unreachable_text(view))
        print("  Kibana needs one to two minutes after the lab starts. Check with")
        print("  \"docker compose ps\" that sode-kibana is healthy, then run this command again.")
        return False
    if state == "found":
        print('sode-setup: data view "%s" (%s) is already there, left as it is'
              % (view.get("name") or view.get("title"), VIEW_PATTERN))
    else:
        body = {"data_view": {"id": VIEW_ID, "title": VIEW_PATTERN, "name": VIEW_NAME,
                              "timeFieldName": "@timestamp", "allowNoIndex": True},
                "override": False}
        status, result = kb.call("POST", "/api/data_views/data_view", body)
        if status != 200:
            print("sode-setup: Kibana did not create the data view (HTTP %s): %s"
                  % (status, json.dumps(result)[:300]))
            return False
        view = result.get("data_view") or {"id": VIEW_ID, "name": VIEW_NAME}
        print('sode-setup: data view "%s" (%s) created' % (VIEW_NAME, VIEW_PATTERN))
    if default_view(kb) != view.get("id"):
        status, result = kb.call("POST", "/api/data_views/default",
                                 {"data_view_id": view.get("id"), "force": True})
        if status == 200:
            print("  It is now Kibana's default data view.")
        else:
            print("  It could not be made the default data view (HTTP %s). You can still"
                  " pick it in Discover." % status)
    return True


def megabytes(value):
    return "%s MB" % format(int(round(value / 1048576.0)), ",")


def show_memory(es, kb):
    """Memory settings in effect, read from the running services."""
    status, stats = es.call("GET", "/_nodes/stats/jvm,os")
    if status == 200:
        for node in (stats.get("nodes") or {}).values():
            heap = ((node.get("jvm") or {}).get("mem") or {}).get("heap_max_in_bytes")
            limit = (((node.get("os") or {}).get("cgroup") or {}).get("memory") or {}).get("limit_in_bytes")
            parts = []
            if heap:
                parts.append("working memory (heap) %s" % megabytes(heap))
            try:
                if limit and int(limit) < 2 ** 50:      # a very large number means "no limit"
                    parts.append("container limit %s" % megabytes(int(limit)))
                elif limit:
                    parts.append("no container limit")
            except ValueError:
                pass                                     # "max" = no limit
            if parts:
                print("  Elasticsearch memory   : " + ", ".join(parts))
            break
    # How large a query may be. Elasticsearch works this out itself:
    # heap in MB x 64 / search threads, and never less than 1,024.
    status, info = es.call("GET", "/_nodes/os,jvm,thread_pool")
    if status == 200:
        for node in (info.get("nodes") or {}).values():
            cpus = (node.get("os") or {}).get("allocated_processors")
            pool = ((node.get("thread_pool") or {}).get("search") or {})
            threads = pool.get("size") or pool.get("max")
            heap = ((node.get("jvm") or {}).get("mem") or {}).get("heap_max_in_bytes")
            if cpus and threads and heap:
                largest = max(1024, int(heap // 1048576 * 64 // threads))
                print("  Elasticsearch queries  : %s processors in use; a query may hold up to %s conditions"
                      % (cpus, format(largest, ",")))
                if largest < LARGEST_RULE:
                    print("    TOO SMALL: the largest public rule holds %s conditions. Check ES_HEAP in the"
                          % format(LARGEST_RULE, ","))
                    print("    file .env and \"node.processors\" in docker-compose.yml.")
            break
    status, result = kb.call("GET", "/api/status")
    if status == 200:
        heap = ((((result.get("metrics") or {}).get("process") or {}).get("memory") or {}).get("heap") or {})
        if heap.get("size_limit"):
            print("  Kibana memory          : working memory limit %s" % megabytes(heap["size_limit"]))


def show_view(kb):
    state, view = find_view(kb)
    if state == "unreachable":
        print("  Kibana data view       : not checked (%s)" % unreachable_text(view))
    elif state == "missing":
        print("  Kibana data view       : not created yet. Run this tool with --apply.")
    else:
        is_default = default_view(kb) == view.get("id")
        print('  Kibana data view       : "%s" (%s)%s'
              % (view.get("name") or view.get("title"), VIEW_PATTERN,
                 ", the default data view" if is_default else ", not the default data view"))


def show_usage(kb):
    """Whether Kibana reports usage figures to Elastic ("usage collection",
    also called telemetry). Kibana does so unless it is told not to; the lab
    tells it not to, in docker-compose.yml. This line shows what Kibana itself
    says is in effect."""
    status, result = kb.call("GET", "/api/telemetry/v2/config", version="2023-10-31")
    if status != 200 or "optIn" not in result:
        return                                           # not answered: say nothing
    if result.get("optIn"):
        print("  Kibana usage reports   : ON. Kibana sends usage figures to Elastic. To turn this off,")
        print("    get the newest kit (git pull) and run \"docker compose up -d\".")
    elif result.get("allowChangingOptInStatus") is False:
        print("  Kibana usage reports   : off (Kibana sends no usage figures to Elastic)")
    else:
        print("  Kibana usage reports   : off, but they can be turned on in Kibana's settings")


def show_status(es, kb):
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
    show_view(kb)
    show_usage(kb)
    show_memory(es, kb)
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
        if (owner == OWNER and existing.get("version") == VERSION
                and (existing.get("template") or {}).get("mappings") == TEMPLATE["template"]["mappings"]):
            print("")
            print("sode-setup: template %s is already installed, left as it is" % TEMPLATE_NAME)
            return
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
    print("  Next: load the datasets again with tools/sode_load.py.")


def main():
    parser = argparse.ArgumentParser(description="Prepare Elasticsearch and Kibana for the SODE lab data.")
    parser.add_argument("--apply", action="store_true",
                        help="install the logs@custom template and create the Kibana data view")
    parser.add_argument("--reset", action="store_true", help="remove the loaded lab data (logs-*-sode)")
    parser.add_argument("--force", action="store_true", help="replace a logs@custom template made by someone else")
    args = parser.parse_args()

    es = Elastic(os.environ.get("ES_URL", "http://elasticsearch:9200"),
                 os.environ.get("ES_USER", "elastic"),
                 os.environ.get("ES_PASSWORD", ""))
    status, info = es.call("GET", "/")
    if status != 200:
        fail("cannot reach Elasticsearch (HTTP %s): %s" % (status, json.dumps(info)[:300]))
    kb = Kibana(os.environ.get("KIBANA_URL", "http://kibana:5601"),
                os.environ.get("ES_USER", "elastic"),
                os.environ.get("ES_PASSWORD", ""))

    view_ok = True
    if args.apply:
        apply_template(es, args.force)
        view_ok = apply_view(kb)
    if args.reset:
        reset_data(es)
    show_status(es, kb)
    if not view_ok:
        sys.exit(1)


if __name__ == "__main__":
    main()
