#!/usr/bin/env python3
"""
sode-validate v0.4 - test a Sigma rule against the data loaded in the SODE lab.

What it does, in order:
  1. Reads one Sigma rule (a .yml file).
  2. Translates it to an Elasticsearch query with the same converter and the
     same field mapping that "sigma convert" uses: "ecs_windows" for Windows
     rules, "ecs_zeek_beats" for rules written for Zeek network logs.
  3. Limits the search to the kind of event the rule was written for (its
     "logsource"). A converted query does not carry that limit itself: a
     rule about process creation would otherwise also match every other
     event that mentions the same program. Whoever deploys a rule has to
     add this limit, and here the tool does it.
  4. Runs the query over the lab data (logs-*-sode), across all time.
  5. Lists the matching events and says whether the rule fired.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_validate.py rules/RULE.yml

Options:
  --dataset NAME   only search events loaded from one dataset
  --show N         how many matching events to list (default 10)
  --no-scope       search every kind of event (skip step 3), to see the difference
"""

import argparse
import os
import sys
import time

from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.elasticsearch.zeek import ecs_zeek_beats

from sode_replay import NAMESPACE, Elastic, fail


class Patient:
    """The connection to Elasticsearch, with patience.

    Two things can go wrong with a search that are not the fault of the rule:

    - Elasticsearch answers HTTP 429: it is short of memory or too busy at
      that moment ("try again shortly"). The request is then sent again after
      a short wait, up to five times. "repeats" counts these.
    - Elasticsearch stops answering altogether. In this lab that means one
      search needed more memory than Elasticsearch has: it stops, and Docker
      starts it again within a minute. The tool waits until it is back and
      reports the search as STOPPED. It does not send that search again,
      because it would stop Elasticsearch again. "stops" counts these.

    Every other answer is passed on unchanged."""

    WAITS = (1, 2, 4, 8, 8)
    STOPPED = 599                       # the status this class reports for the second case
    STOPPED_TEXT = ("Elasticsearch ran out of memory on this search and was started again. "
                    "The search is too heavy for the lab (usually: very many values looked "
                    "for inside long text).")

    def __init__(self, es):
        self.es = es
        self.repeats = 0
        self.stops = 0

    def call(self, method, path, body=None, **options):
        for wait in self.WAITS + (None,):
            try:
                status, result = self.es.call(method, path, body, **options)
            except Exception:            # connection closed or refused, no answer in time
                self.stops += 1
                self.wait_until_back()
                return self.STOPPED, {"error": {"reason": self.STOPPED_TEXT}}
            if status != 429 or wait is None:
                return status, result
            self.repeats += 1
            time.sleep(wait)

    def wait_until_back(self, limit=300):
        """Wait until Elasticsearch answers again and has its data ready."""
        print("        ... Elasticsearch stopped answering; waiting for it to come back", flush=True)
        started = time.time()
        while time.time() - started < limit:
            time.sleep(5)
            try:
                status, health = self.es.call(
                    "GET", "/_cluster/health?wait_for_status=yellow"
                           "&wait_for_no_initializing_shards=true&timeout=20s", timeout=40)
            except Exception:
                continue
            if status == 200 and not health.get("timed_out"):
                print("        ... it is back after %d seconds" % (time.time() - started), flush=True)
                return
        fail("Elasticsearch did not come back within %d seconds. Check it with "
             "\"docker compose ps\" and start it with \"docker compose up -d\"." % limit)


def search_path(index):
    """The search address. Elasticsearch is asked to search the lab's data
    streams one after another instead of several at a time. A heavy search
    then needs much less memory at its peak, which matters with the lab's
    1 GB of working memory; the answers are the same. To see the difference,
    set SODE_SHARDS_AT_ONCE to another number (0 = Elasticsearch's own choice)."""
    path = "/%s/_search?ignore_unavailable=true&allow_no_indices=true" % index
    at_once = os.environ.get("SODE_SHARDS_AT_ONCE", "1").strip()
    if at_once.isdigit() and int(at_once) > 0:
        path += "&max_concurrent_shard_requests=%d" % int(at_once)
    return path


def _clip(text, limit):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 3] + "..."


def explain(result, limit=160):
    """Why Elasticsearch refused a request: the first reason it gives and,
    when there is one, the cause underneath it (which is often the real one,
    for example "too many clauses" under "Failed to parse query")."""
    error = result.get("error", result) if isinstance(result, dict) else result
    if not isinstance(error, dict):
        return _clip(error, limit + 220)
    node = (error.get("root_cause") or [error])[0]
    shards = error.get("failed_shards") or []
    if shards and isinstance(shards[0], dict) and isinstance(shards[0].get("reason"), dict):
        node = shards[0]["reason"]
    text = _clip(node.get("reason") or error.get("reason") or error, limit)
    deepest = node
    while isinstance(deepest.get("caused_by"), dict):
        deepest = deepest["caused_by"]
    if deepest is not node and deepest.get("reason"):
        text += " (cause: %s)" % _clip(deepest["reason"], 220)
    return text

SYSMON = "Microsoft-Windows-Sysmon/Operational"
PS_OPERATIONAL = "Microsoft-Windows-PowerShell/Operational"
PS_CLASSIC = "Windows PowerShell"

# Sigma logsource category -> the Windows events it means, as
# (channel, [event IDs]) pairs. This follows the SigmaHQ logsource
# conventions for Windows.
CATEGORY_SCOPE = {
    "process_creation": [(SYSMON, ["1"]), ("Security", ["4688"])],
    "file_change": [(SYSMON, ["2"])],
    "network_connection": [(SYSMON, ["3"])],
    "sysmon_status": [(SYSMON, ["4", "16"])],
    "process_termination": [(SYSMON, ["5"])],
    "driver_load": [(SYSMON, ["6"])],
    "image_load": [(SYSMON, ["7"])],
    "create_remote_thread": [(SYSMON, ["8"])],
    "raw_access_thread": [(SYSMON, ["9"])],
    "process_access": [(SYSMON, ["10"])],
    "file_event": [(SYSMON, ["11"])],
    "registry_add": [(SYSMON, ["12"])],
    "registry_delete": [(SYSMON, ["12"])],
    "registry_set": [(SYSMON, ["13"])],
    "registry_rename": [(SYSMON, ["14"])],
    "registry_event": [(SYSMON, ["12", "13", "14"])],
    "create_stream_hash": [(SYSMON, ["15"])],
    "pipe_created": [(SYSMON, ["17", "18"])],
    "wmi_event": [(SYSMON, ["19", "20", "21"])],
    "dns_query": [(SYSMON, ["22"])],
    "file_delete": [(SYSMON, ["23", "26"])],
    "process_tampering": [(SYSMON, ["25"])],
    "sysmon_error": [(SYSMON, ["255"])],
    "ps_module": [(PS_OPERATIONAL, ["4103"])],
    "ps_script": [(PS_OPERATIONAL, ["4104"])],
    "ps_classic_start": [(PS_CLASSIC, ["400"])],
    "ps_classic_provider_start": [(PS_CLASSIC, ["600"])],
    "ps_classic_script": [(PS_CLASSIC, ["800"])],
}


def scope_for(category):
    """Return (Elasticsearch filter, plain description) for a logsource
    category, or (None, None) if the category is not in the table."""
    pairs = CATEGORY_SCOPE.get(category or "")
    if not pairs:
        return None, None
    options = []
    words = []
    for channel, codes in pairs:
        options.append({"bool": {"filter": [
            {"match_phrase": {"winlog.channel": channel}},
            {"terms": {"event.code": codes}},
        ]}})
        name = "Sysmon" if channel == SYSMON else channel
        words.append("%s %s" % (name, "/".join(codes)))
    return ({"bool": {"should": options, "minimum_should_match": 1}},
            "%s events only (%s)" % (category.replace("_", " "), ", ".join(words)))


def short(text, width):
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 3] + "..."


def first(value):
    """Fields can hold one value or a list. Return one printable value."""
    if isinstance(value, list):
        return value[0] if value else ""
    return "" if value is None else value


def dig(doc, path):
    node = doc
    for part in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def main():
    parser = argparse.ArgumentParser(description="Test a Sigma rule against the SODE lab data.")
    parser.add_argument("rule", help="Sigma rule file (.yml)")
    parser.add_argument("--dataset", help="only search events loaded from this dataset")
    parser.add_argument("--show", type=int, default=10, help="matching events to list (default 10)")
    parser.add_argument("--no-scope", action="store_true",
                        help="search every kind of event, not only the kind the rule was written for")
    args = parser.parse_args()

    if not os.path.isfile(args.rule):
        fail("rule file not found: " + args.rule)

    # 1 and 2. Read and translate
    with open(args.rule, "r", encoding="utf-8-sig") as handle:
        text = handle.read()
    try:
        collection = SigmaCollection.from_yaml(text)
        product = str(collection.rules[0].logsource.product or "").lower()
        pipeline = ecs_zeek_beats() if product == "zeek" else ecs_windows()
        backend = LuceneBackend(processing_pipeline=pipeline)
        queries = backend.convert(collection)
    except Exception as err:  # the converter explains what it could not handle
        fail("could not translate the rule: %s" % err)
    if not queries:
        fail("the rule produced no query")
    rule = collection.rules[0]
    tags = ", ".join(str(t) for t in rule.tags) or "-"
    level = str(rule.level.name).lower() if rule.level else "-"
    source = rule.logsource
    logsource = "/".join(p for p in (source.product, source.category, source.service) if p) or "-"
    scope_filter, scope_words = scope_for(source.category)
    if args.no_scope:
        scope_filter, scope_words = None, "every kind of event (--no-scope)"
    elif source.service and not source.category:
        scope_words = "set by the rule itself (its query names the log it reads)"
    elif scope_filter is None:
        scope_words = ("every kind of event (no limit known for '%s')"
                       % (source.category or "this rule"))

    # 3. Search
    es = Patient(Elastic(os.environ.get("ES_URL", "http://elasticsearch:9200"),
                         os.environ.get("ES_USER", "elastic"),
                         os.environ.get("ES_PASSWORD", "")))
    index = "logs-*-%s" % NAMESPACE
    total = 0
    hits = []
    for query in queries:
        must = [{"query_string": {"query": query, "analyze_wildcard": True}}]
        limits = []
        if args.dataset:
            limits.append({"term": {"labels.sode_dataset": args.dataset}})
        if scope_filter is not None:
            limits.append(scope_filter)
        body = {
            "size": max(args.show, 0),
            "track_total_hits": True,
            "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {"must": must, "filter": limits}},
        }
        status, result = es.call("POST", search_path(index), body)
        if status == Patient.STOPPED:
            fail(Patient.STOPPED_TEXT + " Nothing is lost: the loaded data is still there.")
        if status == 429:
            fail("Elasticsearch is short of memory and did not accept the search, also after "
                 "five more tries. Wait a minute and run the command again. (%s)"
                 % explain(result))
        if status != 200:
            fail("Elasticsearch rejected the query (HTTP %s): %s" % (status, explain(result, 300)))
        total += result.get("hits", {}).get("total", {}).get("value", 0)
        hits.extend(result.get("hits", {}).get("hits", []))

    # 4. Report
    print("")
    print("sode-validate: %s" % rule.title)
    print("  rule file     : %s" % args.rule)
    print("  severity      : %s" % level)
    print("  looks at      : %s" % logsource)
    print("  ATT&CK tags   : %s" % tags)
    for number, query in enumerate(queries, 1):
        label = "query" if len(queries) == 1 else "query %d" % number
        print("  %-13s : %s" % (label, short(query, 400)))
    scope = index + (" (dataset %s)" % args.dataset if args.dataset else "")
    print("  searched      : %s" % scope)
    print("  limited to    : %s" % scope_words)
    print("  matches       : %d" % total)
    for hit in hits[: args.show]:
        doc = hit.get("_source", {})
        channel = str(first(dig(doc, "winlog.channel")))
        channel = "Sysmon" if "sysmon" in channel.lower() else channel
        what = first(dig(doc, "process.command_line")) or first(doc.get("message")) or ""
        print("    %s  %-14s %-14s %s" % (
            doc.get("@timestamp", "?"),
            short(first(dig(doc, "host.name")), 14),
            short("%s/%s" % (channel, first(dig(doc, "event.code"))), 14),
            short(what, 110)))
    if total > len(hits[: args.show]):
        print("    ... and %d more" % (total - len(hits[: args.show])))
    if es.repeats:
        print("  note          : Elasticsearch was short of memory; the search was sent again %d time(s)"
              % es.repeats)
    print("  result        : %s" % ("RULE FIRED" if total else "NO MATCH"))


if __name__ == "__main__":
    main()
