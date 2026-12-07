#!/usr/bin/env python3
"""
sode-validate v0 - test a Sigma rule against the data loaded in the SODE lab.

What it does, in order:
  1. Reads one Sigma rule (a .yml file).
  2. Translates it to an Elasticsearch query with the same converter and the
     same field mapping ("ecs_windows") that "sigma convert" uses.
  3. Runs the query over the lab data (logs-*-sode), across all time.
  4. Lists the matching events and says whether the rule fired.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_validate.py rules/RULE.yml

Options:
  --dataset NAME   only search events loaded from one dataset
  --show N         how many matching events to list (default 10)
"""

import argparse
import os
import sys

from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch.windows import ecs_windows

from sode_replay import NAMESPACE, Elastic, fail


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
    args = parser.parse_args()

    if not os.path.isfile(args.rule):
        fail("rule file not found: " + args.rule)

    # 1 and 2. Read and translate
    with open(args.rule, "r", encoding="utf-8-sig") as handle:
        text = handle.read()
    try:
        collection = SigmaCollection.from_yaml(text)
        backend = LuceneBackend(processing_pipeline=ecs_windows())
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

    # 3. Search
    es = Elastic(os.environ.get("ES_URL", "http://elasticsearch:9200"),
                 os.environ.get("ES_USER", "elastic"),
                 os.environ.get("ES_PASSWORD", ""))
    index = "logs-*-%s" % NAMESPACE
    total = 0
    hits = []
    for query in queries:
        must = [{"query_string": {"query": query, "analyze_wildcard": True}}]
        if args.dataset:
            must.append({"term": {"labels.sode_dataset": args.dataset}})
        body = {
            "size": max(args.show, 0),
            "track_total_hits": True,
            "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {"must": must}},
        }
        status, result = es.call(
            "POST", "/%s/_search?ignore_unavailable=true&allow_no_indices=true" % index, body)
        if status != 200:
            reason = result.get("error", result)
            if isinstance(reason, dict):
                reason = (reason.get("root_cause") or [reason])[0].get("reason", reason)
            fail("Elasticsearch rejected the query (HTTP %s): %s" % (status, str(reason)[:600]))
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
    print("  result        : %s" % ("RULE FIRED" if total else "NO MATCH"))


if __name__ == "__main__":
    main()
