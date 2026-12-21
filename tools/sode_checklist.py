#!/usr/bin/env python3
"""
sode-checklist v0.6 - run a list of checks against the SODE lab data and
compare every result with the value that was expected.

A check list is one YAML file. Each check is a query or a Sigma rule with
the result you expect. The tool runs every check on the data loaded in the
lab and prints one line for each:

  PASS   the lab returned what was expected
  DIFF   the lab returned something else (both values are shown)
  ERROR  the check could not be run (the reason is shown)

It ends with exit code 0 only if every check passed, so it can be used as a
regression test: change a rule, run the list, see what moved.

Kinds of check (one of these keys in each check):
  kql:     a KQL query as typed in Kibana Discover        -> a count
  lucene:  a Lucene query string                           -> a count
  rule:    a Sigma rule file, run as sode_validate runs it -> a count
  sigma:   a Sigma rule written inside the list itself     -> a count
  esql:    an ES|QL query                                  -> a table
  pack:    a folder of Sigma rules, each run as a rule     -> rules that fire

Other keys:
  id:        short name of the check (required)
  dataset:   only search events loaded from this dataset; "all" for no limit.
             The list's "defaults: dataset:" applies when a check has none.
  expect:    the expected count (kql, lucene, rule)
  by:        a field; the matches are also counted for each value of it
  expect_by: expected counts for values of the "by" field
  scope:     false = run the rule on every kind of event (like --no-scope)
  condition: replaces the condition of the rule (to try a variant of it)
  expect_query, expect_query_starts: what the rule must convert to
  rows:      expected number of rows (esql)
  first_rows: rows expected at the top of the table, in order (esql)
  has_rows:  rows expected anywhere in the table (esql)
  groups:    list of {where: {...}, rows: N, sum: {column: N}} (esql)
  tag:       (pack) only the rules that carry this tag, e.g. attack.t1047;
             a list of tags means: any of them
  expect_files, expect_unconvertible, expect_refused, expect_fired,
  expect_alerts: (pack) expected numbers of rule files, of files the
             converter cannot translate, of queries Elasticsearch refuses,
             of rules with at least one match, and of matches in all
  expect_rules: (pack) the rules expected to fire, as {file name: count};
             every other rule is then expected to return 0
  note:      free text, copied to the report

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_checklist.py LIST.yml
  docker compose run --rm tools python tools/sode_checklist.py LIST.yml --only K1,K2

The report is also written next to the list: LIST.result.md and LIST.result.json

When Elasticsearch answers that it is short of memory at that moment (HTTP
429), the search is sent again after a short wait. When one search makes
Elasticsearch run out of memory and stop, the tool waits until Docker has
started it again, reports that one search as STOPPED and goes on with the
next. The last lines say how often each happened; on a healthy lab neither
line is printed.
"""

import argparse
import datetime
import glob
import json
import os
import re
import sys

import yaml
from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.elasticsearch.windows import ecs_windows
from sigma.pipelines.elasticsearch.zeek import ecs_zeek_beats

from sode_replay import NAMESPACE, Elastic, fail
from sode_validate import Patient, explain, scope_for, search_path

VERSION = "v0.6"
INDEX = "logs-*-%s" % NAMESPACE
SEARCH = search_path(INDEX)
SAMPLE_FIELDS = ["@timestamp", "host.name", "winlog.channel", "event.code", "event.dataset",
                 "process.name", "process.command_line", "labels.sode_dataset",
                 "labels.sode_original_time"]


# --------------------------------------------------------------------------
# KQL -> Elasticsearch query
# --------------------------------------------------------------------------
# Elasticsearch 9.1 and later can parse KQL itself (the "kql" query). The
# tool uses that when the server accepts it. The small translator below is
# the fallback; it covers the KQL used in the course: field : value,
# field : "value", field : (a or b), field : *, wildcards, >= > <= <,
# and / or / not, brackets.

KQL_TOKEN = re.compile(r'''\s*(?:
      (?P<lp>\()|(?P<rp>\))
    | (?P<op><=|>=|<|>|:)
    | "(?P<q>(?:[^"\\]|\\.)*)"
    | (?P<w>(?:[^\s():<>"\\]|\\.)+)
    )''', re.X)


def kql_tokens(text):
    pos, out = 0, []
    text = text.strip()
    while pos < len(text):
        m = KQL_TOKEN.match(text, pos)
        if not m:
            raise ValueError("cannot read the KQL near: %s" % text[pos:pos + 30])
        pos = m.end()
        if m.group("lp"):
            out.append(("(", "("))
        elif m.group("rp"):
            out.append((")", ")"))
        elif m.group("op"):
            out.append(("op", m.group("op")))
        elif m.group("q") is not None:
            out.append(("quoted", re.sub(r"\\(.)", r"\1", m.group("q"))))
        else:
            word = m.group("w")
            low = word.lower()
            out.append((low, low) if low in ("and", "or", "not") else ("word", word))
    return out


def kql_to_dsl(text):
    toks = kql_tokens(text)
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else (None, None)

    def eat(kind=None):
        tok = peek()
        if tok[0] is None or (kind and tok[0] != kind):
            raise ValueError("unexpected end or token in KQL: %r" % (tok[1],))
        pos[0] += 1
        return tok

    def leaf(field, kind, value):
        if kind == "quoted":
            return {"match_phrase": {field: value}}
        if value == "*":
            return {"exists": {"field": field}}
        if re.search(r"(?<!\\)(?:\\\\)*[*?]", value):
            # KQL escapes become wildcard-query escapes: a backslash-escaped
            # character is literal; a bare * or ? stays a wildcard.
            pattern, i = "", 0
            while i < len(value):
                c = value[i]
                if c == "\\" and i + 1 < len(value):
                    nxt = value[i + 1]
                    pattern += ("\\" + nxt) if nxt in "*?\\" else nxt
                    i += 2
                    continue
                pattern += c
                i += 1
            return {"wildcard": {field: {"value": pattern}}}
        return {"match": {field: re.sub(r"\\(.)", r"\1", value)}}

    def value_expr(field):
        # value, or ( value or value ... ) with and / or / not inside
        def v_or():
            parts = [v_and()]
            while peek()[0] == "or":
                eat()
                parts.append(v_and())
            return parts[0] if len(parts) == 1 else {"bool": {"should": parts, "minimum_should_match": 1}}

        def v_and():
            parts = [v_not()]
            while peek()[0] == "and":
                eat()
                parts.append(v_not())
            return parts[0] if len(parts) == 1 else {"bool": {"filter": parts}}

        def v_not():
            if peek()[0] == "not":
                eat()
                return {"bool": {"must_not": [v_not()]}}
            if peek()[0] == "(":
                eat()
                inner = v_or()
                eat(")")
                return inner
            kind, value = eat()
            if kind not in ("quoted", "word"):
                raise ValueError("a value was expected in KQL, found %r" % (value,))
            return leaf(field, kind, value)

        return v_not()

    def p_or():
        parts = [p_and()]
        while peek()[0] == "or":
            eat()
            parts.append(p_and())
        return parts[0] if len(parts) == 1 else {"bool": {"should": parts, "minimum_should_match": 1}}

    def p_and():
        parts = [p_not()]
        while peek()[0] == "and":
            eat()
            parts.append(p_not())
        return parts[0] if len(parts) == 1 else {"bool": {"filter": parts}}

    def p_not():
        if peek()[0] == "not":
            eat()
            return {"bool": {"must_not": [p_not()]}}
        if peek()[0] == "(":
            eat()
            inner = p_or()
            eat(")")
            return inner
        kind, field = eat()
        if kind != "word":
            raise ValueError("a field name was expected in KQL, found %r" % (field,))
        _, op = eat("op")
        if op == ":":
            return value_expr(field)
        _, number = eat()
        try:
            number = float(number) if "." in number else int(number)
        except ValueError:
            pass
        return {"range": {field: {{">": "gt", ">=": "gte", "<": "lt", "<=": "lte"}[op]: number}}}

    tree = p_or()
    if pos[0] != len(toks):
        raise ValueError("could not read the end of the KQL: %r" % (toks[pos[0]][1],))
    return tree


# --------------------------------------------------------------------------
# Running one check
# --------------------------------------------------------------------------

class CheckError(Exception):
    pass


def reason_of(result):
    return explain(result, 300)


class Runner:
    def __init__(self, es):
        self.es = es
        self.native_kql = None
        self.converted = {}

    def convert_file(self, path):
        """Translate one rule file once. Returns a dict with either
        "queries" or "error"."""
        if path not in self.converted:
            info = {}
            try:
                with open(path, "r", encoding="utf-8-sig") as handle:
                    collection = SigmaCollection.from_yaml(handle.read())
                rule = collection.rules[0]
                info["tags"] = [str(tag).lower() for tag in rule.tags]
                info["title"] = rule.title
                info["category"] = rule.logsource.category
                product = str(rule.logsource.product or "").lower()
                pipeline = ecs_zeek_beats() if product == "zeek" else ecs_windows()
                info["queries"] = LuceneBackend(processing_pipeline=pipeline).convert(collection)
                if not info["queries"]:
                    info["error"] = "the rule produced no query"
            except Exception as err:
                info["error"] = "%s: %s" % (type(err).__name__, " ".join(str(err).split())[:200])
            self.converted[path] = info
        return self.converted[path]

    def run_pack(self, check, defaults):
        root = check["pack"].rstrip("/")
        if not os.path.isdir(root):
            raise CheckError("rule folder not found: " + root)
        dataset = check.get("dataset", defaults.get("dataset"))
        tag = check.get("tag")
        if tag:
            tag = [str(t).lower() for t in (tag if isinstance(tag, list) else [tag])]
        files = sorted(glob.glob(os.path.join(root, "**", "*.yml"), recursive=True))
        chosen, unconvertible, refused, fired = 0, [], [], {}
        alerts = 0
        for number, path in enumerate(files, 1):
            if number % 500 == 0 and not tag:
                print("        ... %d of %d rule files" % (number, len(files)), flush=True)
            name = path[len(root) + 1:].replace(os.sep, "/")
            info = self.convert_file(path)
            if tag and not any(t in (info.get("tags") or []) for t in tag):
                continue
            chosen += 1
            if "queries" not in info or info.get("error"):
                unconvertible.append({"file": name, "why": info.get("error")})
                continue
            scope_filter = None
            if check.get("scope", True):
                scope_filter, _ = scope_for(info.get("category"))
            filters = []
            if dataset and dataset != "all":
                filters.append({"term": {"labels.sode_dataset": dataset}})
            if scope_filter is not None:
                filters.append(scope_filter)
            total, problem = 0, None
            for query in info["queries"]:
                body = {"size": 0, "track_total_hits": True,
                        "query": {"bool": {"must": [{"query_string": {
                            "query": query, "analyze_wildcard": True}}], "filter": filters}}}
                status, result = self.es.call("POST", SEARCH, body, timeout=300)
                if status == Patient.STOPPED:
                    problem = "STOPPED: " + Patient.STOPPED_TEXT
                    break
                if status != 200:
                    problem = "HTTP %s: %s" % (status, explain(result))
                    break
                total += result.get("hits", {}).get("total", {}).get("value", 0)
            if problem:
                refused.append({"file": name, "why": problem})
            elif total:
                fired[name] = total
                alerts += total
        return {"files": chosen, "unconvertible": unconvertible, "refused": refused,
                "rules": fired, "fired": len(fired), "alerts": alerts,
                "dataset": dataset, "query": root + (" [tag %s]" % ", ".join(tag) if tag else "")}

    def search(self, query, dataset, by=None, extra_filter=None):
        filters = []
        if dataset and dataset != "all":
            filters.append({"term": {"labels.sode_dataset": dataset}})
        if extra_filter is not None:
            filters.append(extra_filter)
        body = {
            "size": 1,
            "track_total_hits": True,
            "_source": SAMPLE_FIELDS,
            "sort": [{"@timestamp": "asc"}],
            "query": {"bool": {"must": [query], "filter": filters}},
        }
        if by:
            body["aggs"] = {"by": {"terms": {"field": by, "size": 60}}}
        status, result = self.es.call("POST", SEARCH, body)
        if status != 200:
            raise CheckError("Elasticsearch said (HTTP %s): %s" % (status, reason_of(result)))
        total = result.get("hits", {}).get("total", {}).get("value", 0)
        hits = result.get("hits", {}).get("hits", [])
        sample = hits[0].get("_source") if hits else None
        groups = None
        if by:
            buckets = result.get("aggregations", {}).get("by", {}).get("buckets", [])
            groups = {str(b.get("key_as_string", b.get("key"))): b.get("doc_count") for b in buckets}
        return total, sample, groups

    def kql_query(self, text):
        """Return (query, how). Uses Elasticsearch's own KQL parser when the
        server has one; otherwise the translator in this file."""
        if self.native_kql is None:
            body = {"size": 0, "query": {"kql": {"query": 'event.code : "1"'}}}
            status, _ = self.es.call("POST", SEARCH, body)
            self.native_kql = (status == 200)
        if self.native_kql:
            return {"kql": {"query": text}}, "kql"
        return kql_to_dsl(text), "kql-translated"

    def run_count(self, check, defaults):
        dataset = check.get("dataset", defaults.get("dataset"))
        by = check.get("by")
        shown = None
        if "kql" in check:
            query, _ = self.kql_query(check["kql"])
            shown = check["kql"]
            total, sample, groups = self.search(query, dataset, by)
        elif "lucene" in check:
            shown = check["lucene"]
            query = {"query_string": {"query": check["lucene"], "analyze_wildcard": True}}
            total, sample, groups = self.search(query, dataset, by)
        else:
            total, sample, groups, shown = self.run_rule(check, dataset, by)
        return {"got": total, "sample": sample, "by": groups, "query": shown, "dataset": dataset}

    def run_rule(self, check, dataset, by):
        try:
            if "sigma" in check:
                rule_dict = dict(check["sigma"])
                rule_dict.setdefault("title", "Rule %s of the check list" % check.get("id"))
            else:
                path = check["rule"]
                if not os.path.isfile(path):
                    raise CheckError("rule file not found: " + path)
                with open(path, "r", encoding="utf-8-sig") as handle:
                    text = handle.read()
                rule_dict = yaml.safe_load(text) if "condition" in check else None
            if rule_dict is not None:
                if "condition" in check:
                    rule_dict["detection"] = dict(rule_dict.get("detection") or {})
                    rule_dict["detection"]["condition"] = check["condition"]
                collection = SigmaCollection.from_dicts([rule_dict])
            else:
                collection = SigmaCollection.from_yaml(text)
            product = str(collection.rules[0].logsource.product or "").lower()
            pipeline = ecs_zeek_beats() if product == "zeek" else ecs_windows()
            queries = LuceneBackend(processing_pipeline=pipeline).convert(collection)
        except CheckError:
            raise
        except Exception as err:
            raise CheckError("could not translate the rule: %s" % err)
        if not queries:
            raise CheckError("the rule produced no query")
        scope_filter = None
        if check.get("scope", True):
            scope_filter, _ = scope_for(collection.rules[0].logsource.category)
        total, sample, groups = 0, None, None
        for query in queries:
            dsl = {"query_string": {"query": query, "analyze_wildcard": True}}
            count, one, part = self.search(dsl, dataset, by, scope_filter)
            total += count
            sample = sample or one
            if part:
                groups = groups or {}
                for key, value in part.items():
                    groups[key] = groups.get(key, 0) + value
        return total, sample, groups, " | ".join(queries)

    def run_esql(self, check):
        status, result = self.es.call("POST", "/_query?format=json", {"query": check["esql"]})
        if status != 200:
            raise CheckError("Elasticsearch said (HTTP %s): %s" % (status, reason_of(result)))
        columns = [c.get("name") for c in result.get("columns", [])]
        rows = [dict(zip(columns, values)) for values in result.get("values", [])]
        return {"columns": columns, "table": rows, "query": check["esql"]}


# --------------------------------------------------------------------------
# Comparing with what was expected
# --------------------------------------------------------------------------

def same(got, want):
    """One cell against one expected value. A trailing * in the expected
    text means "starts with". A cell that holds several values matches if
    one of them does."""
    if isinstance(got, list):
        if isinstance(want, list):
            return sorted(map(str, got)) == sorted(map(str, want))
        return any(same(item, want) for item in got)
    if want is None:
        return got is None
    if got is None:
        return False
    if isinstance(want, str) and want.endswith("*"):
        return str(got).startswith(want[:-1])
    if isinstance(want, (int, float)) and not isinstance(want, bool):
        try:
            return float(got) == float(want)
        except (TypeError, ValueError):
            return False
    return str(got) == str(want)


def row_matches(row, want):
    return all(same(row.get(column), value) for column, value in want.items())


def judge_count(check, outcome):
    problems = []
    query = outcome.get("query") or ""
    if "expect_query" in check and query != check["expect_query"]:
        problems.append("converted to %s, expected %s" % (query, check["expect_query"]))
    if "expect_query_starts" in check and not query.startswith(check["expect_query_starts"]):
        problems.append("converted query starts %s, expected %s"
                        % (query[:len(check["expect_query_starts"]) + 20], check["expect_query_starts"]))
    if "expect" in check and outcome["got"] != check["expect"]:
        problems.append("count %s, expected %s" % (fmt(outcome["got"]), fmt(check["expect"])))
    for key, want in (check.get("expect_by") or {}).items():
        got = (outcome.get("by") or {}).get(str(key), 0)
        if got != want:
            problems.append("%s: %s, expected %s" % (key, fmt(got), fmt(want)))
    return problems


def judge_pack(check, outcome):
    problems = []
    for key, got in (("expect_files", outcome["files"]),
                     ("expect_unconvertible", len(outcome["unconvertible"])),
                     ("expect_refused", len(outcome["refused"])),
                     ("expect_fired", outcome["fired"]),
                     ("expect_alerts", outcome["alerts"])):
        if key in check and got != check[key]:
            problems.append("%s: %s, expected %s" % (key[7:].replace("_", " "), fmt(got), fmt(check[key])))
    if "expect_rules" in check:
        want = {os.path.basename(str(k)): v for k, v in (check["expect_rules"] or {}).items()}
        got = {}
        for name, count in outcome["rules"].items():
            got[os.path.basename(name)] = got.get(os.path.basename(name), 0) + count
        for name in sorted(set(want) | set(got)):
            if want.get(name, 0) != got.get(name, 0):
                problems.append("rule %s: %s, expected %s" % (name, fmt(got.get(name, 0)), fmt(want.get(name, 0))))
    return problems


def judge_table(check, outcome):
    table = outcome["table"]
    problems = []
    if "rows" in check and len(table) != check["rows"]:
        problems.append("%d rows, expected %d" % (len(table), check["rows"]))
    for number, want in enumerate(check.get("first_rows") or []):
        if number >= len(table) or not row_matches(table[number], want):
            got = table[number] if number < len(table) else "no such row"
            problems.append("row %d is %s, expected %s" % (number + 1, short_row(got), short_row(want)))
    for want in check.get("has_rows") or []:
        if not any(row_matches(row, want) for row in table):
            problems.append("no row with %s" % short_row(want))
    for group in check.get("groups") or []:
        chosen = [row for row in table if row_matches(row, group.get("where") or {})]
        label = short_row(group.get("where") or {})
        if "rows" in group and len(chosen) != group["rows"]:
            problems.append("%d rows with %s, expected %d" % (len(chosen), label, group["rows"]))
        for column, want in (group.get("sum") or {}).items():
            got = sum(row.get(column) or 0 for row in chosen)
            if got != want:
                problems.append("sum of %s over %s is %s, expected %s" % (column, label, fmt(got), fmt(want)))
    return problems


def fmt(number):
    return "{:,}".format(number) if isinstance(number, int) else str(number)


def short_row(row):
    if not isinstance(row, dict):
        return str(row)
    return "{" + ", ".join("%s: %s" % (k, v) for k, v in row.items()) + "}"


def short(text, width):
    text = " ".join(str(text).split())
    return text if len(text) <= width else text[: width - 3] + "..."


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Run a check list against the SODE lab data.")
    parser.add_argument("list", help="check list file (.yml)")
    parser.add_argument("--only", help="run only these checks (ids separated by commas)")
    parser.add_argument("--tables", action="store_true", help="print every ES|QL result table")
    args = parser.parse_args()

    if not os.path.isfile(args.list):
        fail("check list not found: " + args.list)
    with open(args.list, "r", encoding="utf-8-sig") as handle:
        spec = yaml.safe_load(handle) or {}
    checks = spec.get("checks") or []
    defaults = spec.get("defaults") or {}
    if args.only:
        wanted = {name.strip() for name in args.only.split(",")}
        checks = [c for c in checks if str(c.get("id")) in wanted]
    if not checks:
        fail("no checks to run in " + args.list)

    es = Elastic(os.environ.get("ES_URL", "http://elasticsearch:9200"),
                 os.environ.get("ES_USER", "elastic"),
                 os.environ.get("ES_PASSWORD", ""))
    es = Patient(es)        # a request answered "short of memory" (HTTP 429) is sent again
    runner = Runner(es)

    # Which datasets are loaded: printed once, because a count without its
    # dataset is the most common reason for a difference.
    status, result = es.call("POST", SEARCH, {
        "size": 0, "track_total_hits": True,
        "aggs": {"d": {"terms": {"field": "labels.sode_dataset", "size": 50}}}})
    if status != 200:
        fail("cannot search the lab data (HTTP %s): %s" % (status, reason_of(result)))
    loaded = {b["key"]: b["doc_count"]
              for b in result.get("aggregations", {}).get("d", {}).get("buckets", [])}

    print("")
    print("sode-checklist %s: %s" % (VERSION, spec.get("title") or args.list))
    print("  list          : %s (%d checks)" % (args.list, len(checks)))
    print("  searched      : %s" % INDEX)
    print("  datasets found: %s" % (", ".join("%s (%s)" % (k, fmt(v)) for k, v in sorted(loaded.items())) or "none"))
    print("")

    report = []
    counts = {"PASS": 0, "DIFF": 0, "ERROR": 0}
    for check in checks:
        name = str(check.get("id", "?"))
        entry = {"id": name, "note": check.get("note")}
        try:
            if "pack" in check:
                outcome = runner.run_pack(check, defaults)
                problems = judge_pack(check, outcome)
                value = "%d fired" % outcome["fired"]
                entry.update(kind="pack", query=outcome["query"], dataset=outcome["dataset"],
                             scope=check.get("scope", True), files=outcome["files"],
                             fired=outcome["fired"], alerts=outcome["alerts"],
                             rules=outcome["rules"], refused=outcome["refused"],
                             unconvertible=outcome["unconvertible"])
            elif "esql" in check:
                outcome = runner.run_esql(check)
                problems = judge_table(check, outcome)
                value = "%d rows" % len(outcome["table"])
                entry.update(kind="esql", query=outcome["query"], rows=len(outcome["table"]),
                             columns=outcome["columns"], table=outcome["table"][:60])
            elif any(key in check for key in ("kql", "lucene", "rule", "sigma")):
                outcome = runner.run_count(check, defaults)
                problems = judge_count(check, outcome)
                value = fmt(outcome["got"])
                kind = ("rule" if "rule" in check or "sigma" in check
                        else ("kql" if "kql" in check else "lucene"))
                entry.update(kind=kind, query=outcome["query"], dataset=outcome["dataset"],
                             got=outcome["got"], expected=check.get("expect"),
                             by=outcome["by"], sample=outcome["sample"])
                if kind == "rule":
                    entry["rule"] = check.get("rule") or "(written in the list)"
                    entry["scope"] = check.get("scope", True)
            else:
                raise CheckError("the check has no kql, lucene, rule, sigma or esql key")
            status_word = "DIFF" if problems else "PASS"
        except (CheckError, ValueError) as err:
            problems = [str(err)]
            value = "-"
            status_word = "ERROR"
        counts[status_word] += 1
        entry.update(status=status_word, problems=problems)
        if runner.native_kql is not None:
            entry["kql_parser"] = "elasticsearch" if runner.native_kql else "translated by this tool"
        report.append(entry)

        if "pack" in check:
            print("        %d rule files, %d not translatable, %d refused by Elasticsearch, %d fired, %s alerts"
                  % (entry["files"], len(entry["unconvertible"]), len(entry["refused"]),
                     entry["fired"], fmt(entry["alerts"])), flush=True)
        what = (check.get("pack") and entry.get("query") or check.get("rule") or check.get("kql") or check.get("lucene") or check.get("esql")
                or (entry.get("query") if "sigma" in check else "") or "")
        if check.get("condition"):
            what += "  [condition: %s]" % check["condition"]
        print("  %-5s %-6s %12s   %s" % (status_word, name, value, short(what, 78)))
        for problem in problems[:25]:
            print("        -> %s" % short(problem, 150))
        if len(problems) > 25:
            print("        -> ... and %d more (see the report file)" % (len(problems) - 25))
        if entry.get("by") and (problems or check.get("show_by")):
            print("        by %s: %s" % (check["by"], short(", ".join(
                "%s %s" % (k, fmt(v)) for k, v in entry["by"].items()), 140)))
        if status_word == "DIFF" and entry.get("sample"):
            print("        sample: %s" % short(json.dumps(entry["sample"], ensure_ascii=False), 150))
        if "esql" in check and (args.tables or status_word == "DIFF"):
            for row in entry.get("table", [])[:20]:
                print("        %s" % short(short_row(row), 150))

    print("")
    if runner.native_kql is not None:
        print("  KQL read by   : %s" % ("Elasticsearch's own KQL parser" if runner.native_kql
                                        else "this tool's translator (the server has no KQL query)"))
    if es.repeats:
        print("  sent again    : %d searches (Elasticsearch was short of memory at that moment, HTTP 429)"
              % es.repeats)
    if es.stops:
        print("  stopped       : %d time(s) Elasticsearch ran out of memory on a search and was started again;"
              % es.stops)
        print("                  each such search is reported as refused, with the word STOPPED")
    print("  result        : %d checks: %d pass, %d differ, %d could not run"
          % (len(report), counts["PASS"], counts["DIFF"], counts["ERROR"]))

    stem = os.path.splitext(args.list)[0]
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        with open(stem + ".result.json", "w", encoding="utf-8") as handle:
            json.dump({"list": args.list, "title": spec.get("title"), "run_at": version_line(when),
                       "datasets": loaded, "summary": counts, "sent_again": es.repeats, "stopped": es.stops,
                       "checks": report},
                      handle, indent=1, ensure_ascii=False, default=str)
        with open(stem + ".result.md", "w", encoding="utf-8") as handle:
            handle.write("# %s\n\nRun %s. %d checks: %d pass, %d differ, %d could not run.\n\n"
                         % (spec.get("title") or args.list, when, len(report),
                            counts["PASS"], counts["DIFF"], counts["ERROR"]))
            handle.write("| Check | Result | Returned | Detail |\n|---|---|---|---|\n")
            for entry in report:
                returned = fmt(entry["got"]) if "got" in entry else (
                    "%d rows" % entry["rows"] if "rows" in entry else (
                        "%d rules fired, %s alerts" % (entry["fired"], fmt(entry["alerts"]))
                        if "fired" in entry else "-"))
                detail = "; ".join(entry["problems"]).replace("|", "\\|")
                handle.write("| %s | %s | %s | %s |\n" % (entry["id"], entry["status"], returned, detail))
        print("  report        : %s.result.md and .result.json" % stem)
    except OSError as err:
        print("  report        : could not be written (%s)" % err)
    sys.exit(0 if counts["DIFF"] == 0 and counts["ERROR"] == 0 else 1)


def version_line(when):
    return "%s by sode-checklist %s" % (when, VERSION)


if __name__ == "__main__":
    main()
