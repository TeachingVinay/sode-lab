#!/usr/bin/env python3
"""
sode-replay v0 - load a recorded Windows log dataset into the SODE lab.

What it does, in order:
  1. Reads a dataset file with one JSON event per line (the OTRF Security
     Datasets format).
  2. Normalises each event to the Elastic Common Schema (ECS). The field
     names follow the same mapping that the Sigma "ecs_windows" pipeline
     uses, so converted Sigma rules look for fields that really exist.
     Every original field is also kept under winlog.event_data.
  3. Shifts the timestamps so the recording "happens" just before now.
     That is the replay: the events keep their order and spacing, but
     Kibana and detection rules see them as recent.
  4. Removes any earlier copy of the same dataset, then loads the events
     into Elasticsearch data streams named logs-<source>-sode.

It uses only the Python standard library, so there is nothing to install.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_replay.py datasets/FILE.json
"""

import argparse
import base64
import datetime as dt
import ipaddress
import json
import os
import statistics
import sys
import urllib.error
import urllib.request

UTC = dt.timezone.utc
NAMESPACE = "sode"

# --------------------------------------------------------------------------
# Field mapping (mirrors the pySigma "ecs_windows" pipeline)
# --------------------------------------------------------------------------

FIELD_MAP = {
    "FileName": "file.path",
    "ProcessGuid": "process.entity_id",
    "ProcessId": "process.pid",
    "Image": "process.executable",
    "CurrentDirectory": "process.working_directory",
    "ParentProcessGuid": "process.parent.entity_id",
    "ParentProcessId": "process.parent.pid",
    "ParentImage": "process.parent.executable",
    "ParentCommandLine": "process.parent.command_line",
    "TargetFilename": "file.path",
    "SourceIp": "source.ip",
    "SourceHostname": "source.domain",
    "SourcePort": "source.port",
    "DestinationIp": "destination.ip",
    "DestinationHostname": "destination.domain",
    "DestinationPort": "destination.port",
    "DestinationPortName": "network.protocol",
    "ImageLoaded": "file.path",
    "Signed": "file.code_signature.signed",
    "SignatureStatus": "file.code_signature.status",
    "Imphash": "file.pe.imphash",
    "SourceProcessGuid": "process.entity_id",
    "SourceProcessGUID": "process.entity_id",
    "SourceProcessId": "process.pid",
    "SourceImage": "process.executable",
    "Device": "file.path",
    "SourceThreadId": "process.thread.id",
    "TargetObject": "registry.path",
    "Details": "registry.data.strings",
    "PipeName": "file.name",
    "Destination": "process.executable",
    "QueryName": "dns.question.name",
    "QueryStatus": "sysmon.dns.status",
    "IsExecutable": "sysmon.file.is_executable",
    "Archived": "sysmon.file.archived",
    "CommandName": "powershell.command.name",
    "CommandPath": "powershell.command.path",
    "CommandType": "powershell.command.type",
    "HostApplication": "process.command_line",
    "HostId": "process.entity_id",
    "HostName": "process.title",
    "NewEngineState": "powershell.engine.new_state",
    "PipelineId": "powershell.pipeline_id",
    "PreviousEngineState": "powershell.engine.previous_state",
    "RunspaceId": "powershell.runspace_id",
    "ScriptName": "file.path",
    "SequenceNumber": "event.sequence",
    "NewProviderState": "powershell.provider.new_state",
    "ProviderName": "powershell.provider.name",
    "MessageNumber": "powershell.sequence",
    "MessageTotal": "powershell.total",
    "ScriptBlockText": "powershell.file.script_block_text",
    "ScriptBlockId": "powershell.file.script_block_id",
    "AccountDomain": "user.domain",
    "AccountName": "user.name",
    "Application": "process.executable",
    "ClientAddress": "source.ip",
    "ClientName": "source.domain",
    "DestAddress": "destination.ip",
    "DestPort": "destination.port",
    "IpAddress": "source.ip",
    "IpPort": "source.port",
    "NewProcessId": "process.pid",
    "NewProcessName": "process.executable",
    "ParentProcessName": "process.parent.name",
    "ProcessName": "process.executable",
    "SourceAddress": "source.ip",
    "TargetDomainName": "user.domain",
    "User": "user.name",
    "WorkstationName": "source.domain",
    "Payload": "powershell.file.script_block_text",
}

# Mappings that depend on the kind of event.
PROCESS_CREATION_MAP = {
    "FileVersion": "process.pe.file_version",
    "Description": "process.pe.description",
    "Product": "process.pe.product",
    "Company": "process.pe.company",
    "OriginalFileName": "process.pe.original_file_name",
    "CommandLine": "process.command_line",
}
IMAGE_LOAD_MAP = {
    "FileVersion": "file.pe.file_version",
    "Description": "file.pe.description",
    "Product": "file.pe.product",
    "Company": "file.pe.company",
    "OriginalFileName": "file.pe.original_file_name",
    "Signature": "file.code_signature.subject_name",
}
DRIVER_LOAD_MAP = {"Signature": "file.code_signature.subject_name"}
NETWORK_MAP = {"Protocol": "network.transport", "Initiated": "network.direction"}
SECURITY_MAP = {
    "CommandLine": "process.command_line",
    "SubjectLogonId": "winlog.logon.id",
    "TargetLogonId": "winlog.logon.id",
    "ServiceName": "service.name",
    "SubjectDomainName": "user.domain",
    "SubjectUserName": "user.name",
    "SubjectUserSid": "user.id",
}
# In Security event 4688 "ProcessId" is the creator (parent) process.
SECURITY_4688_MAP = dict(SECURITY_MAP, ProcessId="process.parent.pid")
POWERSHELL_CLASSIC_MAP = {
    "CommandLine": "powershell.command.value",
    "EngineVersion": "powershell.engine.version",
    "HostVersion": "powershell.process.executable_version",
}

SYSMON = "Microsoft-Windows-Sysmon/Operational"

# Sysmon event ID -> (event.category, event.type), used by the Kibana Security app.
SYSMON_CATEGORY = {
    "1": (["process"], ["start"]),
    "3": (["network"], ["connection"]),
    "5": (["process"], ["end"]),
    "7": (["library"], ["start"]),
    "11": (["file"], ["creation"]),
    "12": (["registry"], ["change"]),
    "13": (["registry"], ["change"]),
    "14": (["registry"], ["change"]),
    "22": (["network"], ["protocol"]),
    "23": (["file"], ["deletion"]),
}

# Fields that describe the record itself, not the event data.
ENVELOPE = {
    "@timestamp", "@version", "TimeCreated", "EventTime", "EventReceivedTime",
    "EventID", "Channel", "Hostname", "Message", "SourceName", "Task",
    "host", "port", "tags", "type",
}

INT_FIELDS = {"process.pid", "process.parent.pid", "source.port", "destination.port"}
IP_FIELDS = {"source.ip", "destination.ip"}


def stream_for(channel):
    """Choose the data stream for a Windows event channel."""
    c = (channel or "").lower()
    if c == SYSMON.lower():
        return "windows.sysmon_operational"
    if c == "security":
        return "system.security"
    if c == "microsoft-windows-powershell/operational":
        return "windows.powershell_operational"
    if c == "windows powershell":
        return "windows.powershell"
    if c == "system":
        return "system.system"
    return "windows.forwarded"


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def put(doc, path, value):
    """Set doc['a']['b']['c'] from 'a.b.c'. A second, different value for the
    same field turns the field into a list, which Elasticsearch accepts."""
    parts = path.split(".")
    node = doc
    for p in parts[:-1]:
        nxt = node.get(p)
        if not isinstance(nxt, dict):
            nxt = {}
            node[p] = nxt
        node = nxt
    leaf = parts[-1]
    if leaf not in node:
        node[leaf] = value
        return
    existing = node[leaf]
    if isinstance(existing, list):
        if value not in existing:
            existing.append(value)
    elif existing != value:
        node[leaf] = [existing, value]


def to_int(value):
    s = str(value).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return None


def to_ip(value):
    s = str(value).strip()
    if s.lower().startswith("::ffff:"):
        s = s[7:]
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def basename(path):
    return str(path).replace("/", "\\").rsplit("\\", 1)[-1]


def parse_time(text, assume_utc=True):
    """Parse the time formats found in the datasets. Returns an aware datetime."""
    if text is None:
        return None
    s = str(text).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    if "T" not in s and " " in s:
        s = s.replace(" ", "T", 1)
    if "." in s:
        # Trim fractions longer than microseconds (keep any timezone suffix).
        head, frac = s.split(".", 1)
        digits = ""
        rest = ""
        for i, ch in enumerate(frac):
            if ch.isdigit():
                digits += ch
            else:
                rest = frac[i:]
                break
        s = head + "." + digits[:6] + rest
    try:
        t = dt.datetime.fromisoformat(s)
    except ValueError:
        return None
    if t.tzinfo is None and assume_utc:
        t = t.replace(tzinfo=UTC)
    return t


def iso(t):
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (t.microsecond // 1000)


# --------------------------------------------------------------------------
# Timestamps
# --------------------------------------------------------------------------

def original_times(events):
    """Work out the true UTC time of every event.

    Sysmon events carry UtcTime, which is reliable. Other events (for example
    the Security log) only carry TimeCreated, which in these datasets is local
    time on a 12-hour clock. We measure the gap between UtcTime and
    TimeCreated on the Sysmon events and apply it to the others."""
    exact = []
    gaps = []
    for ev in events:
        t = parse_time(ev.get("@timestamp")) or parse_time(ev.get("UtcTime"))
        exact.append(t)
        created = parse_time(ev.get("TimeCreated"))
        if t is not None and created is not None and ev.get("UtcTime"):
            gaps.append((t - created).total_seconds())
    gap = dt.timedelta(seconds=round(statistics.median(gaps))) if gaps else dt.timedelta(0)

    times = []
    guessed = 0
    for ev, t in zip(events, exact):
        if t is None:
            created = parse_time(ev.get("TimeCreated")) or parse_time(ev.get("EventTime"))
            if created is not None:
                t = created + gap
                guessed += 1
        times.append(t)
    return times, gap, guessed


# --------------------------------------------------------------------------
# Normalisation
# --------------------------------------------------------------------------

def normalise(ev, dataset):
    channel = str(ev.get("Channel") or "")
    code = str(ev.get("EventID")) if ev.get("EventID") is not None else ""
    host = ev.get("Hostname") or ev.get("Computer") or ev.get("host") or "unknown"
    if isinstance(host, dict):
        host = host.get("name") or "unknown"
    stream = stream_for(channel)
    is_sysmon = channel.lower() == SYSMON.lower()

    doc = {}
    put(doc, "data_stream.type", "logs")
    put(doc, "data_stream.dataset", stream)
    put(doc, "data_stream.namespace", NAMESPACE)
    put(doc, "event.kind", "event")
    put(doc, "event.module", "windows")
    put(doc, "event.dataset", stream)
    put(doc, "event.code", code)
    put(doc, "event.provider", str(ev.get("SourceName") or ""))
    put(doc, "winlog.channel", channel)
    put(doc, "winlog.event_id", code)
    put(doc, "winlog.provider_name", str(ev.get("SourceName") or ""))
    put(doc, "winlog.computer_name", str(host))
    put(doc, "host.name", str(host))
    put(doc, "labels.sode_dataset", dataset)
    put(doc, "tags", ["sode", "replay"])
    if ev.get("Message"):
        put(doc, "message", str(ev["Message"]))

    if is_sysmon and code in SYSMON_CATEGORY:
        category, kind = SYSMON_CATEGORY[code]
        put(doc, "event.category", category)
        put(doc, "event.type", kind)
    elif channel.lower() == "security" and code == "4688":
        put(doc, "event.category", ["process"])
        put(doc, "event.type", ["start"])

    # Which event-specific mapping applies?
    extra = {}
    if is_sysmon and code == "1":
        extra = PROCESS_CREATION_MAP
    elif is_sysmon and code == "7":
        extra = IMAGE_LOAD_MAP
    elif is_sysmon and code == "6":
        extra = DRIVER_LOAD_MAP
    elif is_sysmon and code == "3":
        extra = NETWORK_MAP
    elif channel.lower() == "security":
        extra = SECURITY_4688_MAP if code == "4688" else SECURITY_MAP
    elif channel.lower() == "windows powershell":
        extra = POWERSHELL_CLASSIC_MAP

    for key, value in ev.items():
        if key in ENVELOPE or value is None or isinstance(value, (dict, list)):
            continue
        text = str(value)
        if text == "":
            continue

        # Always keep the original field, as text, for searching and teaching.
        put(doc, "winlog.event_data." + key, text)

        target = extra.get(key) or FIELD_MAP.get(key)
        if not target:
            continue

        if target in INT_FIELDS:
            number = to_int(text)
            if number is not None:
                put(doc, target, number)
        elif target in IP_FIELDS:
            ip = to_ip(text)
            if ip is not None:
                put(doc, target, ip)
        elif target == "network.direction":
            put(doc, target, "egress" if text.lower() == "true" else "ingress")
        elif target == "user.name" and "\\" in text:
            domain, name = text.split("\\", 1)
            put(doc, "user.domain", domain)
            put(doc, "user.name", name)
        elif text != "-":
            put(doc, target, text)

    # Convenience fields that real collectors also add.
    proc = doc.get("process", {})
    exe = proc.get("executable")
    if isinstance(exe, str):
        put(doc, "process.name", basename(exe))
    parent = proc.get("parent", {})
    if isinstance(parent.get("executable"), str) and "name" not in parent:
        put(doc, "process.parent.name", basename(parent["executable"]))
    if isinstance(parent.get("name"), str) and "executable" not in parent:
        put(doc, "process.parent.executable", parent["name"])

    hashes = ev.get("Hashes")
    if isinstance(hashes, str) and "=" in hashes:
        owner = "process" if (is_sysmon and code == "1") else "file"
        for pair in hashes.split(","):
            if "=" not in pair:
                continue
            algo, digest = pair.split("=", 1)
            algo = algo.strip().lower()
            if algo == "imphash":
                put(doc, "file.pe.imphash", digest)
                if owner == "process":
                    put(doc, "process.pe.imphash", digest)
            elif algo in ("md5", "sha1", "sha256"):
                put(doc, owner + ".hash." + algo, digest)

    return stream, doc


# --------------------------------------------------------------------------
# Elasticsearch (plain HTTP, standard library only)
# --------------------------------------------------------------------------

class Elastic:
    def __init__(self, url, user, password):
        self.url = url.rstrip("/")
        token = base64.b64encode((user + ":" + password).encode()).decode()
        self.auth = "Basic " + token

    def call(self, method, path, body=None, ndjson=False):
        data = None
        headers = {"Authorization": self.auth}
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                return resp.status, json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as err:
            raw = err.read()
            try:
                return err.code, json.loads(raw)
            except ValueError:
                return err.code, {"error": raw.decode(errors="replace")[:500]}


def fail(message):
    print("\nERROR: " + message)
    sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="Load a recorded dataset into the SODE lab.")
    parser.add_argument("file", help="dataset file, one JSON event per line")
    parser.add_argument("--name", help="dataset name (default: taken from the file name)")
    parser.add_argument("--keep-time", action="store_true",
                        help="keep the original timestamps instead of replaying to now")
    parser.add_argument("--end-minutes-ago", type=int, default=5,
                        help="replay so the last event lands this many minutes ago (default 5)")
    args = parser.parse_args()

    if not os.path.isfile(args.file):
        fail("file not found: " + args.file)
    dataset = args.name or os.path.splitext(os.path.basename(args.file))[0]

    # 1. Read
    events = []
    bad_lines = 0
    with open(args.file, "r", encoding="utf-8-sig") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                bad_lines += 1
                continue
            if isinstance(obj, dict):
                events.append(obj)
    if not events:
        fail("no events found in " + args.file)

    # 2. Timestamps
    times, gap, guessed = original_times(events)
    known = [t for t in times if t is not None]
    if not known:
        fail("no usable timestamps found in " + args.file)
    first, last = min(known), max(known)
    shift = dt.timedelta(0)
    if not args.keep_time:
        target_end = dt.datetime.now(UTC) - dt.timedelta(minutes=args.end_minutes_ago)
        shift = target_end - last

    # 3. Normalise
    docs = []
    per_stream = {}
    for ev, t in zip(events, times):
        stream, doc = normalise(ev, dataset)
        original = t or first
        doc["@timestamp"] = iso(original + shift)
        put(doc, "labels.sode_original_time", iso(original))
        docs.append((stream, doc))
        per_stream[stream] = per_stream.get(stream, 0) + 1

    # 4. Connect
    es = Elastic(os.environ.get("ES_URL", "http://elasticsearch:9200"),
                 os.environ.get("ES_USER", "elastic"),
                 os.environ.get("ES_PASSWORD", ""))
    status, info = es.call("GET", "/")
    if status != 200:
        fail("cannot reach Elasticsearch (HTTP %s): %s" % (status, json.dumps(info)[:300]))

    # 5. Remove an earlier copy of this dataset, if any
    status, result = es.call(
        "POST",
        "/logs-*-%s/_delete_by_query?refresh=true&conflicts=proceed"
        "&ignore_unavailable=true&allow_no_indices=true" % NAMESPACE,
        {"query": {"term": {"labels.sode_dataset": dataset}}})
    removed = result.get("deleted", 0) if status == 200 else 0

    # 6. Load in batches
    loaded = 0
    errors = []
    batch_size = 500
    for start in range(0, len(docs), batch_size):
        lines = []
        for stream, doc in docs[start:start + batch_size]:
            index = "logs-%s-%s" % (stream, NAMESPACE)
            lines.append(json.dumps({"create": {"_index": index}}))
            lines.append(json.dumps(doc))
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        status, result = es.call("POST", "/_bulk", payload, ndjson=True)
        if status != 200:
            fail("bulk load failed (HTTP %s): %s" % (status, json.dumps(result)[:500]))
        for item in result.get("items", []):
            outcome = item.get("create", {})
            if outcome.get("status") in (200, 201):
                loaded += 1
            else:
                errors.append(outcome.get("error", {}))
    es.call("POST", "/logs-*-%s/_refresh?ignore_unavailable=true&allow_no_indices=true" % NAMESPACE)

    # 7. Report
    print("")
    print("sode-replay: dataset '%s'" % dataset)
    print("  Elasticsearch      : %s" % info.get("version", {}).get("number", "?"))
    print("  events read        : %d" % len(events))
    if bad_lines:
        print("  unreadable lines   : %d (skipped)" % bad_lines)
    print("  recorded between   : %s  and  %s (UTC)" % (iso(first), iso(last)))
    if guessed:
        print("  times estimated    : %d events without UtcTime (offset %s applied)" % (guessed, gap))
    if args.keep_time:
        print("  replayed to        : original times kept")
    else:
        print("  replayed to        : %s  and  %s (UTC)" % (iso(first + shift), iso(last + shift)))
    if removed:
        print("  earlier copy       : %d events removed first" % removed)
    for stream in sorted(per_stream):
        print("  -> logs-%s-%s : %d" % (stream, NAMESPACE, per_stream[stream]))
    print("  loaded             : %d of %d" % (loaded, len(docs)))
    if errors:
        print("  FAILED             : %d events were rejected. First reasons:" % len(errors))
        for err in errors[:3]:
            print("     - %s: %s" % (err.get("type"), str(err.get("reason"))[:200]))
        sys.exit(2)
    print("  result             : OK")


if __name__ == "__main__":
    main()
