#!/usr/bin/env python3
"""
sode-replay v0.3 - load a recorded log dataset into the SODE lab.

It reads two kinds of recording, and recognises which one it was given:
  - Windows event logs (Sysmon, Security, PowerShell and others)
  - Zeek network logs (conn, dns, http, ssl and others)

What it does, in order:
  1. Reads a dataset file with one JSON event per line (the OTRF Security
     Datasets format). The file is read as a stream, in three passes
     (measure the clock gap, find the time range, load). It is never
     held in memory whole, so large recordings load on an ordinary laptop.
  2. Normalises each event to the Elastic Common Schema (ECS). The field
     names follow the same mapping that the Sigma "ecs_windows" pipeline
     uses, so converted Sigma rules look for fields that really exist.
     Every original field is also kept under winlog.event_data.
  3. Shifts the timestamps so the recording "happens" just before now.
     That is the replay: the events keep their order and spacing, but
     Kibana and detection rules see them as recent.
  4. Removes any earlier copy of the same dataset, then loads the events
     into Elasticsearch data streams named logs-<source>-sode.

Zeek records are stored the way the Elastic Zeek integration stores them:
common facts in ECS fields (source.ip, dns.question.name, url.original)
and every original Zeek field under zeek.<log>.<field>.

It uses only the Python standard library, so there is nothing to install.

Usage (from the sode-lab folder):
  docker compose run --rm tools python tools/sode_replay.py datasets/FILE.json
  docker compose run --rm tools python tools/sode_replay.py datasets/FILE.json --name SHORT-NAME
"""

import argparse
import base64
import hashlib
import struct
import collections
import datetime as dt
import ipaddress
import json
import os
import statistics
import sys
import urllib.error
import urllib.request

VERSION = "0.3"
UTC = dt.timezone.utc
NAMESPACE = "sode"
BATCH_SIZE = 500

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

# Some recordings were shipped by the NXLog collector, which adds its own
# record fields to every event. Several of them have the same names as real
# event data (for example "AccountName" is the account the logging service
# runs as, usually SYSTEM, not the user who did something). For those
# recordings these fields go under winlog.*, the way Winlogbeat stores
# them, and are kept away from user.name and the other ECS fields.
NXLOG_MARKER = "SourceModuleType"
NXLOG_RECORD_FIELDS = {
    "AccountName": "winlog.user.name",
    "Domain": "winlog.user.domain",
    "UserID": "winlog.user.identifier",
    "AccountType": "winlog.user.type",
    "RecordNumber": "winlog.record_id",
    "ExecutionProcessID": "winlog.process.pid",
    "ThreadID": "winlog.process.thread.id",
    "ProviderGuid": "winlog.provider_guid",
    "ActivityID": "winlog.activity_id",
    "Opcode": "winlog.opcode",
    "Category": "winlog.task",
    "Version": "winlog.version",
}
NXLOG_DROPPED_FIELDS = {
    "SourceModuleName", "SourceModuleType", "Keywords", "OpcodeValue",
    "SeverityValue", "ProcessID",
}
NXLOG_INT_TARGETS = {"winlog.process.pid", "winlog.process.thread.id"}

# Channel names are stored with one spelling, whatever the recording used,
# because Sigma rules compare them exactly.
CHANNEL_SPELLING = {"security": "Security", "system": "System", "application": "Application"}

# Recordings made with the lab's own exporter (baseline/Export-Baseline.ps1)
# carry the record's housekeeping fields under names starting with "System.".
# They are stored under winlog.*, the way Winlogbeat stores them.
SYSTEM_RECORD_FIELDS = {
    "System.EventRecordID": "winlog.record_id",
    "System.ProviderGuid": "winlog.provider_guid",
    "System.ProcessID": "winlog.process.pid",
    "System.ThreadID": "winlog.process.thread.id",
    "System.UserID": "winlog.user.identifier",
    "System.Version": "winlog.version",
    "System.Opcode": "winlog.opcode",
    "System.Task": "winlog.task",
}
SYSTEM_INT_TARGETS = {"winlog.process.pid", "winlog.process.thread.id"}
AUDIT_SUCCESS_BIT = 0x0020000000000000
AUDIT_FAILURE_BIT = 0x0010000000000000

# Security-log events that get an ECS category and type, as the Elastic
# Windows integration assigns them. 4688 (process start) is handled apart.
SECURITY_CATEGORY = {
    "4624": (["authentication"], ["start"]),
    "4625": (["authentication"], ["start"]),
    "4648": (["authentication"], ["start"]),
    "4634": (["authentication"], ["end"]),
    "4647": (["authentication"], ["end"]),
    "4689": (["process"], ["end"]),
    "5156": (["network"], ["connection"]),
    "4720": (["iam"], ["user", "creation"]),
    "4726": (["iam"], ["user", "deletion"]),
}
SECURITY_OUTCOME = {"4624": "success", "4625": "failure"}

IP_PROTOCOL_NUMBER = {"tcp": 6, "udp": 17, "sctp": 132}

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

def created_time(ev):
    """The record's own creation time, as written by Windows (often local time)."""
    return parse_time(ev.get("TimeCreated")) or parse_time(ev.get("EventTime"))


def snap_gap(seconds):
    """Clock offsets are whole quarter-hours. If the measured gap is within
    two seconds of one, use that; otherwise keep it to the nearest second."""
    quarter = round(seconds / 900.0) * 900
    if abs(seconds - quarter) <= 2:
        return dt.timedelta(seconds=quarter)
    return dt.timedelta(seconds=round(seconds))


def event_time(ev, gap):
    """Work out the true UTC time of one event. Returns (time, how).

    Sysmon events carry UtcTime, which is exact. Other events (for example
    the Security log) only carry the record's creation time, which in these
    datasets is local time. The gap between the two is measured on the
    Sysmon events (see scan) and applied to the others. If neither is
    possible, the collector's own timestamp is used."""
    if is_zeek(ev):
        moment = epoch_time(ev.get("ts"))
        return (moment, "exact") if moment is not None else (None, "none")
    exact = parse_time(ev.get("UtcTime"))
    if exact is not None:
        return exact, "exact"
    created = created_time(ev)
    if created is not None and gap is not None:
        return created + gap, "estimated"
    stamped = parse_time(ev.get("@timestamp"))
    if stamped is not None:
        return stamped, "collector"
    if created is not None:
        return created, "estimated"
    return None, "none"


def read_events(path):
    """Yield one event (a dict) per line of the file. Lines that are not
    valid JSON objects are yielded as None so the caller can count them."""
    with open(path, "r", encoding="utf-8-sig") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                yield None
                continue
            yield obj if isinstance(obj, dict) else None


def scan(path):
    """First pass over the file: count the events and measure the time gap.
    Returns (number of events, unreadable lines, gap or None)."""
    count = 0
    bad = 0
    gaps = collections.Counter()
    for ev in read_events(path):
        if ev is None:
            bad += 1
            continue
        count += 1
        exact = parse_time(ev.get("UtcTime"))
        if exact is None:
            continue
        created = created_time(ev)
        if created is not None:
            gaps[round((exact - created).total_seconds())] += 1
    gap = None
    if gaps:
        gap = snap_gap(statistics.median(gaps.elements()))
    return count, bad, gap


def community_id(source_ip, dest_ip, source_port, dest_port, protocol):
    """Community ID v1: one short label for a network flow, the same on
    every sensor and in both directions, so that records of one connection
    from different sources can be found with a single search. Returns None
    when the flow cannot be described (missing address, unknown protocol).
    Specification: https://github.com/corelight/community-id-spec"""
    try:
        a = ipaddress.ip_address(str(source_ip).strip())
        b = ipaddress.ip_address(str(dest_ip).strip())
        pa = int(str(source_port).strip())
        pb = int(str(dest_port).strip())
    except (ValueError, TypeError):
        return None
    proto = str(protocol).strip().lower() if protocol is not None else ""
    number = IP_PROTOCOL_NUMBER.get(proto)
    if number is None:
        number = to_int(proto)
    if number not in (6, 17, 132) or not (0 <= pa <= 65535 and 0 <= pb <= 65535):
        return None
    if a.version != b.version:
        return None
    left, right = (a.packed, pa), (b.packed, pb)
    if right < left:
        left, right = right, left
    digest = hashlib.sha1(struct.pack("!H", 0) + left[0] + right[0]
                          + struct.pack("!BBHH", number, 0, left[1], right[1])).digest()
    return "1:" + base64.b64encode(digest).decode("ascii")


# --------------------------------------------------------------------------
# Normalisation
# --------------------------------------------------------------------------

def normalise(ev, dataset):
    if is_zeek(ev):
        return normalise_zeek(ev, dataset)
    channel = str(ev.get("Channel") or "")
    channel = CHANNEL_SPELLING.get(channel.lower(), channel)
    code = str(ev.get("EventID")) if ev.get("EventID") is not None else ""
    nxlog = NXLOG_MARKER in ev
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
    elif channel.lower() == "security" and code in SECURITY_CATEGORY:
        category, kind = SECURITY_CATEGORY[code]
        put(doc, "event.category", category)
        put(doc, "event.type", kind)
    if channel.lower() == "security" and code in SECURITY_OUTCOME:
        put(doc, "event.outcome", SECURITY_OUTCOME[code])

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

    if nxlog:
        severity = str(ev.get("Severity") or "").lower()
        if severity:
            put(doc, "log.level", severity)
        outcome = str(ev.get("EventType") or "").upper()
        if outcome == "AUDIT_SUCCESS":
            put(doc, "event.outcome", "success")
        elif outcome == "AUDIT_FAILURE":
            put(doc, "event.outcome", "failure")

    keywords = to_int(ev.get("System.Keywords"))
    if channel.lower() == "security" and keywords is not None and code not in SECURITY_OUTCOME:
        if keywords & AUDIT_SUCCESS_BIT:
            put(doc, "event.outcome", "success")
        elif keywords & AUDIT_FAILURE_BIT:
            put(doc, "event.outcome", "failure")

    for key, value in ev.items():
        if key in ENVELOPE or value is None or isinstance(value, (dict, list)):
            continue
        text = str(value)
        if text == "":
            continue

        if key.startswith("System."):
            record_field = SYSTEM_RECORD_FIELDS.get(key)
            if record_field in SYSTEM_INT_TARGETS:
                number = to_int(text)
                if number is not None:
                    put(doc, record_field, number)
            elif record_field:
                put(doc, record_field, text)
            continue

        if nxlog:
            if key in NXLOG_DROPPED_FIELDS or key in ("Severity", "EventType"):
                continue
            record_field = NXLOG_RECORD_FIELDS.get(key)
            if record_field:
                if record_field in NXLOG_INT_TARGETS:
                    number = to_int(text)
                    if number is not None:
                        put(doc, record_field, number)
                else:
                    put(doc, record_field, text)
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

    # One label per network flow (Sysmon 3 and Security 5156).
    if (is_sysmon and code == "3") or (channel.lower() == "security" and code == "5156"):
        flow = community_id(ev.get("SourceIp") or ev.get("SourceAddress"),
                            ev.get("DestinationIp") or ev.get("DestAddress"),
                            ev.get("SourcePort"),
                            ev.get("DestinationPort") or ev.get("DestPort"),
                            ev.get("Protocol"))
        if flow:
            put(doc, "network.community_id", flow)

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
# Zeek network logs
# --------------------------------------------------------------------------

# The Zeek "conn" log is stored under zeek.connection, as the Elastic Zeek
# integration and the Sigma Zeek mapping both expect. Other logs keep their name.
ZEEK_NAMESPACE = {"conn": "connection"}

# Fields that every Zeek record may carry and that are handled separately.
ZEEK_COMMON = {"@stream", "@system", "@proc", "ts", "uid",
               "id_orig_h", "id_orig_p", "id_resp_h", "id_resp_p"}

# Original Zeek fields whose stored name differs from zeek.<log>.<field>.
ZEEK_RENAME = {
    ("ssl", "server_name"): "zeek.ssl.server.name",
    ("files", "conn_uids"): "zeek.files.session_ids",
    ("files", "rx_hosts"): "zeek.files.rx_host",
    ("files", "tx_hosts"): "zeek.files.tx_host",
    ("kerberos", "till"): "zeek.kerberos.valid.until",
    ("kerberos", "error_msg"): "zeek.kerberos.error.msg",
    ("smb_files", "times_accessed"): "zeek.smb_files.accessed",
    ("smb_files", "times_changed"): "zeek.smb_files.ctime",
    ("smb_files", "times_created"): "zeek.smb_files.created",
    ("smb_files", "times_modified"): "zeek.smb_files.mtime",
    ("weird", "addl"): "zeek.weird.additional_info",
    ("pe", "compile_ts"): "zeek.pe.compile_time",
    ("x509", "certificate_version"): "zeek.x509.certificate.version",
    ("x509", "certificate_serial"): "zeek.x509.certificate.serial",
    ("x509", "certificate_subject"): "zeek.x509.certificate.subject",
    ("x509", "certificate_issuer"): "zeek.x509.certificate.issuer",
    ("x509", "certificate_not_valid_before"): "zeek.x509.certificate.valid.from",
    ("x509", "certificate_not_valid_after"): "zeek.x509.certificate.valid.until",
    ("x509", "certificate_key_alg"): "zeek.x509.certificate.key.algorithm",
    ("x509", "certificate_key_type"): "zeek.x509.certificate.key.type",
    ("x509", "certificate_key_length"): "zeek.x509.certificate.key.length",
    ("x509", "certificate_sig_alg"): "zeek.x509.certificate.signature_algorithm",
    ("x509", "certificate_exponent"): "zeek.x509.certificate.exponent",
    ("x509", "basic_constraints_ca"):
        "zeek.x509.certificate.basic_constraints.certificate_authority",
}

# Original Zeek fields that hold a clock time as seconds since 1970.
ZEEK_TIME_FIELDS = {
    ("kerberos", "till"), ("pe", "compile_ts"),
    ("smb_files", "times_accessed"), ("smb_files", "times_changed"),
    ("smb_files", "times_created"), ("smb_files", "times_modified"),
    ("x509", "certificate_not_valid_before"), ("x509", "certificate_not_valid_after"),
}

# Original Zeek fields that are also copied to a standard ECS field.
# "seconds" marks a duration in seconds, stored in ECS as nanoseconds.
ZEEK_ECS = {
    ("conn", "proto"): ["network.transport"],
    ("conn", "service"): ["network.protocol"],
    ("conn", "duration"): ["seconds:event.duration"],
    ("conn", "orig_bytes"): ["source.bytes"],
    ("conn", "resp_bytes"): ["destination.bytes"],
    ("conn", "orig_pkts"): ["source.packets"],
    ("conn", "resp_pkts"): ["destination.packets"],
    ("conn", "orig_l2_addr"): ["source.mac"],
    ("conn", "resp_l2_addr"): ["destination.mac"],
    ("dns", "proto"): ["network.transport"],
    ("dns", "query"): ["dns.question.name"],
    ("dns", "qtype_name"): ["dns.question.type"],
    ("dns", "qclass_name"): ["dns.question.class"],
    ("dns", "rcode_name"): ["dns.response_code"],
    ("dns", "trans_id"): ["text:dns.id"],
    ("dns", "answers"): ["dns.answers.data"],
    ("dns", "TTLs"): ["whole:dns.answers.ttl"],
    ("dns", "rtt"): ["seconds:event.duration"],
    ("http", "method"): ["http.request.method"],
    ("http", "uri"): ["url.original"],
    ("http", "host"): ["url.domain", "destination.domain"],
    ("http", "user_agent"): ["user_agent.original"],
    ("http", "version"): ["http.version"],
    ("http", "status_code"): ["http.response.status_code"],
    ("http", "request_body_len"): ["http.request.body.bytes"],
    ("http", "response_body_len"): ["http.response.body.bytes"],
    ("ssl", "server_name"): ["tls.client.server_name"],
    ("ssl", "ja3"): ["tls.client.ja3"],
    ("ssl", "ja3s"): ["tls.server.ja3s"],
    ("ssl", "cipher"): ["tls.cipher"],
    ("ssl", "subject"): ["tls.server.subject"],
    ("ssl", "issuer"): ["tls.server.issuer"],
    ("ssl", "established"): ["tls.established"],
    ("ssl", "resumed"): ["tls.resumed"],
    ("files", "filename"): ["file.name"],
    ("files", "mime_type"): ["file.mime_type"],
    ("files", "md5"): ["file.hash.md5"],
    ("files", "sha1"): ["file.hash.sha1"],
    ("files", "sha256"): ["file.hash.sha256"],
    ("files", "total_bytes"): ["file.size"],
    ("files", "duration"): ["seconds:event.duration"],
    ("dce_rpc", "rtt"): ["seconds:event.duration"],
    ("dpd", "proto"): ["network.transport"],
    ("notice", "proto"): ["network.transport"],
    ("notice", "src"): ["source.address"],
    ("notice", "dst"): ["destination.address"],
    ("notice", "p"): ["destination.port"],
    ("notice", "msg"): ["message"],
    ("smb_files", "name"): ["file.name"],
}

ZEEK_PROTOCOL = {"dns": "dns", "http": "http", "ssl": "tls", "dce_rpc": "dce_rpc",
                 "kerberos": "kerberos", "smb_files": "smb", "smb_mapping": "smb"}
ZEEK_FILE_LOGS = {"files", "smb_files", "pe", "x509"}
# Logs without a "proto" field whose traffic is always TCP.
ZEEK_TCP_LOGS = {"http", "ssl", "dce_rpc", "smb_files", "smb_mapping"}


def is_zeek(ev):
    return "@stream" in ev and "ts" in ev


def epoch_time(value):
    """Seconds since 1970 -> an aware datetime, or None."""
    try:
        return dt.datetime.fromtimestamp(float(value), UTC)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def normalise_zeek(ev, dataset):
    log = str(ev.get("@stream") or "unknown")
    space = ZEEK_NAMESPACE.get(log, log)
    stream = "zeek." + log

    doc = {}
    put(doc, "data_stream.type", "logs")
    put(doc, "data_stream.dataset", stream)
    put(doc, "data_stream.namespace", NAMESPACE)
    put(doc, "event.kind", "event")
    put(doc, "event.module", "zeek")
    put(doc, "event.dataset", stream)
    put(doc, "event.category", ["file"] if log in ZEEK_FILE_LOGS else ["network"])
    put(doc, "observer.product", "Zeek")
    put(doc, "observer.type", "sensor")
    if ev.get("@system"):
        put(doc, "observer.hostname", str(ev["@system"]))
    put(doc, "labels.sode_dataset", dataset)
    put(doc, "tags", ["sode", "replay"])
    if log in ZEEK_PROTOCOL:
        put(doc, "network.protocol", ZEEK_PROTOCOL[log])

    # Who talked to whom
    related = []
    for side, target in (("orig", "source"), ("resp", "destination")):
        address = ev.get("id_%s_h" % side)
        if address not in (None, ""):
            put(doc, target + ".address", str(address))
            ip = to_ip(address)
            if ip is not None:
                put(doc, target + ".ip", ip)
                related.append(ip)
        port = ev.get("id_%s_p" % side)
        if port is not None:
            number = to_int(port)
            if number is not None:
                put(doc, target + ".port", number)
    if related:
        put(doc, "related.ip", related)
    # Zeek's own names for the two ends, as Sigma rules for Zeek use them.
    for zeek_name in ("orig_h", "orig_p", "resp_h", "resp_p"):
        raw = ev.get("id_" + zeek_name)
        if raw not in (None, ""):
            put(doc, "id." + zeek_name, to_int(raw) if zeek_name.endswith("_p") else str(raw))
    transport = ev.get("proto") or ("tcp" if log in ZEEK_TCP_LOGS else None)
    flow = community_id(ev.get("id_orig_h"), ev.get("id_resp_h"),
                        ev.get("id_orig_p"), ev.get("id_resp_p"), transport)
    if flow:
        put(doc, "network.community_id", flow)
    if ev.get("uid"):
        put(doc, "zeek.session_id", str(ev["uid"]))

    for key, value in ev.items():
        if key in ZEEK_COMMON or value is None or value == "" or value == []:
            continue
        if isinstance(value, dict):
            continue
        stored = value
        if (log, key) in ZEEK_TIME_FIELDS:
            moment = epoch_time(value)
            stored = iso(moment) if moment is not None else str(value)
        put(doc, ZEEK_RENAME.get((log, key)) or "zeek.%s.%s" % (space, key), stored)

        for target in ZEEK_ECS.get((log, key), ()):
            kind, _, field = target.rpartition(":")
            if kind == "seconds":
                try:
                    put(doc, field, int(round(float(value) * 1e9)))
                except (TypeError, ValueError):
                    pass
            elif kind == "text":
                put(doc, field, str(value))
            elif kind == "whole":
                try:
                    items = value if isinstance(value, list) else [value]
                    put(doc, field, [int(round(float(x))) for x in items])
                except (TypeError, ValueError):
                    pass
            elif field in ("source.address", "destination.address"):
                put(doc, field, str(value))
                ip = to_ip(value)
                if ip is not None:
                    put(doc, field.replace(".address", ".ip"), ip)
            else:
                put(doc, field, value)

    return stream, doc


# --------------------------------------------------------------------------
# Elasticsearch (plain HTTP, standard library only)
# --------------------------------------------------------------------------

class Elastic:
    def __init__(self, url, user, password):
        self.url = url.rstrip("/")
        token = base64.b64encode((user + ":" + password).encode()).decode()
        self.auth = "Basic " + token

    def call(self, method, path, body=None, ndjson=False, timeout=120):
        data = None
        headers = {"Authorization": self.auth}
        if body is not None:
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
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

    # 1. First pass: count the events and measure the clock gap
    print("")
    print("sode-replay %s: reading %s" % (VERSION, args.file), flush=True)
    print("  pass 1 of 3: counting events and measuring the clock gap", flush=True)
    total, bad_lines, gap = scan(args.file)
    if not total:
        fail("no events found in " + args.file)

    # 2. Second pass: find the first and last event time
    print("  pass 2 of 3: finding the first and last event (%d events)" % total, flush=True)
    first = last = None
    for ev in read_events(args.file):
        if ev is None:
            continue
        t, _ = event_time(ev, gap)
        if t is None:
            continue
        if first is None or t < first:
            first = t
        if last is None or t > last:
            last = t
    if first is None:
        fail("no usable timestamps found in " + args.file)
    shift = dt.timedelta(0)
    if not args.keep_time:
        target_end = dt.datetime.now(UTC) - dt.timedelta(minutes=args.end_minutes_ago)
        shift = target_end - last

    # 3. Connect
    es = Elastic(os.environ.get("ES_URL", "http://elasticsearch:9200"),
                 os.environ.get("ES_USER", "elastic"),
                 os.environ.get("ES_PASSWORD", ""))
    status, info = es.call("GET", "/")
    if status != 200:
        fail("cannot reach Elasticsearch (HTTP %s): %s" % (status, json.dumps(info)[:300]))

    # 4. Remove an earlier copy of this dataset, if any
    status, result = es.call(
        "POST",
        "/logs-*-%s/_delete_by_query?refresh=true&conflicts=proceed"
        "&ignore_unavailable=true&allow_no_indices=true" % NAMESPACE,
        {"query": {"term": {"labels.sode_dataset": dataset}}}, timeout=900)
    removed = result.get("deleted", 0) if status == 200 else 0

    # 5. Third pass: normalise and load, one batch at a time
    loaded = 0
    sent = 0
    rejected = collections.Counter()
    per_stream = collections.Counter()
    per_host = collections.Counter()
    how_timed = collections.Counter()
    next_mark = 10

    def send(batch):
        lines = []
        for stream, doc in batch:
            lines.append(json.dumps({"create": {"_index": "logs-%s-%s" % (stream, NAMESPACE)}}))
            lines.append(json.dumps(doc))
        payload = ("\n".join(lines) + "\n").encode("utf-8")
        status, result = es.call("POST", "/_bulk", payload, ndjson=True, timeout=300)
        if status != 200:
            fail("bulk load failed (HTTP %s): %s" % (status, json.dumps(result)[:500]))
        good = 0
        for item in result.get("items", []):
            outcome = item.get("create", {})
            if outcome.get("status") in (200, 201):
                good += 1
            else:
                err = outcome.get("error", {}) or {}
                rejected["%s: %s" % (err.get("type"), str(err.get("reason"))[:160])] += 1
        return good

    print("  pass 3 of 3: loading into Elasticsearch", flush=True)
    batch = []
    for ev in read_events(args.file):
        if ev is None:
            continue
        stream, doc = normalise(ev, dataset)
        t, how = event_time(ev, gap)
        how_timed[how] += 1
        original = t or first
        doc["@timestamp"] = iso(original + shift)
        put(doc, "labels.sode_original_time", iso(original))
        per_stream[stream] += 1
        per_host[(doc.get("host") or {}).get("name")
                 or "sensor " + str((doc.get("observer") or {}).get("hostname"))] += 1
        batch.append((stream, doc))
        if len(batch) >= BATCH_SIZE:
            loaded += send(batch)
            sent += len(batch)
            batch = []
            while total >= 20 * BATCH_SIZE and sent * 100 // total >= next_mark and next_mark < 100:
                print("  ... %d%% loaded" % next_mark, flush=True)
                next_mark += 10
    if batch:
        loaded += send(batch)
        sent += len(batch)
    es.call("POST", "/logs-*-%s/_refresh?ignore_unavailable=true&allow_no_indices=true" % NAMESPACE)

    # 6. Report
    print("")
    print("sode-replay: dataset '%s'" % dataset)
    print("  Elasticsearch      : %s" % info.get("version", {}).get("number", "?"))
    print("  events read        : %d" % total)
    if bad_lines:
        print("  unreadable lines   : %d (skipped)" % bad_lines)
    print("  recorded between   : %s  and  %s (UTC)" % (iso(first), iso(last)))
    if how_timed["estimated"]:
        print("  times estimated    : %d events without UtcTime (offset %s applied)"
              % (how_timed["estimated"], gap if gap is not None else "none"))
    if how_timed["collector"]:
        print("  collector times    : %d events timed by the collector's own clock"
              % how_timed["collector"])
    if how_timed["none"]:
        print("  no time found      : %d events placed at the start" % how_timed["none"])
    if args.keep_time:
        print("  replayed to        : original times kept")
    else:
        print("  replayed to        : %s  and  %s (UTC)" % (iso(first + shift), iso(last + shift)))
    if removed:
        print("  earlier copy       : %d events removed first" % removed)
    if len(per_host) > 1:
        for host, number in per_host.most_common(8):
            print("  host %-30s : %d" % (host, number))
    for stream in sorted(per_stream):
        print("  -> logs-%s-%s : %d" % (stream, NAMESPACE, per_stream[stream]))
    print("  loaded             : %d of %d" % (loaded, sent))
    if rejected:
        print("  FAILED             : %d events were rejected. Most common reasons:"
              % sum(rejected.values()))
        for reason, number in rejected.most_common(3):
            print("     - %d x %s" % (number, reason))
        sys.exit(2)
    print("  result             : OK")


if __name__ == "__main__":
    main()
