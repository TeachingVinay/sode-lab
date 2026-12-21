#!/usr/bin/env python3
"""evtx2json.py - Windows .evtx files -> one flat JSON event per line.

Output fields: TimeCreated, EventID, Channel, Hostname, SourceName,
System.* record fields, and every EventData / UserData field by name.
Usage: evtx2json.py OUT.json FILE.evtx [FILE.evtx ...]

Needs the Python package "evtx" (pip install evtx). It is used once, by the
instructor, to build the dataset "workstation-baseline" (see make_dataset.py);
students do not run it.
"""
import json, sys
from evtx import PyEvtxParser

SYSTEM_KEEP = ("EventRecordID", "Version", "Level", "Task", "Opcode", "Keywords")

def text_of(v):
    if isinstance(v, dict):
        if "#text" in v:
            return v["#text"]
        return None
    return v

def flatten(prefix, node, out):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("#attributes", "xmlns"):
                continue
            if k == "#text":
                out[prefix] = v
                continue
            flatten(prefix + "." + k if prefix else k, v, out)
    elif isinstance(node, list):
        out[prefix] = node
    elif node is not None:
        out[prefix] = node

def convert(record):
    ev = json.loads(record["data"]).get("Event", {})
    sysd = ev.get("System", {})
    out = {}
    tc = sysd.get("TimeCreated", {}).get("#attributes", {}).get("SystemTime")
    out["TimeCreated"] = tc
    eid = text_of(sysd.get("EventID"))
    out["EventID"] = int(eid) if eid is not None else None
    out["Channel"] = sysd.get("Channel")
    out["Hostname"] = sysd.get("Computer")
    prov = sysd.get("Provider", {}).get("#attributes", {})
    out["SourceName"] = prov.get("Name")
    if prov.get("Guid"):
        out["System.ProviderGuid"] = prov["Guid"]
    for k in SYSTEM_KEEP:
        v = text_of(sysd.get(k))
        if v is not None:
            out["System." + k] = v
    ex = sysd.get("Execution", {}).get("#attributes", {})
    if "ProcessID" in ex: out["System.ProcessID"] = ex["ProcessID"]
    if "ThreadID" in ex: out["System.ThreadID"] = ex["ThreadID"]
    uid = (sysd.get("Security") or {}).get("#attributes", {}).get("UserID")
    if uid: out["System.UserID"] = uid

    data = ev.get("EventData")
    if isinstance(data, dict):
        inner = data.get("Data")
        if isinstance(inner, dict) and "#text" in inner:
            strings = inner["#text"]
            if not isinstance(strings, list):
                strings = [strings]
            # classic PowerShell log: unnamed strings; the last holds Name=Value lines
            for i, s in enumerate(strings):
                out["Data_%d" % i] = s
            if out["Channel"] == "Windows PowerShell" and strings:
                for line in str(strings[-1]).splitlines():
                    line = line.strip()
                    if "=" in line:
                        k, v = line.split("=", 1)
                        if k and k.replace(" ", "").isalnum():
                            out[k.strip()] = v
        else:
            for k, v in data.items():
                if k in ("#attributes",):
                    continue
                if isinstance(v, (dict, list)):
                    flat = {}
                    flatten(k, v, flat)
                    for fk, fv in flat.items():
                        out[fk] = fv if not isinstance(fv, (dict, list)) else json.dumps(fv)
                elif v is not None:
                    out[k] = v
    ud = ev.get("UserData")
    if isinstance(ud, dict):
        flat = {}
        flatten("", ud, flat)
        for fk, fv in flat.items():
            out[fk.split(".")[-1]] = fv if not isinstance(fv, (dict, list)) else json.dumps(fv)
    return out

def main():
    outpath, files = sys.argv[1], sys.argv[2:]
    n = 0
    with open(outpath, "w", encoding="utf-8") as fh:
        for path in files:
            m = 0
            for rec in PyEvtxParser(path).records_json():
                fh.write(json.dumps(convert(rec), ensure_ascii=False) + "\n")
                m += 1
            print("%-45s %8d events" % (path.split("/")[-1], m))
            n += m
    print("total %d" % n)

if __name__ == "__main__":
    main()
