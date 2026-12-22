# How the baseline recording was made

The dataset `workstation-baseline` is the lab's own recording of one ordinary Windows 11 machine, a virtual machine named WS-BASELINE. It holds several days of idle running and Windows updating, and a scripted session of legitimate administration work. Nothing in it is an attack. It is the data on which a detection rule should stay quiet.

You do not run anything in this folder. You load the finished dataset like any other:

```
docker compose run --rm tools python tools/sode_load.py workstation-baseline
```

The files are here so that you can see how a recording like this is made, and check what was done to it.

## The files, in the order they were used

| File | Where it ran | What it does |
|---|---|---|
| `sysmon-baseline.xml` | in the virtual machine | the Sysmon configuration: which events Sysmon records |
| `Setup-Baseline.ps1` | in the virtual machine | logging settings: larger logs, process-creation auditing with command lines, PowerShell script-block and module logging |
| `Invoke-AdminDay.ps1` | in the virtual machine | one session of ordinary administration work (inventory, a temporary account, a scheduled task, a software install, a few scripts), with a list of what was done and when |
| `Export-Baseline.ps1` | in the virtual machine | copies the four event logs into `.evtx` files |
| `evtx2json.py` | on the instructor's computer | turns the `.evtx` files into one JSON event per line |
| `make_dataset.py` | on the instructor's computer | keeps the events that belong to the recording, and makes neutral the few values that would identify the computer it was made on |

## What is in the recording

- 179,623 events on one machine: Sysmon 149,696, Security 27,260, PowerShell/Operational 1,534, Windows PowerShell 1,133.
- From 8 December 2026 10:12 UTC to 18 December 2026 07:19 UTC, with one gap of about 24 hours in which the host laptop was switched off (see "A clock that ran late" below).

## What is not in the recording

A count of 0 on this dataset can mean "nothing happened" or "this was not recorded". These were not recorded:

- Security event 4697 (a service was installed): that audit setting was not switched on.
- The System log.
- Sysmon event 7 (image loaded): the configuration does not record it.
- The two PowerShell logs outside 10 December 07:12 to 09:41 UTC (see below).
- The rendered message text of each event: an `.evtx` export does not carry it.

## A clock that ran late

The host laptop was switched off for a day, and the virtual machine stood still with it, from 9 December 04:32:16 to 10 December 05:12:48 UTC. Windows then set its clock forward; the Security log records that as event 4616. Two after-effects are in the recording, and the dataset keeps them as they were recorded:

- For about five minutes after the machine resumed, its clock moved between the old time and the new one. Some records of those minutes are dated 9 December 04:32 to 04:37.
- Until the machine restarted at 10 December 09:30 UTC, Sysmon's network records (event 3) and DNS records (event 22) kept the old clock: they are dated 24 hours, 40 minutes and 32 seconds too early. Process, file and registry records of the same hours carry the right time.

In all, 1,797 records carry a time at which the machine was not running, and 1,400 of them are network and DNS records.

One example. On 10 December at 06:21:07 UTC `curl.exe` starts and downloads a script from GitHub. The DNS query and the network connection of that download are in the log right after it, dated 9 December 05:40:35. Sorted by time, the connection appears a day before the program that made it. Sorted by record number (`winlog.record_id`), they are next to each other.

Both administration sessions fall into those hours. When the time of a record and its place in the log disagree, the place in the log is the better witness.

## The exporter that damaged its own recording

The first export was made with a PowerShell script that read every event and wrote it out as JSON. PowerShell module logging was switched on in the machine, so the script's own work was logged: one new event in each of the two PowerShell logs for every event it read. Within nine minutes both logs had filled and started again from the front. The roughly 110,000 events left in each were all the exporter's own, and everything those two logs had recorded before, including the first administration session, was overwritten. The Sysmon and Security logs were not harmed.

The administration session was run a second time, and the export was repeated with `wevtutil`, which copies the log files and writes nothing into them. That is why the two PowerShell logs in the dataset begin on 10 December 07:12 UTC and hold the second session only, and why `Export-Baseline.ps1` looks the way it does.

It is worth remembering when you read any dataset: the tool that collects the data runs on the machine it observes.
