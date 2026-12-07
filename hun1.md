# Threat Hunt: Illumio Process Memory Dump (`venAgentMgr.DMP`)

## Hunt Overview

| Field | Value |
| :--- | :--- |
| **Target File** | `venAgentMgr.DMP` (Illumio VEN Agent Manager memory dump) |
| **Target Hostname** | `DEVICE1` |
| **User Context** | `USER1` |
| **Source / Destination IP** | `1.1.1.1` |
| **Event Timestamp (UTC)** | `2026-12-02 16:53 UTC` |
| **Hunt Window** | `2026-12-02T16:23:00Z` – `2026-12-02T17:23:00Z` (±30 minutes) |
| **Platform** | Microsoft Defender XDR / Microsoft Sentinel |

---

## Hypothesis

An operator or adversary dumped the memory of the Illumio VEN Agent Manager process (`venAgentMgr.exe`) to `venAgentMgr.DMP` on `DEVICE1` under user context `USER1` around `2026-12-02 16:53 UTC`, potentially to extract configuration data, agent keys, or sensitive process memory, and may have staged or exfiltrated the file via `1.1.1.1`.

---

## KQL Hunting Queries

### 1. File Creation and Writes (`DeviceFileEvents`)

Detects the creation or modification of `venAgentMgr.DMP` (or other `.dmp` files in common staging directories) on `DEVICE1`, capturing file hashes and the initiating process tree.

```kql
let startTime = datetime(2026-12-02T16:23:00Z);
let endTime   = datetime(2026-12-02T17:23:00Z);
DeviceFileEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1"
| where FileName =~ "venAgentMgr.DMP"
   or (FileName endswith ".dmp" and (FolderPath has_any ("temp", "tmp", "public", "users\\user1", "programdata") or InitiatingProcessCommandLine has "venAgentMgr"))
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, FileSize,
          InitiatingProcessAccountName, InitiatingProcessFolderPath, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessParentFileName
| sort by Timestamp asc
```

### 2. Process Execution and Dump Utilities (`DeviceProcessEvents`)

Identifies processes executed by `USER1` or on `DEVICE1` referencing `venAgentMgr`, `.dmp`, or common memory-dumping binaries and APIs (`procdump`, `comsvcs.dll` `MiniDump`, `Out-Minidump`, `Createdump`).

```kql
let startTime = datetime(2026-12-02T16:23:00Z);
let endTime   = datetime(2026-12-02T17:23:00Z);
DeviceProcessEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1" or AccountName =~ "USER1"
| where ProcessCommandLine has_any ("venAgentMgr", ".dmp", "MiniDump", "procdump", "comsvcs", "Out-Minidump", "Createdump")
   or InitiatingProcessCommandLine has_any ("venAgentMgr", ".dmp", "MiniDump", "procdump")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine,
          ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
| sort by Timestamp asc
```

### 3. Process Access and Memory Telemetry (`DeviceEvents`)

Surfaces EDR telemetry related to process tampering, memory read operations, or dump-related actions involving `venAgentMgr`.

```kql
let startTime = datetime(2026-12-02T16:23:00Z);
let endTime   = datetime(2026-12-02T17:23:00Z);
DeviceEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1"
| where ActionType has_any ("Dump", "Process", "Memory", "Tamper")
   or AdditionalFields has_any ("venAgentMgr", "venAgentMgr.DMP", "MiniDump")
| project Timestamp, DeviceName, ActionType, FileName, InitiatingProcessAccountName,
          InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields
| sort by Timestamp asc
```

### 4. Network and Exfiltration Correlation (`DeviceNetworkEvents`)

Correlates network connections involving `DEVICE1` or `1.1.1.1` around the dump timestamp to identify potential exfiltration or remote transfer of the `.dmp` file.

```kql
let startTime = datetime(2026-12-02T16:23:00Z);
let endTime   = datetime(2026-12-02T17:23:00Z);
DeviceNetworkEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1" or RemoteIP == "1.1.1.1" or LocalIP == "1.1.1.1"
| project Timestamp, DeviceName, ActionType, LocalIP, LocalPort, RemoteIP, RemotePort,
          RemoteUrl, Protocol, InitiatingProcessAccountName, InitiatingProcessFileName,
          InitiatingProcessCommandLine
| sort by Timestamp asc
```

### 5. Broad Multi-Table Sweep (`union`)

Performs a tightened 6-minute sweep (`16:50` – `16:56 UTC`) across all core Defender tables in case the file was renamed or referenced inside nested fields.

```kql
let startTime = datetime(2026-12-02T16:50:00Z);
let endTime   = datetime(2026-12-02T16:56:00Z);
union DeviceFileEvents, DeviceProcessEvents, DeviceEvents, DeviceNetworkEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1"
| where tostring(pack_all()) has_any ("venAgentMgr", "USER1", "1.1.1.1", ".dmp", "dump")
| project Timestamp, Type, DeviceName, ActionType, FileName, FolderPath,
          ProcessCommandLine, RemoteIP, RemotePort, AdditionalFields
| sort by Timestamp asc
```

---

## Analyst Notes

* **Schema Adaptation:** If running in a Microsoft Sentinel workspace without Defender XDR tables, replace `DeviceName` with `Computer` and pivot to `SecurityEvent` (Event ID `4688`) or `Event` (Sysmon Event IDs `1`, `10`, and `11`).
* **Case-Insensitive Matching:** Queries use `=~`, `has`, and `has_any` to ensure case variations (`venAgentMgr.dmp`, `VENAGENTMGR.DMP`, `venAgentMgr.DMP`) are captured.
