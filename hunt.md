
// Execution Against Illumio VEN Services
```code
let startTime = datetime(2026-12-01T15:16:00Z);
let endTime = datetime(2026-12-01T16:16:00Z);
DeviceProcessEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1"
| where FileName =~ "sc.exe" or ProcessCommandLine has_any ("venVtapServerSvc", "venPlatformHandlerSvc", "venAgentMgrSvc", "venAgentMonitorSvc")
| project Timestamp, DeviceName, AccountDomain, AccountName, ProcessId, FileName, ProcessCommandLine, InitiatingProcessFileName
```

// Service / System Events
```code
let startTime = datetime(2026-12-01T15:16:00Z);
let endTime = datetime(2026-12-01T16:16:00Z);
DeviceEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1"
| where AdditionalFields has_any ("venVtapServerSvc", "venPlatformHandlerSvc", "venAgentMgrSvc", "venAgentMonitorSvc", "sc.exe")
| project Timestamp, DeviceName, ActionType, FileName, AdditionalFields
```


Microsoft Defender Device Timeline / Device Logs — Navigation and Evidence Collection
Navigate: Open Microsoft Defender portal → Assets / Devices → select DEVICE1 → open Timeline.

Filter Timeframe & Event Types: Set range around 2026-12-01 15:46 UTC (15:16–16:16 UTC) and filter for Process creation and Security / System events.

Inspect & Capture: Expand any sc.exe or VEN-related event around 15:46 UTC, verify DEVICE1, TEST_DOMAIN\TEST_USER, timestamp, and command line, and capture mde_timeline_device1_sc.png.

Deduplication Rule: Timeline and DeviceProcessEvents reflect the same underlying MDE telemetry—do not treat them as independent corroboration.


// Microsoft Defender Alerts and Incidents
```code
let startTime = datetime(2026-12-01T15:16:00Z);
let endTime = datetime(2026-12-01T16:16:00Z);
AlertInfo
| where Timestamp between (startTime .. endTime)
| join kind=inner (AlertEvidence | where DeviceName =~ "DEVICE1" or AccountName =~ "TEST_USER") on AlertId
| project Timestamp, AlertId, Title, Severity, Status, DeviceName, AccountName, EvidenceRole
```

// Splunk

```code
index=dummy_win_idx earliest=1764603360 latest=1764606960 "DEVICE1" ("sc.exe" OR "venVtapServerSvc" OR "venPlatformHandlerSvc" OR "venAgentMgrSvc" OR "venAgentMonitorSvc")
| table _time, host, sourcetype, _raw
```

Splunk Notables — Investigation and Evidence Collection
Navigate: Open Splunk Enterprise Security → Incident Review (Notables).

Search: Filter for DEVICE1, TEST_USER, and 2026-12-01 15:16:00 to 16:16:00 UTC.

Inspect & Classify: Record Notable title, severity, timestamp, rule logic, and raw supporting events; capture splunk_notable_device1.png. A Notable alone does not prove attack success or failure; lack of a Notable does not prove non-occurrence.


