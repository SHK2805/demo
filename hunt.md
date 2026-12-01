
5. Microsoft Defender Advanced Hunting — KQL Queries
Action ACT-01: sc.exe Execution Against Illumio VEN Services (DeviceProcessEvents)
Why Required: Captures process creation for sc.exe and its command line targeting the VEN services.

Direct Evidence Fields: Timestamp, DeviceName, AccountDomain, AccountName, ProcessId, FileName, ProcessCommandLine.

Interpretation & Limitations: Positive hits establish command execution (DIRECT EVIDENCE — ACTION EXECUTED), not necessarily service termination or access denial return text unless captured in downstream logs; zero results do not prove non-execution if telemetry was delayed or dropped.

Code snippet
let startTime = datetime(2026-12-01T15:16:00Z);
let endTime = datetime(2026-12-01T16:16:00Z);
DeviceProcessEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1"
| where FileName =~ "sc.exe" or ProcessCommandLine has_any ("venVtapServerSvc", "venPlatformHandlerSvc", "venAgentMgrSvc", "venAgentMonitorSvc")
| project Timestamp, DeviceName, AccountDomain, AccountName, ProcessId, FileName, ProcessCommandLine, InitiatingProcessFileName
Action ACT-02: Service / System Events (DeviceEvents)
Why Required: Checks Defender-recorded endpoint events around the window for service or security control activity.

Direct Evidence Fields: Timestamp, DeviceName, ActionType, FileName, AdditionalFields.

Interpretation & Limitations: Schema varies by Defender event types; validate available ActionType values in your tenant before relying on specific action strings.

Code snippet
let startTime = datetime(2026-12-01T15:16:00Z);
let endTime = datetime(2026-12-01T16:16:00Z);
DeviceEvents
| where Timestamp between (startTime .. endTime)
| where DeviceName =~ "DEVICE1"
| where AdditionalFields has_any ("venVtapServerSvc", "venPlatformHandlerSvc", "venAgentMgrSvc", "venAgentMonitorSvc", "sc.exe")
| project Timestamp, DeviceName, ActionType, FileName, AdditionalFields
6. Microsoft Defender Device Timeline / Device Logs — Navigation and Evidence Collection
Navigate: Open Microsoft Defender portal → Assets / Devices → select DEVICE1 → open Timeline.

Filter Timeframe & Event Types: Set range around 2026-12-01 15:46 UTC (15:16–16:16 UTC) and filter for Process creation and Security / System events.

Inspect & Capture: Expand any sc.exe or VEN-related event around 15:46 UTC, verify DEVICE1, TEST_DOMAIN\TEST_USER, timestamp, and command line, and capture mde_timeline_device1_sc.png.

Deduplication Rule: Timeline and DeviceProcessEvents reflect the same underlying MDE telemetry—do not treat them as independent corroboration.

JIRA Comment (Timeline): EVD-01 — Inspect DEVICE1 timeline around 2026-12-01 15:46 UTC for sc.exe / VEN service events; attach mde_timeline_device1_sc.png.

7. Microsoft Defender Alerts and Incidents
Navigate: Defender portal → Incidents & alerts → Alerts.

Filter: Filter by device DEVICE1, user TEST_USER, and time around 2026-12-01 15:46 UTC.

Assess: Any alert is context/detection evidence unless underlying events directly prove the action or failure; absence of an alert does not prove the test did not occur.

Code snippet
let startTime = datetime(2026-12-01T15:16:00Z);
let endTime = datetime(2026-12-01T16:16:00Z);
AlertInfo
| where Timestamp between (startTime .. endTime)
| join kind=inner (AlertEvidence | where DeviceName =~ "DEVICE1" or AccountName =~ "TEST_USER") on AlertId
| project Timestamp, AlertId, Title, Severity, Status, DeviceName, Account
