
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
// 
