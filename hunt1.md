// Targeted Hunt (Specific to This Test Event)
let TargetTime = datetime(2026-02-12T17:34:00Z); // Change to 2026-12-02T17:34:00Z if DD/MM/YYYY
let Lookback = 15m;
union isfuzzy=true
(
    DeviceNetworkEvents
    | where Timestamp between ((TargetTime - Lookback) .. (TargetTime + Lookback))
    | where DeviceName has "DEVICE1"
    | where RemoteIP == "2.2.2.2" or RemotePort == 23
    | project Timestamp, Table="DeviceNetworkEvents", DeviceName, ActionType, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, LocalIP, RemoteIP, RemotePort
),
(
    DeviceEvents
    | where Timestamp between ((TargetTime - Lookback) .. (TargetTime + Lookback))
    | where DeviceName has "DEVICE1"
    | where ActionType has_any ("Firewall", "PowerShell", "Network")
    | where RemoteIP == "2.2.2.2" or RemotePort == 23 or AdditionalFields has_any ("Test-NetConnection", "2.2.2.2", "23")
    | project Timestamp, Table="DeviceEvents", DeviceName, ActionType, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, LocalIP, RemoteIP, RemotePort, AdditionalFields
),
(
    DeviceProcessEvents
    | where Timestamp between ((TargetTime - Lookback) .. (TargetTime + Lookback))
    | where DeviceName has "DEVICE1"
    | where AccountName has "TEST_USER" or ProcessCommandLine has_any ("Test-NetConnection", "tnc", "2.2.2.2")
    | project Timestamp, Table="DeviceProcessEvents", DeviceName, ActionType, AccountName, FileName, ProcessCommandLine
)
| sort by Timestamp asc


// Failed / Blocked Outbound Connections from PowerShell
DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe")
| where ActionType in ("ConnectionFailed", "ConnectionAttempt")
| where RemotePort in (21, 22, 23, 135, 139, 445, 3389, 5985, 5986)
| summarize 
    AttemptCount = count(),
    TargetIPs = make_set(RemoteIP, 20),
    TargetPorts = make_set(RemotePort, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName, InitiatingProcessAccountName, InitiatingProcessCommandLine
| sort by AttemptCount desc
