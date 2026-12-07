### **1. Illumio suspend command execution**

```
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where FileName =~ "illumio-ven-ctl.exe"
| where ProcessCommandLine contains "suspend"
| project Timestamp, DeviceName, AccountDomain, AccountName, AccountUpn, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessCreationTime, ProcessIntegrityLevel, ProcessTokenElevation, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName, InitiatingProcessId, SHA1, SHA256
| order by Timestamp asc
```

### **2. Illumio-related process activity**

```
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where FileName contains "illumio"
    or ProcessCommandLine contains "illumio"
    or InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName, InitiatingProcessId, SHA1, SHA256
| order by Timestamp asc
```

### **3. Child processes launched by Illumio**

```
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where InitiatingProcessFileName =~ "illumio-ven-ctl.exe"
    or InitiatingProcessCommandLine contains "illumio-ven-ctl.exe"
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, InitiatingProcessCreationTime, InitiatingProcessParentFileName
| order by Timestamp asc
```

### **4. Parent process that executed Illumio suspend**

```
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where FileName =~ "illumio-ven-ctl.exe"
| where ProcessCommandLine contains "suspend"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, ProcessId, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName, InitiatingProcessId, InitiatingProcessCreationTime
| order by Timestamp asc
```

### **5. Network activity initiated by Illumio**

```
DeviceNetworkEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
| project Timestamp, DeviceName, ActionType, LocalIP, LocalPort, RemoteIP, RemotePort, RemoteUrl, Protocol, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
| order by Timestamp asc
```

### **6. File activity associated with Illumio**

```
DeviceFileEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or FolderPath contains "illumio"
    or FileName contains "illumio"
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, PreviousFileName, PreviousFolderPath, SHA1, SHA256, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
| order by Timestamp asc
```

### **7. Registry activity associated with Illumio**

```
DeviceRegistryEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or RegistryKey contains "Illumio"
    or RegistryValueData contains "Illumio"
| project Timestamp, DeviceName, ActionType, RegistryKey, RegistryValueName, RegistryValueData, PreviousRegistryKey, PreviousRegistryValueName, PreviousRegistryValueData, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId
| order by Timestamp asc
```

### **8. Endpoint security events associated with Illumio**

```
DeviceEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or AdditionalFields contains "illumio"
| project Timestamp, DeviceName, ActionType, AccountName, FileName, FolderPath, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessId, AdditionalFields
| order by Timestamp asc
```

### **9. User logon activity**

```
DeviceLogonEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| project Timestamp, DeviceName, ActionType, AccountDomain, AccountName, AccountSid, LogonType, RemoteIP, RemoteDeviceName, IsLocalAdmin, Protocol
| order by Timestamp asc
```

### **10. All process executions around the test**

```
DeviceProcessEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| project Timestamp, DeviceName, AccountDomain, AccountName, FileName, FolderPath, ProcessCommandLine, ProcessId, ProcessCreationTime, InitiatingProcessFileName, InitiatingProcessCommandLine, InitiatingProcessParentFileName, InitiatingProcessId
| order by Timestamp asc
```

### **11. Illumio image and library loading**

```
DeviceImageLoadEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or FileName contains "illumio"
    or FolderPath contains "illumio"
| project Timestamp, DeviceName, InitiatingProcessAccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, FolderPath, SHA1, SHA256
| order by Timestamp asc
```

### **12. All Illumio activity – consolidated process, network, file and registry events**

```
union withsource=EventTable
    DeviceProcessEvents,
    DeviceNetworkEvents,
    DeviceFileEvents,
    DeviceRegistryEvents,
    DeviceEvents,
    DeviceImageLoadEvents
| where Timestamp between (datetime(2026-12-01 15:54:00) .. datetime(2026-12-01 16:54:00))
| where tostring(pack_all()) contains "illumio"
| project Timestamp, EventTable, DeviceName, ActionType, ReportId, AdditionalFields=tostring(column_ifexists("AdditionalFields", ""))
| order by Timestamp asc
```
