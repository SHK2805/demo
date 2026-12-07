# **Illumio VEN threat hunting – Microsoft Defender Advanced Hunting (KQL)**

I recommend building this as a comprehensive, multi-table threat-hunting exercise rather than relying on a single query for `illumio-ven-ctl`.

The objective is to identify **every relevant execution of Illumio VEN commands, the user or process responsible, associated network activity, changes made to the endpoint, and any suspicious activity surrounding the test execution.**

Your attack evidence provides five investigation parameters:

| Parameter           | Purpose                                                  |
| ------------------- | -------------------------------------------------------- |
| Hostname            | Identify the endpoint where the tester executed commands |
| Username            | Identify the account responsible                         |
| IP address          | Correlate endpoint and network activity                  |
| Date and Time (UTC) | Establish the investigation window                       |
| Command             | Identify the exact command or command family             |

I would structure the hunt into these investigation areas:

1. Illumio VEN command execution.
2. Parent and child process activity.
3. All command-line activity associated with the test.
4. Illumio VEN service and process activity.
5. File creation, modification and deletion.
6. Registry and persistence changes (where applicable).
7. Network connections and communication.
8. Authentication and logon activity.
9. Security control and agent tampering indicators.
10. Post-execution activity and timeline correlation.

## **1. Investigation parameters**

Use the following common parameters in your queries. Replace the example values with the tester's evidence.

```
// ==========================================
// INVESTIGATION PARAMETERS
// ==========================================

let StartTime = datetime(2026-12-07 09:00:00);
let EndTime   = datetime(2026-12-07 12:00:00);

let TargetHost = "SERVER01";
let TargetUser = "tester";
let TargetIP   = "10.10.10.50";

// Include additional command names or arguments
let CommandIndicators = dynamic([
    "illumio-ven-ctl",
    "illumio"
]);
```

**Important:** Use UTC for `StartTime` and `EndTime`. The example window is illustrative, not an assumption about your test.

I recommend investigating at least 30–60 minutes before and after the test window, in addition to the exact execution window. This helps identify preparation and post-execution activity.

# **2. Threat-hunting KQL queries**

## **TH01 – Illumio VEN command execution**



Priority 1

DeviceProcessEvents



This is your primary query. It searches for the Illumio CLI executable, including executions where the command appears in the process command line.

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
    or AccountName =~ TargetUser
    or ProcessCommandLine contains TargetIP
| where FileName contains "illumio"
    or ProcessCommandLine contains "illumio"
    or FolderPath contains "illumio"
| project
    Timestamp,
    DeviceName,
    AccountName,
    AccountDomain,
    AccountUpn,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessId,
    ProcessCreationTime,
    ProcessIntegrityLevel,
    ProcessTokenElevation,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    InitiatingProcessId,
    InitiatingProcessCreationTime,
    SHA1,
    SHA256
| order by Timestamp asc
```

**What this identifies:**

- Execution of `illumio-ven-ctl`.
- Other Illumio-related executables.
- Full command-line arguments.
- User context.
- Parent process and process hierarchy.
- Process hashes.
- Elevated execution.

Note that this query uses OR conditions for the initial host/user/IP scope. It is designed to discover related executions, not just events matching all three attributes.

## **TH02 – Exact command and argument hunting**



Priority 1

DeviceProcessEvents



This query is particularly important because the tester's evidence contains the exact command.

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where AccountName =~ TargetUser
| where ProcessCommandLine contains "illumio-ven-ctl"
    or ProcessCommandLine contains "illumio"
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    FileName,
    FolderPath,
    ProcessId,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    ProcessIntegrityLevel,
    ProcessTokenElevation
| order by Timestamp asc
```

**What this identifies:**

- Exact command execution.
- Command arguments and options.
- Whether commands were executed individually or through scripts.
- Whether the execution originated from a shell, remote management tool or another process.

For completeness, compare the returned command line with the tester's supplied command character by character.

## **TH03 – Parent and child process investigation**



Priority 1

DeviceProcessEvents



Identify processes launched by the Illumio CLI and processes that launched it.

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where FileName contains "illumio"
    or InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    ProcessId,
    ProcessCreationTime,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessId,
    InitiatingProcessCreationTime,
    InitiatingProcessParentFileName,
    InitiatingProcessParentId
| order by Timestamp asc
```

**What this identifies:**

- Parent process that executed the VEN CLI.
- Child processes launched by the CLI.
- Shell processes.
- Scripts or utilities invoked during execution.
- Additional processes that may be relevant to the test.

## **TH04 – All command-line activity by the tester**



Priority 1

DeviceProcessEvents



This is an important supporting query. Do not limit your hunt to the Illumio executable. A tester might use standard operating system utilities to interact with the agent.

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where AccountName =~ TargetUser
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    ProcessId,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    ProcessIntegrityLevel,
    ProcessTokenElevation
| order by Timestamp asc
```

This provides the broader command execution timeline for the tester.

Review the results for processes associated with the supplied commands, including shell interpreters and administrative utilities.

## **TH05 – Illumio-related network activity**



Priority 1

DeviceNetworkEvents



Identify network connections initiated by Illumio processes.

```
DeviceNetworkEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
| project
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessId,
    LocalIP,
    LocalPort,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    Protocol,
    ActionType
| order by Timestamp asc
```

**What this identifies:**

- Connections initiated by Illumio processes.
- Remote IP addresses and ports.
- DNS names or remote URLs where available.
- Connection outcomes.
- Network activity around command execution.

## **TH06 – Network activity involving the supplied IP**

DeviceNetworkEvents

This is a separate investigation because the supplied IP might be the tester's source IP, an endpoint IP, or a remote destination.

```
DeviceNetworkEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where LocalIP == TargetIP
    or RemoteIP == TargetIP
    or InitiatingProcessRemoteSessionIP == TargetIP
| project
    Timestamp,
    DeviceName,
    ActionType,
    LocalIP,
    LocalPort,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    Protocol,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessRemoteSessionIP
| order by Timestamp asc
```

This helps establish whether the IP is associated with endpoint communication or a remote session.

## **TH07 – File creation, modification and deletion**

DeviceFileEvents

Identify file-system activity associated with Illumio processes.

```
DeviceFileEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or FolderPath contains "illumio"
    or FileName contains "illumio"
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    PreviousFileName,
    PreviousFolderPath,
    SHA1,
    SHA256,
    FileSize,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName
| order by Timestamp asc
```

Look for:

- Files created or modified.
- Configuration files changed.
- Log files created or updated.
- Files renamed or deleted.
- Changes initiated by the Illumio process.

## **TH08 – Registry activity**



DeviceRegistryEvents

Windows only



```
DeviceRegistryEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or RegistryKey contains "Illumio"
    or RegistryValueData contains "Illumio"
| project
    Timestamp,
    DeviceName,
    ActionType,
    RegistryKey,
    RegistryValueName,
    RegistryValueData,
    PreviousRegistryKey,
    PreviousRegistryValueName,
    PreviousRegistryValueData,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp asc
```

This helps identify Windows registry changes associated with the agent.

For Linux endpoints, this query is not applicable.

## **TH09 – Illumio-related system and security events**

DeviceEvents

```
DeviceEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or AdditionalFields contains "illumio"
| project
    Timestamp,
    DeviceName,
    ActionType,
    AccountName,
    FileName,
    FolderPath,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    AdditionalFields
| order by Timestamp asc
```

This is a supplementary hunt for security and device events associated with the agent.

Pay attention to event types relating to security controls, process behaviour and endpoint protection.

## **TH10 – User logon and authentication activity**

DeviceLogonEvents

```
DeviceLogonEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where AccountName =~ TargetUser
| project
    Timestamp,
    DeviceName,
    ActionType,
    AccountDomain,
    AccountName,
    AccountSid,
    LogonType,
    RemoteIP,
    RemoteDeviceName,
    IsLocalAdmin,
    Protocol
| order by Timestamp asc
```

This helps establish:

- Whether the tester used an interactive or remote session.
- Authentication activity.
- Remote source IP.
- Whether the account had local administrator privileges.

## **TH11 – Image and library loading**

DeviceImageLoadEvents

```
DeviceImageLoadEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where InitiatingProcessFileName contains "illumio"
    or InitiatingProcessCommandLine contains "illumio"
    or FileName contains "illumio"
    or FolderPath contains "illumio"
| project
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    FileName,
    FolderPath,
    SHA1,
    SHA256
| order by Timestamp asc
```

This can help identify libraries or modules loaded by an Illumio process, where telemetry is available.

## **TH12 – Detect Illumio service and agent process activity**



Important

DeviceProcessEvents



The agent may be involved in service-management operations rather than direct CLI execution. Search for Illumio-related service and daemon processes.

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where FileName contains "illumio"
    or ProcessCommandLine contains "illumio"
    or InitiatingProcessFileName contains "illumio"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessId,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName,
    SHA1,
    SHA256
| order by Timestamp asc
```

This is deliberately broader than searching only for `illumio-ven-ctl`. It can identify other VEN components involved in the test.

## **TH13 – Identify security control and agent tampering indicators**



Important

DeviceProcessEvents



Look for commands that could indicate service management, process termination or changes to endpoint security components.

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where AccountName =~ TargetUser
| where
    ProcessCommandLine contains "illumio"
    or ProcessCommandLine contains "systemctl"
    or ProcessCommandLine contains "service"
    or ProcessCommandLine contains "sc.exe"
    or ProcessCommandLine contains "taskkill"
    or ProcessCommandLine contains "kill"
    or ProcessCommandLine contains "pkill"
    or ProcessCommandLine contains "chmod"
    or ProcessCommandLine contains "chown"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    ProcessId,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName
| order by Timestamp asc
```

This is a discovery query, not proof of tampering. Review the actual arguments and correlate them with the tester's commands.

## **TH14 – Identify suspicious shell and scripting activity**

DeviceProcessEvents

Look for shell or scripting processes executed by the tester around the test window.

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where DeviceName contains TargetHost
| where AccountName =~ TargetUser
| where FileName in~ (
    "bash",
    "sh",
    "zsh",
    "dash",
    "python",
    "python3",
    "perl",
    "ruby",
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe"
)
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    ProcessId,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName
| order by Timestamp asc
```

This is particularly useful if the tester uses scripts or wrappers to invoke the Illumio CLI.

## **TH15 – Complete endpoint activity timeline**



Priority 1

Multi-table correlation



This is the final correlation query. It follows Microsoft's approach to investigating related endpoint activity across multiple Advanced Hunting tables.

```
search in (
    DeviceProcessEvents,
    DeviceNetworkEvents,
    DeviceFileEvents,
    DeviceRegistryEvents,
    DeviceLogonEvents,
    DeviceEvents,
    DeviceImageLoadEvents
)
Timestamp between (StartTime .. EndTime)
and DeviceName contains TargetHost
| sort by Timestamp asc
```

Use this to investigate the full sequence of events surrounding the test.

It is particularly useful for identifying events that would not be returned by an Illumio-only process search.

Microsoft documents this multi-table investigation approach in its [Go Hunt guidance](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-go-hunt?utm_source=chatgpt.com).&#x20;

[image](https://www.google.com/s2/favicons?domain=https://learn.microsoft.com\&sz=32)

Microsoft Learn



# **3. Additional coverage: hunt by IP address and username**

One important point: your five attack details should not all be treated as mandatory filters in every query.

For example, the tester's IP might not appear in `DeviceProcessEvents`. The process execution may be recorded against the endpoint, while the remote IP is recorded in network or logon telemetry.

I recommend two additional independent searches.

### **TH16 – Search all network activity involving the tester's IP**

```
DeviceNetworkEvents
| where Timestamp between (StartTime .. EndTime)
| where LocalIP == TargetIP
    or RemoteIP == TargetIP
    or InitiatingProcessRemoteSessionIP == TargetIP
| project
    Timestamp,
    DeviceName,
    ActionType,
    LocalIP,
    LocalPort,
    RemoteIP,
    RemotePort,
    RemoteUrl,
    Protocol,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp asc
```

### **TH17 – Search all process activity involving the tester's username**

```
DeviceProcessEvents
| where Timestamp between (StartTime .. EndTime)
| where AccountName =~ TargetUser
| project
    Timestamp,
    DeviceName,
    AccountDomain,
    AccountName,
    AccountUpn,
    FileName,
    ProcessCommandLine,
    ProcessId,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessParentFileName
| order by Timestamp asc
```

These searches help find activity even when the hostname or Illumio executable is not present in the event.

# **4. Recommended investigation coverage matrix**

This is how I would organise the evidence collection in your threat-hunting report.

| Investigation            | Query      | Primary table         | Priority |
| ------------------------ | ---------- | --------------------- | -------- |
| VEN CLI execution        | TH01, TH02 | DeviceProcessEvents   | Critical |
| Parent/child processes   | TH03       | DeviceProcessEvents   | Critical |
| Tester command activity  | TH04       | DeviceProcessEvents   | Critical |
| VEN network connections  | TH05       | DeviceNetworkEvents   | Critical |
| Tester IP activity       | TH06, TH16 | DeviceNetworkEvents   | Critical |
| File modifications       | TH07       | DeviceFileEvents      | High     |
| Registry changes         | TH08       | DeviceRegistryEvents  | High     |
| Endpoint security events | TH09       | DeviceEvents          | High     |
| User authentication      | TH10       | DeviceLogonEvents     | High     |
| Library loading          | TH11       | DeviceImageLoadEvents | Medium   |
| Agent/service activity   | TH12       | DeviceProcessEvents   | High     |
| Potential tampering      | TH13       | DeviceProcessEvents   | High     |
| Shell/script activity    | TH14       | DeviceProcessEvents   | High     |
| Full event timeline      | TH15       | Multiple tables       | Critical |
| Username activity        | TH17       | DeviceProcessEvents   | High     |

## **5. Important considerations to avoid missing evidence**

There are several things I would specifically account for.

**1. Do not hunt exclusively for&#x20;**`illumio-ven-ctl`**.**

The CLI may invoke other processes, utilities or scripts. Searching only for the CLI executable could miss relevant activity.

**2. Do not assume every command creates a network event.**

A command might only query local agent state or configuration. Absence of network activity does not mean the command was not executed.

**3. Account for operating system differences.**

If the VEN is running on Linux:

- Prioritise process, network and file telemetry.
- Registry hunting is not applicable.
- Check whether the relevant Linux endpoint telemetry is available in Defender.
- Account for differences in executable names, shell processes and service management.

**4. Account for process ID reuse.**

Do not correlate events using PID alone. Use device identity, process ID and process creation time together. Microsoft specifically recommends this approach.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://learn.microsoft.com\&sz=32)

Microsoft Learn



**5. Check available event coverage.**

A query returning zero results is not proof that an activity did not occur. Defender table availability, sensor coverage, retention and event collection all affect results. Check the Advanced Hunting schema and actual ActionType values in your tenant.&#x20;

[image](https://www.google.com/s2/favicons?domain=https://learn.microsoft.com\&sz=32)

Microsoft Learn+3



# **6. My recommendation for your actual threat hunt**

I would use the following execution order:

1. **Establish the endpoint and tester identity**

   Run TH10 and TH17. Confirm the account, device and remote session context.
2. **Identify all Illumio commands**

   Run TH01 and TH02. Compare the process command lines against the tester's supplied commands.
3. **Establish process relationships**

   Run TH03, TH04 and TH14. Identify parent processes, child processes and related shell activity.
4. **Investigate agent changes**

   Run TH07, TH08, TH09, TH11, TH12 and TH13.
5. **Investigate network communication**

   Run TH05, TH06 and TH16.
6. **Build the final timeline**

   Run TH15 and correlate the findings against the tester's exact UTC timestamps and commands.

## **7. One important thing I need to make this genuinely comprehensive**

The biggest missing piece is the actual list of commands your tester will execute.

`illumio-ven-ctl` is the starting indicator, but I don't want to give you a generic query pack that misses commands because they invoke other binaries, use different arguments or interact with other VEN components.

**Can you share the actual commands the tester will execute, or the test procedure containing those commands?**

Also, are the target endpoints Linux, Windows, or both?

With those details, I can build a second, command-by-command hunting pack that includes:

- Every exact command and its argument variations.
- Related operating system processes and utilities.
- Expected process, file, network and system telemetry.
- Additional KQL for indirect activity that would not contain `illumio-ven-ctl`.
- A clear mapping between each test command, the evidence to collect and the relevant Defender table.

That is the level of coverage I would aim for before declaring the threat hunt complete.
