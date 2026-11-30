Because this iOS device has **no Defender for Mobile Endpoint agent** installed and sends no mobile OS logs to the SIEM, Defender XDR **Advanced Hunting** (KQL) will not contain endpoint-level tables (`DeviceEvents`, `DeviceProcessEvents`, `DeviceNetworkEvents`) or iOS backup-restore telemetry. Instead, pivot on **user identity (`A12345` / `CLIENT\A12345`)**, **source IP (`192.168.1.174`)**, and the test window around **`04/11/2026 09:48 AM UTC`** across identity and cloud sign-in tables.

> **Jira Logging Reminder:** If these Defender queries return no rows or show only identity/cloud sign-in events without direct installation attempts, exploits, or iOS backup-restore execution, note that explicitly in Jira and do not attach irrelevant logs.

---

### KQL Queries for Microsoft Defender XDR Advanced Hunting

#### 1. Check Entra ID Sign-In Events for User, IP, and Device Registration Context

Query `EntraIdSignInEvents` around `04/11/2026 09:48 AM UTC` to see if any interactive or non-interactive sign-in, failed passkey/MFA prompt, or managed/registered device record appears for `A12345` or `192.168.1.174`:

```kql
let startTime = datetime(2026-11-04T09:15:00Z);
let endTime = datetime(2026-11-04T10:15:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "192.168.1.174" or AccountUpn contains "A12345" or AccountDisplayName contains "A12345" or AlternateSignInName contains "A12345"
| project Timestamp, AccountUpn, AlternateSignInName, IPAddress, Application, OSPlatform, DeviceName, DeviceTrustType, IsManaged, IsCompliant, ErrorCode, ResultType, AuthenticationRequirement
| order by Timestamp asc

```

*(Note: `EntraIdSignInEvents` requires Entra ID P2 licensing in Defender XDR. If the test was strictly a local iOS backup-restore observation without a cloud token request, this query may return 0 rows.)*

#### 2. Look Up Registered iOS Devices Associated with the User in Historical Sign-Ins

Because `Device Name` was listed as `NA` in the report—even though the corporate iPhone is registered—search a wider 14-day window in `EntraIdSignInEvents` for any iOS device signed into by `A12345` to confirm the device's registered name and trust state:

```kql
let startTime = datetime(2026-10-21T00:00:00Z);
let endTime = datetime(2026-11-05T00:00:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where AccountUpn contains "A12345" or AlternateSignInName contains "A12345"
| where OSPlatform has "iOS"
| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), SignInCount = count(), IPs = make_set(IPAddress, 10) by DeviceName, DeviceTrustType, IsManaged, IsCompliant, OSPlatform
| order by LastSeen desc

```

#### 3. Check Cloud App Activity (`CloudAppEvents`) for Any Correlated Cloud Session

If Defender for Cloud Apps is connected, check `CloudAppEvents` for any session or failure involving `A12345` or `192.168.1.174` around `09:48 AM UTC`:

```kql
let startTime = datetime(2026-11-04T09:15:00Z);
let endTime = datetime(2026-11-04T10:15:00Z);
CloudAppEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "192.168.1.174" or AccountId contains "A12345" or AccountDisplayName contains "A12345"
| project Timestamp, ActionType, Application, AccountId, IPAddress, DeviceType, OSPlatform, UserAgent
| order by Timestamp asc

```

#### 4. Check `IdentityLogonEvents` for Any Directory or Service Logon Activity

Check `IdentityLogonEvents` for any correlated logon or failure events involving `A12345` or `192.168.1.174` during the test window:

```kql
let startTime = datetime(2026-11-04T09:15:00Z);
let endTime = datetime(2026-11-04T10:15:00Z);
IdentityLogonEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "192.168.1.174" or AccountName contains "A12345" or AccountUpn contains "A12345"
| project Timestamp, ActionType, LogonType, Protocol, AccountName, AccountDomain, IPAddress, DeviceName, FailureReason
| order by Timestamp asc

```

---

### How to Run & Verify in Defender

1. Open the **Microsoft Defender portal** (`security.microsoft.com`) and go to **Hunting > Advanced hunting**.
2. Paste each query above (note Defender Advanced Hunting retains data for up to 30 days by default, so ensure your query date falls within your tenant's retention window) and click **Run query**.
3. **Verification:** Confirm whether any rows match `04/11/2026 09:48 AM UTC`, `192.168.1.174`, or `A12345`. If no rows return—or if only unrelated cloud/AD events appear without iOS backup-restore, installation, or exploit telemetry—document that in Jira and omit unrelated logs.
