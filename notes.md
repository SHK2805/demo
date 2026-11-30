
### Why Pre-Installed Apps Are Not Deleted During Android BYOD Work Profile Enrolment

On Android Enterprise **personally owned work profile** (BYOD) enrolments, Microsoft Intune creates a separate, isolated work profile container rather than wiping or taking over the personal side of the device. Apps pre-installed by the manufacturer or installed personally by the user remain in the personal profile outside Intune's management boundary, so Intune does not delete them.

---

### HUNTING HYPOTHESIS & RISK

**Hypothesis:** Repeated failed or expired passkey authentication attempts against `CLIENT\A12345` from `82.34.244.83` (`Pixel_8A`) on `26/10/2026 11:39 UTC` will appear in Microsoft Entra sign-in telemetry without triggering a full account lockout, despite the configured password lockout threshold of 5.

**Key Risks:**

* **Denial of Service / Lockout Fatigue:** Even where passkey failures do not increment password Smart Lockout counters in the expected way, repeated authentication prompts or session disruptions can degrade user productivity or mask parallel credential/MFA abuse.
* **Bypassed or Misaligned Threshold Assumptions:** Administrators may assume a password lockout threshold of 5 enforces a hard ceiling across all authentication flows, whereas Entra Smart Lockout tracks password failure signals and location/anomaly heuristics rather than acting as a uniform counter across every authentication path.
* **Telemetry Blind Spots:** Because BYOD devices lack Mobile Threat Defense / Defender for Endpoint on mobile and do not ship mobile OS device logs to the SIEM, endpoint-side UI/passkey prompt state is unavailable—meaning investigators must rely on Entra sign-in/audit telemetry, Intune profile state, and network/perimeter logs in Splunk and Defender.

> **Jira Logging Rule:** Whenever you inspect logs in Entra, Intune, Splunk, or Defender that do not directly show installation attempts, exploits, or endpoint-side passkey prompt mechanics (due to no mobile device logs or MTD telemetry), record that explicitly as a comment in the Jira ticket and avoid attaching irrelevant logs.

---

### WHERE TO LOOK (CONSOLE NAVIGATIONAL GUIDE)

* **Microsoft Entra Admin Center:**
* **Sign-in logs:** Navigate to **Entra ID > Monitoring & health > Sign-in logs**. Filter by User (`CLIENT\A12345`), IP address (`82.34.244.83`), and Date/Time around `26/10/2026 11:39 UTC` to inspect authentication methods, FIDO2/passkey sign-in outcomes, and error/interruption codes.
* **Audit logs:** Navigate to **Entra ID > Monitoring & health > Audit logs** to check for any concurrent policy updates, credential changes, or account state changes around the incident window.
* **Password protection / Smart Lockout settings:** Navigate to **Entra ID > Protection > Authentication methods > Password protection** to verify the configured lockout threshold and duration. *(Note: If Entra sign-in/audit logs do not show installation attempts or local device exploit artifacts, note this in Jira.)*


* **Microsoft Intune Admin Center:**
* Navigate to **Devices > All devices** (or **Android > Android devices**) and locate `Pixel_8A` to verify work profile enrollment status, last check-in time, and compliance state. *(Note: Intune work-profile management does not expose full personal-side app inventories or mobile OS exploit logs; document this limitation in Jira if checked.)*


* **Splunk & Microsoft Defender:**
* Check **Splunk** for corporate network/proxy/VPN or authentication logs matching source IP `82.34.244.83` and user `CLIENT\A12345` around `26/10/2026 11:39 UTC`.
* Check **Microsoft Defender** portals for any correlated identity or network alerts involving `82.34.244.83` or `CLIENT\A12345`. *(Note: Because mobile device logs and MTD are absent, neither Splunk nor Defender will show on-device passkey UI/installation/exploit activity; add a Jira comment noting this.)*



---

### WHERE TO LOOK FOR PROFILE

In the **Microsoft Intune admin center**, review how the Android work profile and authentication/device policies are configured:

1. Go to **Devices > Android > Configuration profiles** (and **Devices > Android > Compliance policies**) to inspect active Android Enterprise work profile restrictions applied to `Pixel_8A`.
2. Go to **Devices > Enrollment > Enrollment restrictions** to confirm Android BYOD / work profile enrollment settings.
3. Go to **Entra ID > Protection > Authentication methods** to inspect FIDO2 / Passkey policy settings and Conditional Access policies targeting mobile platforms or `CLIENT\A12345`.

*(If profile restrictions do not directly explain passkey request rate-limiting or show any device-side exploit/installation behavior, note that in Jira.)*

---

### KIBANA / ELASTICSEARCH HUNTING SEARCHES

If your investigation uses Kibana / Elasticsearch for correlated authentication or network telemetry, start with broad field filters scoped to the actor, IP, and timestamp window:

* **Filter by source IP and time window:** Query for `82.34.244.83` across authentication/network indices around `2026-10-26T11:39:00Z` to see request frequency and status outcomes.
* **Filter by user identity:** Search for `A12345` or `CLIENT\A12345` across sign-in or access events to count attempts, successes (`Pass`), and failures or interruptions over short intervals.
* **Check for bursts without lockout markers:** Look for clusters of authentication events in a narrow time window without corresponding account-locked status indicators.

*(If Elasticsearch/Kibana indices contain only network/auth metadata and no mobile device logs, installation events, or exploit traces, record that in Jira.)*

---

### STEP-BY-STEP INVESTIGATION CHECKLIST

* [ ] **Confirm scope and timestamps:** Verify `CLIENT\A12345`, `Pixel_8A`, IP `82.34.244.83`, and `26/10/2026 11:39 UTC` (`Pass` outcome) in the report.
* [ ] **Pull Entra sign-in logs:** Filter by `CLIENT\A12345` and `82.34.244.83` around `11:39 UTC` to count total attempts and inspect passkey/FIDO2 and error details.
* [ ] **Check Entra audit & Smart Lockout config:** Confirm whether the account was locked, whether Smart Lockout threshold (`5` vs. Entra defaults/behavior) applies to the observed flow, and whether any admin/user changes occurred nearby.
* [ ] **Verify `Pixel_8A` in Intune:** Confirm work profile status and relevant configuration/compliance/authentication profiles without pulling unrelated logs.
* [ ] **Correlate Splunk and Defender:** Search `82.34.244.83` and `CLIENT\A12345` for network or identity correlation around `11:39 UTC`.
* [ ] **Document blind spots in Jira:** Add clear Jira comments wherever checked logs (Entra, Intune, Splunk, Defender) do not show installation attempts, exploits, or mobile device telemetry, and omit irrelevant logs.

---

### SPLUNK HUNTING QUERIES

Use these starter Splunk SPL patterns (adjust `index` and field names to match your environment's CIM/ingestion schema) to check attempt volume and correlation around `26/10/2026 11:39 UTC`:

```spl
index=* ("82.34.244.83" OR "A12345" OR "CLIENT\\A12345") earliest="10/26/2026:11:00:00" latest="10/26/2026:12:30:00"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(sourcetype) as sourcetypes by src_ip user action status

```

To check rapid retry bursts from `82.34.244.83` in 1-minute buckets:

```spl
index=* "82.34.244.83" earliest="10/26/2026:11:30:00" latest="10/26/2026:11:50:00"
| bin _time span=1m
| stats count by _time sourcetype user action status
| where count >= 5

```

*(Remember: if these Splunk results only show network or sign-in events and do not show installation attempts, exploits, or mobile device logs, note that in Jira and do not attach irrelevant logs.)*

---

### Clarifications Needed to Refine This Investigation

1. **Passkey Type & Flow:** Was this a **device-bound passkey** (such as in Microsoft Authenticator on the Android work profile) or a **passkey stored in another authenticator/password manager**, and what exact sign-in error codes or prompt states were observed during the 7+ attempts?
2. **Lockout Scope & Policy Details:** Was the reported "password threshold is 5" from an on-premises AD/identity policy, a custom Entra Smart Lockout setting, or another authentication policy, and was the test run from a familiar or unfamiliar location relative to `CLIENT\A12345`'s sign-in history?
3. **Device Naming & Enrolment Mode:** Was `Pixel_8A` enrolled as an Android Enterprise **personally owned work profile** (BYOD) rather than a corporate-owned work profile, and does `AndroidForWork_12` in the template represent a separate test device or naming placeholder?

Because the device is an **unregistered BYOD** endpoint with no mobile endpoint agent or mobile device logs shipped to Defender, Defender XDR **Advanced Hunting** (KQL) will not show on-device installation attempts, local exploits, or mobile OS prompt states. Instead, pivot on **source IP (`82.34.244.83`)**, **user identity (`A12345` / `CLIENT\A12345`)**, and the incident window around **`26/10/2026 11:39 UTC`** across identity and cloud activity tables.

> **Jira Logging Reminder:** If these Defender queries only surface IP/account/cloud session telemetry and do not show installation attempts, exploits, or unregistered BYOD device-side activity, note that in a Jira comment and do not attach irrelevant logs.

---

### KQL Queries for Microsoft Defender XDR Advanced Hunting

#### 1. Check Entra ID Sign-In Events for the User and Source IP

Use `EntraIdSignInEvents` (which replaced `AADSignInEventsBeta` in Defender XDR) around `26/10/2026 11:39 UTC` to check authentication attempts, outcomes, and error codes from `82.34.244.83` or for `A12345`:

```kql
let startTime = datetime(2026-10-26T11:00:00Z);
let endTime = datetime(2026-10-26T12:30:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "82.34.244.83" or AccountUpn contains "A12345" or AccountDisplayName contains "A12345"
| project Timestamp, AccountUpn, IPAddress, Application, AuthenticationRequirement, ErrorCode, ResultType, DeviceName
| order by Timestamp asc

```

*(Because the BYOD device is not registered to the user, `DeviceName` may be blank or reflect an unmanaged/unregistered state rather than a user-registered corporate device.)*

#### 2. Count Attempt Volume and Bursts Around 11:39 UTC

Check whether multiple attempts occurred in rapid succession around `11:39 UTC` without a lockout outcome:

```kql
let startTime = datetime(2026-10-26T11:30:00Z);
let endTime = datetime(2026-10-26T11:50:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "82.34.244.83" or AccountUpn contains "A12345"
| summarize AttemptCount = count(), Results = make_set(ResultType, 10), ErrorCodes = make_set(ErrorCode, 10) by bin(Timestamp, 1m), AccountUpn, IPAddress
| order by Timestamp asc

```

#### 3. Pivot to Cloud App Activity (`CloudAppEvents`) for IP or Account Correlation

If `CloudAppEvents` is populated in your Defender tenant, check whether `82.34.244.83` or `A12345` appears in cloud app events around the incident time:

```kql
let startTime = datetime(2026-10-26T11:00:00Z);
let endTime = datetime(2026-10-26T12:30:00Z);
CloudAppEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "82.34.244.83" or AccountId contains "A12345" or AccountDisplayName contains "A12345"
| project Timestamp, ActionType, Application, AccountId, IPAddress, DeviceType, OSPlatform, UserAgent
| order by Timestamp asc

```

#### 4. Check Active Directory / Identity Logon Events (`IdentityLogonEvents`)

If `CLIENT\A12345` has any correlated directory logon telemetry in Defender for Identity, query `IdentityLogonEvents` around the same window:

```kql
let startTime = datetime(2026-10-26T11:00:00Z);
let endTime = datetime(2026-10-26T12:30:00Z);
IdentityLogonEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "82.34.244.83" or AccountName contains "A12345" or AccountUpn contains "A12345"
| project Timestamp, ActionType, LogonType, AccountName, AccountDomain, IPAddress, DeviceName
| order by Timestamp asc

```

---

### How to Run and Verify Results in Defender

1. Open the **Microsoft Defender portal** and go to **Hunting > Advanced hunting**.
2. Paste one of the queries above, adjust the time range if needed (Defender Advanced Hunting retains data for up to 30 days by default), and select **Run query**.
3. **Verification:** Confirm rows return with `Timestamp` near `2026-10-26T11:39:00Z` and `IPAddress == "82.34.244.83"` or matching `A12345`. If a table is empty or lacks mobile/installation/exploit fields, record that limitation in Jira rather than adding unrelated logs.
