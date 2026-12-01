### HUNTING HYPOTHESIS & RISK

**Hypothesis:** Nine failed or expired passkey authentication attempts against `CLIENT\A12345` from `192.168.1.172` (`iPhone_Device`) around `30/10/2026 15:45 UTC`, followed by a successful login on the 10th attempt (`Successful: Pass`), will appear in Microsoft Entra ID sign-in telemetry without triggering an account lockout because Entra Smart Lockout tracks failed password submissions rather than incomplete or expired passkey/strong-authentication prompts.

**Key Risks:**

* **Lockout Policy Misalignment & Prompt Fatigue:** Security teams may assume a password lockout threshold blocks accounts after repeated failed passkey prompts, whereas incomplete/expired passkey challenges do not increment the password failure counter. In real-world scenarios, repeated prompts can also create user fatigue if an attacker holds valid primary credentials.
* **Private IP & BYOD Telemetry Blind Spot (`192.168.1.172`):** IP `192.168.1.172` is an RFC 1918 private address (local/lab network or NAT/VPN segment). Because the BYOD iOS device has no Mobile Threat Defense (MTD) or Defender for Mobile Endpoint installed and mobile OS device logs are not sent to Splunk or Defender, on-device Face ID/passcode failures, app installation attempts, and local iOS UI prompts are not directly visible in central security consoles.
* **Alert Fatigue vs. True Abuse:** If 9 failed passkey attempts followed by a success occur on an unfamiliar IP or unapproved device, hunters must distinguish controlled Purple Team testing from an attacker probing valid credentials.

> **Jira Logging Rule:** Whenever checked logs in Splunk, Defender, Entra, Intune, or any other tool do not directly show installation attempts, exploits, or on-device iOS passkey prompt internals, record that explicitly as a comment in Jira and omit irrelevant logs.

---

### WHERE TO LOOK (CONSOLE NAVIGATIONAL GUIDE)

* **Microsoft Entra Admin Center:**
* **Sign-in logs:** Navigate to **Entra ID > Monitoring & health > Sign-in logs**. Filter by User (`CLIENT\A12345`), IP address (`192.168.1.172`), and timestamp around `30/10/2026 15:45 UTC` to verify the sequence of 9 failed/interrupted passkey attempts and the 10th successful sign-in (`Successful: Pass`), along with status/error codes (such as strong authentication required/interrupted).
* **Audit logs:** Navigate to **Entra ID > Monitoring & health > Audit logs** around `15:45 UTC` to verify no account lockout, password reset, or unexpected credential registration occurred.
* **Password protection / Smart Lockout:** Navigate to **Entra ID > Protection > Authentication methods > Password protection** to confirm the configured lockout threshold and duration.


* **Microsoft Intune Admin Center:**
* Navigate to **Devices > All devices** (or **Devices > iOS/iPadOS > iOS/iPadOS devices**) and search for `iPhone_Device` or `CLIENT\A12345` to verify work profile/MAM status, compliance state, and last check-in time.


* **Splunk & Microsoft Defender:**
* **Splunk:** Search network, firewall, proxy, VPN, or authentication logs for `192.168.1.172` and `CLIENT\A12345` around `30/10/2026 15:45 UTC` to confirm the burst of authentication traffic.
* **Microsoft Defender (Advanced Hunting):** Query `EntraIdSignInEvents` (and `CloudAppEvents` / `IdentityLogonEvents` if applicable) for `A12345` and `192.168.1.172` around `15:45 UTC` to inspect attempt counts, error codes, OS platform (`iOS`), and device trust state.



*(Note: Because mobile OS device logs and MTD/Defender for Mobile Endpoint are absent, none of these tools will show local iOS app installations, exploits, or on-device biometric/PIN prompt failures—document this limitation in Jira.)*

---

### WHERE TO LOOK FOR PROFILE

In the **Microsoft Intune admin center** and **Microsoft Entra admin center**, review the iOS work profile and authentication policies governing `iPhone_Device`:

1. **Intune iOS Configuration & App Protection Policies:** Go to **Devices > iOS/iPadOS > Configuration profiles**, **Devices > iOS/iPadOS > Compliance policies**, and **Apps > Protection** (App Protection Policies) to verify the BYOD iOS work/app restrictions applied to `CLIENT\A12345`.
2. **Intune Enrollment Settings:** Go to **Devices > Enrollment > Enrollment restrictions** to verify iOS BYOD enrollment rules.
3. **Entra Authentication Methods & Conditional Access:** Go to **Entra ID > Protection > Authentication methods** (Passkey / FIDO2 and Microsoft Authenticator settings) and **Entra ID > Protection > Conditional Access** to confirm how passkey authentication and device/session controls are evaluated.

*(If profile settings do not directly show installation attempts, exploits, or local iOS prompt behavior, note that in Jira.)*

---

### KIBANA / ELASTICSEARCH HUNTING SEARCHES

If you search Kibana / Elasticsearch for correlated authentication or network events around `30/10/2026 15:45 UTC`, filter on the user identity, private IP, and time window:

* **Filter by source IP and time window:** Search for `192.168.1.172` between `2026-10-30T15:15:00Z` and `2026-10-30T16:15:00Z` to trace the 10-attempt sequence from the test device.
* **Filter by user identity (`A12345`):** Search for `A12345` or `CLIENT\A12345` around `15:45 UTC` to verify the 9 failures followed by a single success (`Pass`).
* **Check rapid retry intervals:** Group events by `1m` or `5m` intervals for `A12345` and `192.168.1.172` to confirm repeated failures did not trigger an account lock event.

*(If Elasticsearch/Kibana indices contain only network or sign-in metadata and lack mobile device logs, installation attempts, or exploit telemetry, note that in Jira and omit irrelevant logs.)*

---

### STEP-BY-STEP INVESTIGATION CHECKLIST

* [ ] **Confirm report parameters:** Verify `CLIENT\A12345`, `iPhone_Device`, IP `192.168.1.172`, timestamp `30/10/2026 15:45 UTC`, and the sequence of 9 failed attempts followed by success on the 10th attempt (`Successful: Pass`).
* [ ] **Inspect Entra sign-in logs:** Filter by `CLIENT\A12345` and `192.168.1.172` around `15:45 UTC` to confirm the 9 failed/interrupted passkey sign-in events, the 10th successful sign-in, and the exact error/interruption codes.
* [ ] **Check Entra audit logs & Smart Lockout policy:** Verify the account remained unlocked and confirm that Entra Smart Lockout applies to password failures rather than incomplete/expired passkey challenges.
* [ ] **Verify `iPhone_Device` in Intune:** Check device/work-profile status and iOS configuration/app protection policies without pulling unrelated logs.
* [ ] **Correlate Splunk and Defender telemetry:** Query `192.168.1.172` and `A12345` around `15:45 UTC` to verify the attempt pattern.
* [ ] **Record Jira comment & close:** Document the findings, explain why the account was not locked after 9 passkey failures, explicitly note where checked tools (Splunk, Defender, Entra, Intune) do not show installation attempts, exploits, or mobile device logs, and exclude irrelevant logs.

---

### SPLUNK & DEFENDER HUNTING QUERIES

**Splunk SPL (adjust `index` and field names to your environment):**

```spl
index=* ("192.168.1.172" OR "A12345" OR "CLIENT\\A12345") earliest="10/30/2026:15:15:00" latest="10/30/2026:16:15:00"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(sourcetype) as sourcetypes by src_ip user action status

```

To view the chronological sequence of the 9 failures and 10th success:

```spl
index=* ("192.168.1.172" OR "A12345" OR "CLIENT\\A12345") earliest="10/30/2026:15:30:00" latest="10/30/2026:16:00:00"
| table _time sourcetype src_ip user action status message
| sort 0 _time

```

**Microsoft Defender XDR Advanced Hunting (KQL):**

```kql
let startTime = datetime(2026-10-30T15:15:00Z);
let endTime = datetime(2026-10-30T16:15:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "192.168.1.172" or AccountUpn contains "A12345" or AlternateSignInName contains "A12345"
| project Timestamp, AccountUpn, AlternateSignInName, IPAddress, Application, OSPlatform, DeviceName, DeviceTrustType, IsManaged, ErrorCode, ResultType, AuthenticationRequirement
| order by Timestamp asc

```

---
