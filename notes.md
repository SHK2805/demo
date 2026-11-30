
### HUNTING HYPOTHESIS & RISK

**Hypothesis:** An attempt to register a passkey into a third-party password manager (such as LastPass) on corporate iOS device `iPhone_Device` for `CLIENT\A12345` from `192.168.1.174` around `04/11/2026 14:25 UTC` (`14:25AM` in the report likely denotes 24-hour `14:25` / 2:25 PM UTC) will fail (`Successful: Fail`) because third-party password manager apps cannot be downloaded onto the corporate iOS device due to lack of App Store or internet access, and no unauthorized passkey registration should appear in Microsoft Entra ID.

**Key Risks:**

* **Attempted Credential / Passkey Storage Off-Device:** If a user or attacker ever succeeded in placing a passkey into a cloud-synced third-party password manager, recovery from a compromised cloud vault or device would pose a major authentication risk. Here, lack of App Store and internet access on the corporate iPhone blocks third-party app installation and external passkey vault sync.
* **Private IP & Missing Mobile Device Logs (`192.168.1.174`):** IP `192.168.1.174` is an RFC 1918 private address, indicating a local/internal or NAT/VPN network segment. Because no Mobile Threat Defense (MTD) or Defender for Mobile Endpoint is installed and mobile OS device logs are not shipped to the SIEM, local iOS app/App Store blocks and UI behavior are not directly logged centrally.
* **Policy or Network Drift:** If an unexpected passkey registration event or unusual outbound connection from `192.168.1.174` appears around `14:25 UTC`, it would indicate a deviation from expected corporate iOS restrictions.

> **Jira Logging Rule:** Whenever checked logs in Splunk, Defender, Entra, Intune, or other tools do not directly show installation attempts, exploits, or on-device iOS/App Store actions, note that explicitly in a Jira comment and omit irrelevant logs.

---

### WHERE TO LOOK (CONSOLE NAVIGATIONAL GUIDE)

* **Microsoft Entra Admin Center:**
* **Audit logs:** Navigate to **Entra ID > Monitoring & health > Audit logs**. Filter by target/actor `CLIENT\A12345` around `04/11/2026 14:25 UTC` and check for any passkey/FIDO2 credential registration, authentication method updates, or failed events.
* **Sign-in logs:** Navigate to **Entra ID > Monitoring & health > Sign-in logs**. Filter by User (`CLIENT\A12345`), IP (`192.168.1.174`), and timestamp around `14:25 UTC` to verify whether any sign-in or passkey prompt occurred.


* **Microsoft Intune Admin Center:**
* Navigate to **Devices > All devices** (or **Devices > iOS/iPadOS > iOS/iPadOS devices**) and search for `iPhone_Device` or `CLIENT\A12345` to confirm device enrollment, compliance, and last check-in status.


* **Splunk & Microsoft Defender:**
* **Splunk:** Search network, firewall, proxy, DHCP, or authentication logs for `192.168.1.174` and `CLIENT\A12345` around `04/11/2026 14:25 UTC` to check for any blocked or allowed traffic.
* **Microsoft Defender (Advanced Hunting):** Query `EntraIdSignInEvents` (and `CloudAppEvents` / `IdentityLogonEvents` if applicable) for `A12345` and `192.168.1.174` around `14:25 UTC`.



*(Note: Because no MTD/Defender for Mobile Endpoint or mobile OS device logs are collected, none of these consoles will show local iOS installation attempts, exploits, or App Store prompts—record that in Jira.)*

---

### WHERE TO LOOK FOR PROFILE

In the **Microsoft Intune admin center** and **Microsoft Entra admin center**, review the policies governing `iPhone_Device` and passkey registration:

1. **Intune iOS Configuration & Restrictions Profiles:** Go to **Devices > iOS/iPadOS > Configuration profiles** (and **Devices > iOS/iPadOS > Compliance policies**) to review restrictions covering App Store access, app installation, or device features on iOS.
2. **Intune App Deployment / Enrollment Settings:** Go to **Apps > iOS/iPadOS apps** and **Devices > Enrollment > Enrollment restrictions** to confirm how managed apps and corporate iOS devices are controlled.
3. **Entra Authentication Methods (Passkey / FIDO2):** Go to **Entra ID > Protection > Authentication methods** to verify passkey (FIDO2) policy settings, allowed authenticators/key restrictions, and whether passkey registration succeeded or failed for `CLIENT\A12345`.

*(If profile policies do not show installation attempts, exploits, or on-device actions, add a Jira comment noting this.)*

---

### KIBANA / ELASTICSEARCH HUNTING SEARCHES

If you search Kibana / Elasticsearch for correlated events around `04/11/2026 14:25 UTC`, scope your queries to the user, private IP, and time window:

* **Filter by source IP and time window:** Search for `192.168.1.174` between `2026-11-04T14:00:00Z` and `2026-11-04T15:00:00Z` to inspect any network or authentication traffic from that host.
* **Filter by user identity:** Search for `A12345` or `CLIENT\A12345` around `14:25 UTC` to verify whether any authentication or credential registration event occurred.
* **Check for blocked or failed events:** Filter for denied/failed/blocked status values near `14:25 UTC` matching `192.168.1.174` or `A12345`.

*(If Elasticsearch/Kibana indices contain no mobile device logs, installation attempts, or exploit telemetry, document that in Jira and omit irrelevant logs.)*

---

### STEP-BY-STEP INVESTIGATION CHECKLIST

* [ ] **Confirm test metadata:** Verify `CLIENT\A12345`, `iPhone_Device`, IP `192.168.1.174`, `04/11/2026 14:25 UTC` (confirming `14:25AM` refers to `14:25` UTC), and `Successful: Fail`.
* [ ] **Check Entra audit and sign-in logs:** Confirm no new passkey/FIDO2 credential was registered for `CLIENT\A12345` and check for any sign-in events from `192.168.1.174` around `14:25 UTC`.
* [ ] **Verify Intune device & policy state:** Check `iPhone_Device` in Intune and review iOS restrictions and Entra passkey settings.
* [ ] **Check Splunk and Defender:** Search `192.168.1.174` and `CLIENT\A12345` around `14:25 UTC` for any network or identity correlation.
* [ ] **Update Jira with scope notes:** Add a Jira comment wherever checked logs (Splunk, Defender, Entra, Intune, or other tools) do not directly show installation attempts, exploits, or on-device actions, and exclude irrelevant logs.

---

### SPLUNK & DEFENDER HUNTING QUERIES

**Splunk SPL (adjust `index` and field names to your environment):**

```spl
index=* ("192.168.1.174" OR "A12345" OR "CLIENT\\A12345") earliest="11/04/2026:14:00:00" latest="11/04/2026:15:00:00"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(sourcetype) as sourcetypes by src_ip user action status

```

**Microsoft Defender XDR Advanced Hunting (KQL):**

```kql
let startTime = datetime(2026-11-04T14:00:00Z);
let endTime = datetime(2026-11-04T15:00:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "192.168.1.174" or AccountUpn contains "A12345" or AlternateSignInName contains "A12345"
| project Timestamp, AccountUpn, AlternateSignInName, IPAddress, Application, OSPlatform, DeviceName, DeviceTrustType, IsManaged, ErrorCode, ResultType, AuthenticationRequirement
| order by Timestamp asc

```

---

Here is a clear, concise Jira closing statement explaining why no logs appear for this test:

---

### Jira Closing Comment

**Investigation Summary & Closing Statement – Passkey Registration to Third-Party Password Manager (`CLIENT\A12345`)**

* **Activity Reviewed:** Investigated the simulated passkey registration to a third-party password manager on `iPhone_Device` for user `CLIENT\A12345` from IP `192.168.1.174` around `04/11/2026 14:25 UTC` (`Successful: Fail`).
* **Why No Logs Are Visible:**
1. **Action Blocked Locally Before Cloud Authentication:** Because the corporate iOS device has no access to the App Store or the internet, third-party password managers (such as LastPass) cannot be downloaded or installed. As a result, the test never reached Microsoft Entra ID to attempt a passkey registration or sign-in, generating no Entra sign-in or audit events.
2. **No Mobile Endpoint / Device Log Ingestion:** There is no Mobile Threat Defense (MTD) or Defender for Mobile Endpoint agent on the device, and mobile OS device logs are not collected or forwarded to Splunk or Defender. Consequently, local iOS restrictions, App Store blocks, installation attempts, and device-side actions are not captured in our SIEM or security portals.


* **Jira Scope Note:** Checked logs across Splunk, Defender, Entra, and Intune do not directly show installation attempts, exploits, or on-device iOS activity. Unrelated logs have been excluded.
* **Conclusion:** Expected control behavior (`Successful: Fail`). Third-party password manager installation and passkey registration were prevented, and no compromise occurred. Closing ticket.
