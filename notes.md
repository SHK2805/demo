### HUNTING HYPOTHESIS & RISK

**Hypothesis:** Configuring an **Alternative Appearance** in Face ID on `iPhone_Corp_Device` (`CLIENT\A12345`, IP `192.168.1.174`) at `04/11/2026 14:35 UTC` succeeded (`Successful: Pass`) because iOS allows setting an alternative appearance by default on Face ID devices unless an MDM restriction blocks biometric modification, and no central sign-in or device-level biometric enrollment log will be generated in Entra, Intune, Splunk, or Defender.

**Key Risks:**

* **Unauthorized Passkey / Local Biometric Authentication Risk:** On iOS, Face ID's **Alternative Appearance** stores a secondary facial representation within the same Face ID profile rather than a separate multi-user account, but if another person with knowledge of the device passcode can enroll an alternative appearance or use the passcode as a fallback, they could authenticate to passkeys or biometric-gated prompts on that device.
* **Missing MDM Restriction on Biometric Modification:** Supervised iOS devices support restricting biometric modification (`Modify Touch ID fingerprints and Face ID faces` in Apple MDM restrictions). Because setting up an alternative appearance succeeded (`Successful: Pass`), biometric modification is not currently blocked on `iPhone_Corp_Device`.
* **Private IP & Mobile Telemetry Blind Spot (`192.168.1.174`):** `192.168.1.174` is an RFC 1918 private address (local/lab network or NAT/VPN segment). Because there is no Mobile Threat Defense (MTD) or Defender for Mobile Endpoint installed and mobile OS device logs are not shipped to Splunk or Defender, on-device Face ID settings changes, installation attempts, and local exploits are not visible in central security logs.

> **Jira Logging Rule:** Whenever checked logs in Splunk, Defender, Entra, Intune, or any other tool do not directly show installation attempts, exploits, or on-device iOS biometric/Face ID actions, record that explicitly as a comment in Jira and omit irrelevant logs.

---

### WHERE TO LOOK (CONSOLE NAVIGATIONAL GUIDE)

* **Microsoft Intune Admin Center:**
* **Device lookup:** Go to **Devices > All devices** (or **Devices > iOS/iPadOS > iOS/iPadOS devices**) and search for `iPhone_Corp_Device` or `CLIENT\A12345` to confirm device ownership, supervision status, compliance state, and last check-in around `04/11/2026 14:35 UTC`.
* **Device configuration / restrictions:** Check assigned iOS restriction profiles to see whether biometric modification or passcode/authentication settings are configured.


* **Microsoft Entra Admin Center:**
* **Sign-in & Audit logs:** Navigate to **Entra ID > Monitoring & health > Sign-in logs** and **Audit logs**. Filter by `CLIENT\A12345` and `192.168.1.174` around `04/11/2026 14:35 UTC` to verify whether any passkey sign-in, authentication method registration, or device/policy change occurred.


* **Splunk & Microsoft Defender:**
* **Splunk:** Search network, firewall, proxy, DHCP, or authentication logs for `192.168.1.174` and `CLIENT\A12345` around `04/11/2026 14:35 UTC` for any correlated activity.
* **Microsoft Defender (Advanced Hunting):** Query `EntraIdSignInEvents` (and `CloudAppEvents` / `IdentityLogonEvents` if applicable) for `A12345` and `192.168.1.174` around `14:35 UTC`.



*(Note: Because mobile OS device logs and MTD/Defender for Mobile Endpoint are absent, none of these tools will show on-device Face ID setup, installation attempts, or local exploits—add a Jira comment noting this.)*

---

### WHERE TO LOOK FOR PROFILE

In the **Microsoft Intune admin center** and **Microsoft Entra admin center**, check the policies governing `iPhone_Corp_Device` and passkey/biometric authentication:

1. **Intune iOS Configuration & Restrictions Profiles:** Go to **Devices > iOS/iPadOS > Configuration profiles** (and **Devices > iOS/iPadOS > Compliance policies**) to review device restrictions, passcode rules, and biometric/Face ID settings applied to `iPhone_Corp_Device`.
2. **Intune Enrollment Settings:** Go to **Devices > Enrollment** (including **Apple** enrollment tokens/policies and **Enrollment restrictions**) to verify how `iPhone_Corp_Device` was enrolled (`User Affinity`, supervision status).
3. **Entra Authentication Methods & Conditional Access:** Go to **Entra ID > Protection > Authentication methods** (Passkey / FIDO2 and Microsoft Authenticator settings) and **Entra ID > Protection > Conditional Access** to review passkey policy enforcement and device/compliance requirements.

*(If profile settings do not directly show installation attempts, exploits, or on-device Face ID actions, note that in Jira.)*

---

### KIBANA / ELASTICSEARCH HUNTING SEARCHES

If you search Kibana / Elasticsearch for correlated events around `04/11/2026 14:35 UTC`, scope your search to the user, private IP, and time window:

* **Filter by source IP and time window:** Search for `192.168.1.174` between `2026-11-04T14:05:00Z` and `2026-11-04T15:05:00Z` to check for any network or authentication traffic from `iPhone_Corp_Device`.
* **Filter by user identity (`A12345`):** Search for `A12345` or `CLIENT\A12345` around `14:35 UTC` for any sign-in, passkey challenge, or policy event.
* **Check for authentication or policy anomalies:** Filter for unusual sign-in or failure fields near `14:35 UTC` involving `192.168.1.174` or `A12345`.

*(If Elasticsearch/Kibana indices contain only network or sign-in metadata and lack mobile device logs, installation attempts, or exploit telemetry, note that in Jira and omit irrelevant logs.)*

---

### STEP-BY-STEP INVESTIGATION CHECKLIST

1. **Check iPhone_Corp_Device Record and iOS Restrictions:** Microsoft Intune.
Locate `iPhone_Corp_Device` and `CLIENT\A12345` in Intune and review assigned iOS configuration/compliance profiles to confirm supervision status and check whether biometric modification is restricted.
*Verification:* Confirm `iPhone_Corp_Device` details, last check-in time, and whether any restriction profile blocks Face ID/biometric changes.


2. **Check Identity and Network Logs Around 14:35 UTC:** Entra ID, Splunk & Defender.
Query Entra sign-in/audit logs, Splunk, and Defender Advanced Hunting for `CLIENT\A12345` and `192.168.1.174` around `04/11/2026 14:35 UTC`.
*Verification:* Confirm whether any passkey sign-in or network event occurred during the test window.


3. **Record Findings and Telemetry Limitations:** Jira Ticket.
Add a Jira comment documenting that `Successful: Pass` reflects Face ID alternative appearance setup on the device, explicitly noting where checked logs (Splunk, Defender, Entra, Intune) do not show installation attempts, exploits, or on-device iOS actions, and excluding irrelevant logs.
*Verification:* Confirm the Jira note clearly states the finding and log boundaries.


---

### SPLUNK & DEFENDER HUNTING QUERIES

**Splunk SPL (adjust `index` and field names to your environment):**

```spl
index=* ("192.168.1.174" OR "A12345" OR "CLIENT\\A12345" OR "iPhone_Corp_Device") earliest="11/04/2026:14:05:00" latest="11/04/2026:15:05:00"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(sourcetype) as sourcetypes by src_ip user action status

```

**Microsoft Defender XDR Advanced Hunting (KQL):**

```kql
let startTime = datetime(2026-11-04T14:05:00Z);
let endTime = datetime(2026-11-04T15:05:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress == "192.168.1.174" or AccountUpn contains "A12345" or AlternateSignInName contains "A12345" or DeviceName =~ "iPhone_Corp_Device"
| project Timestamp, AccountUpn, AlternateSignInName, IPAddress, Application, OSPlatform, DeviceName, DeviceTrustType, IsManaged, ErrorCode, ResultType, AuthenticationRequirement
| order by Timestamp asc

```

---

**No — we do not get direct logs for this attack** in Entra, Intune, Splunk, or Defender.

### Why There Are No Direct Logs (Explanation)

1. **No Mobile Telemetry or MTD Agent Shipped to SIEM:** There is no Mobile Threat Defense (MTD) or Microsoft Defender for Mobile Endpoint installed on `iPhone_Corp_Device`, and mobile OS device logs are not collected or forwarded to Splunk or Defender. Local iOS settings actions—such as navigating to **Settings > Face ID & Passcode** and enrolling an **Alternative Appearance**—remain internal to the device and never stream to central security logs.
2. **iOS Privacy Sandboxing & Local Biometric Storage:** iOS isolates biometric templates and Face ID configuration changes inside the device's Secure Enclave and restricts third-party/MDM visibility into local biometric enrollment screens or success events.
3. **No Authentication or Directory Event Triggered:** Enrolling an alternative appearance on Face ID is a local device configuration action (`Successful: Pass`), not a cloud sign-in or directory change. Unless a passkey authentication or policy check occurred at the same moment, Microsoft Entra ID sign-in and audit logs will not record the Face ID setup itself.

---

### Jira Closing Comment

> **Investigation Summary & Closing Comment – Multiple Biometric Profiles Corporate Device - iOS (`CLIENT\A12345`)**
> * **Activity Reviewed:** Reviewed the simulated iOS biometric test for user `CLIENT\A12345` on `iPhone_Corp_Device` (`192.168.1.174`) at `04/11/2026 14:35 UTC` (`Successful: Pass` — setting up an **Alternative Appearance** in Face ID on the corporate iPhone succeeded).
> * **Direct Log Availability & Why They Are Absent:** No direct logs of the Face ID alternative appearance setup are available in Entra, Intune, Splunk, or Defender. There is no MTD or Defender for Mobile Endpoint installed and mobile OS device logs are not collected or sent to the SIEM; furthermore, iOS keeps biometric enrollment local to the device/Secure Enclave and does not emit cloud sign-in or directory events simply for adding a Face ID alternative appearance.
> * **Scope & Log Hygiene Note:** Checked logs across Splunk, Defender, Entra, and Intune do not directly show installation attempts, exploits, or on-device iOS biometric/Face ID configuration actions. Irrelevant logs have been excluded.
> * **Conclusion:** The test confirmed that setting up a Face ID alternative appearance is permitted on `iPhone_Corp_Device` (`Successful: Pass`), which can be noted as a policy/configuration observation if restricting biometric changes on corporate iOS devices is desired. No unauthorized access or compromise occurred. Closing ticket.
> 
>
