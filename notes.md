### HUNTING HYPOTHESIS & RISK

**Hypothesis:** An attempt to restore an iCloud backup containing Microsoft Authenticator onto a duplicate/second BYOD iOS device (`iPhone_Device`) for `CLIENT\A12345` across IPs `192.168.1.172` and `192.168.1.206` at `04/11/2026 10:33 AM UTC` will fail (`Successful: Fail`) to clone or reuse an active passkey without first completing a fresh Barclays corporate authentication and device/passkey re-verification flow.

**Key Risks:**

* **Post-Restore Re-Authentication & Passkey Recovery Abuse:** While iCloud backup can restore Microsoft Authenticator metadata on a BYOD iPhone, device-bound passkeys are tied to the original device's hardware Secure Enclave and require signing in to Barclays before a passkey can be recovered or used. A threat actor with stolen credentials or an active session could attempt to complete that re-sign-in step on a restored device.
* **Dual Private IP Activity (`192.168.1.172` and `192.168.1.206`):** Two RFC 1918 private IPs appear in the test report—typically representing the original BYOD iPhone and the second/restored iOS device on the same local test network or NAT/VPN segment. Concurrent or back-to-back authentication attempts from two endpoints for `CLIENT\A12345` warrant correlation.
* **BYOD Telemetry Blind Spot:** Because the device has no Mobile Threat Defense (MTD) or Defender for Mobile Endpoint installed and does not ship mobile device logs to Splunk or Defender, iCloud backup-restore execution, local app installation, and on-device passkey recovery screens will not appear directly in central security logs.

> **Jira Logging Rule:** Whenever you check logs in Splunk, Defender, Entra, Intune, or any other tool that do not directly show installation attempts, exploits, or on-device iCloud backup-restore actions, record that explicitly as a comment in Jira and omit irrelevant logs.

---

### WHERE TO LOOK (CONSOLE NAVIGATIONAL GUIDE)

* **Microsoft Entra Admin Center:**
* **Sign-in logs:** Navigate to **Entra ID > Monitoring & health > Sign-in logs**. Filter by User (`CLIENT\A12345`), IPs (`192.168.1.172` and `192.168.1.206`), and timestamp around `04/11/2026 10:33 AM UTC` to check for Barclays sign-in prompts, passkey/FIDO2 authentication failures, or device trust/registration checks.
* **Audit logs:** Navigate to **Entra ID > Monitoring & health > Audit logs** around `10:33 AM UTC` to check for any new device registration, Authenticator/FIDO2 passkey registration attempts, or failed security info updates for `CLIENT\A12345`.


* **Microsoft Intune Admin Center:**
* Navigate to **Devices > All devices** (or **Devices > iOS/iPadOS > iOS/iPadOS devices**) and search for `iPhone_Device` or `CLIENT\A12345` to verify whether one or two iOS work profile/MAM records exist and check last check-in times.


* **Splunk & Microsoft Defender:**
* **Splunk:** Search corporate network/VPN/proxy/authentication logs for `192.168.1.172`, `192.168.1.206`, and `CLIENT\A12345` around `04/11/2026 10:33 AM UTC`.
* **Microsoft Defender (Advanced Hunting):** Query `EntraIdSignInEvents` (and `CloudAppEvents` / `IdentityLogonEvents` if applicable) for `A12345` and both IPs around `10:33 AM UTC` to inspect sign-in errors, device trust flags, and user-agent/OS platform details.



*(Note: Because mobile device logs and MTD/Defender for Mobile Endpoint are absent, none of these consoles will show local iOS app installations, exploits, or iCloud restore steps—add a Jira comment documenting this limitation.)*

---

### WHERE TO LOOK FOR PROFILE

In the **Microsoft Intune admin center** and **Microsoft Entra admin center**, verify the BYOD iOS app protection, enrollment, and passkey policies governing `iPhone_Device`:

1. **Intune App Protection Policies (MAM):** Go to **Apps > Protection** (or **Apps > App protection policies**) and inspect iOS policies targeting Microsoft Authenticator or corporate apps (for example, backup/data transfer restrictions and PIN/biometric re-authentication rules on restored app data).
2. **Intune iOS Configuration & Enrollment Policies:** Go to **Devices > iOS/iPadOS > Configuration profiles** and **Devices > Enrollment > Enrollment restrictions** to check BYOD iOS enrollment rules and device limits per user.
3. **Entra Authentication Methods & Conditional Access:** Go to **Entra ID > Protection > Authentication methods** (Passkey / FIDO2 settings, key restriction/attestation rules, and Microsoft Authenticator settings) and **Entra ID > Protection > Conditional Access** to see how sign-in and device compliance/registration are enforced after a restore.

*(If profile settings do not show installation attempts, exploits, or on-device backup-restore actions, note that in Jira.)*

---

### KIBANA / ELASTICSEARCH HUNTING SEARCHES

If you use Kibana / Elasticsearch for correlated network or identity telemetry around `04/11/2026 10:33 AM UTC`, filter across both private IPs and the user identity:

* **Filter by both source IPs:** Search for `192.168.1.172` or `192.168.1.206` between `2026-11-04T10:00:00Z` and `2026-11-04T11:00:00Z` to compare traffic or authentication sequences from the two test devices.
* **Filter by user identity (`A12345`):** Search for `A12345` or `CLIENT\A12345` around `10:33 AM UTC` to isolate sign-in prompts, token requests, and failure outcomes (`Successful: Fail`).
* **Check for two devices authenticating concurrently:** Group events by user `A12345` and source IP / user-agent to verify whether two distinct iOS sessions appeared during the restore test.

*(If Elasticsearch/Kibana indices lack mobile device logs, installation attempts, or exploit telemetry, note that in Jira and omit irrelevant logs.)*

---

### STEP-BY-STEP INVESTIGATION CHECKLIST

* [ ] **Confirm report parameters:** Verify `CLIENT\A12345`, `iPhone_Device`, IPs `192.168.1.172` and `192.168.1.206`, timestamp `04/11/2026 10:33 AM UTC`, and `Successful: Fail`.
* [ ] **Inspect Entra sign-in and audit logs:** Filter by `CLIENT\A12345` and both IPs around `10:33 AM UTC` to verify the Barclays sign-in prompt and confirm why the duplicate passkey attempt failed (and that no new passkey was registered).
* [ ] **Check Intune device & app protection state:** Look up `iPhone_Device` / `CLIENT\A12345` in Intune and review iOS App Protection Policies and Entra Passkey settings.
* [ ] **Correlate Splunk and Defender telemetry:** Run targeted queries for `192.168.1.172`, `192.168.1.206`, and `A12345` around `10:33 AM UTC`.
* [ ] **Add Jira comment & close:** Document the findings and explicitly note in Jira wherever checked logs (Splunk, Defender, Entra, Intune) do not directly show installation attempts, exploits, or on-device backup-restore activity; exclude irrelevant logs.

---

### SPLUNK & DEFENDER HUNTING QUERIES

**Splunk SPL (adjust `index` and field names to your environment):**

```spl
index=* ("192.168.1.172" OR "192.168.1.206" OR "A12345" OR "CLIENT\\A12345") earliest="11/04/2026:10:00:00" latest="11/04/2026:11:00:00"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(sourcetype) as sourcetypes by src_ip user action status

```

**Microsoft Defender XDR Advanced Hunting (KQL):**

```kql
let startTime = datetime(2026-11-04T10:00:00Z);
let endTime = datetime(2026-11-04T11:00:00Z);
EntraIdSignInEvents
| where Timestamp between (startTime .. endTime)
| where IPAddress in ("192.168.1.172", "192.168.1.206") or AccountUpn contains "A12345" or AlternateSignInName contains "A12345"
| project Timestamp, AccountUpn, IPAddress, Application, OSPlatform, DeviceName, DeviceTrustType, IsManaged, ErrorCode, ResultType, AuthenticationRequirement
| order by Timestamp asc

```

---

### Why the Device Duplication / Passkey Cloning Attempt Failed

According to Microsoft's official documentation for Microsoft Entra ID Passkeys (FIDO2) and Microsoft Authenticator cloud backup, the attempt failed for three architectural reasons:

1. **Device-Bound Private Keys Never Leave the Original Hardware:** Passkeys stored in Microsoft Authenticator are **device-bound passkeys**—meaning the cryptographic private key is generated and sealed inside the original iPhone's hardware security module (Secure Enclave) and can never be exported, synced, or cloned onto another device.
2. **Authenticator iCloud Backup Only Saves Work Account Names—Not Credentials or Passkeys:** On iOS, backing up Microsoft Authenticator to iCloud saves only the **account display name** for work or school accounts (alongside third-party TOTP codes), explicitly excluding work/school credentials and device-bound passkeys.
3. **Fresh Authentication & New Passkey Registration Are Required After Restore:** When Microsoft Authenticator is restored onto a second or new iOS device from iCloud backup, the user must sign in again to their work account (`Barclays`) and register a brand-new passkey for that device rather than reusing the old device's passkey.

---

### Jira Comment (Root Cause & Closing Note)

> **Investigation Summary & Root Cause – Device Duplication (iOS) (`CLIENT\A12345`)**
> * **Activity Reviewed:** Reviewed test activity for user `CLIENT\A12345` across IPs `192.168.1.172` and `192.168.1.206` (`iPhone_Device`) on `04/11/2026 10:33 AM UTC` (`Successful: Fail`).
> * **Why It Failed (Root Cause):**
> 1. **Device-Bound Cryptography:** Passkeys stored in Microsoft Authenticator are device-bound—the private key is locked to the original iPhone's hardware and cannot be cloned or exported to a duplicate device.
> 2. **iCloud Backup Scope Limitation:** While a BYOD user can back up Microsoft Authenticator to iCloud, Microsoft's backup design only preserves the **account name** for work/school accounts and does not transfer work credentials or device-bound passkeys.
> 3. **Mandatory Re-Authentication:** Restoring Authenticator on a second iOS device requires signing in to Barclays again and registering a separate passkey on the new device, preventing passkey duplication.
> 
> 
> * **Telemetry & Tooling Note:** Checked logs in Entra, Intune, Splunk, and Defender do not directly show on-device iCloud backup-restore actions, installation attempts, or local exploits (no MTD/Defender for Mobile Endpoint or mobile OS device logs are collected). Unrelated logs have been excluded.
> * **Conclusion:** Expected control behavior (`Successful: Fail`). Passkey duplication via iOS backup restore was prevented. Closing ticket.
> 
>
