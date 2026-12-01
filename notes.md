
next attack

# Attack

Attack: Remote access tool - iOS

Description: Simulate a threat actor deploying remote access tooling to users' iOS devices to access devices post-authentication and grant access to unauthorised assets. Validate that endpoint security controls, application allowlisting, and network monitoring detect and prevent unauthorised remote access tool deployment that could enable post-authentication device access, allowing unauthorised service access resulting in exfiltration of confidential or sensitive data or impacts to data integrity  

Device Name: iPhone_Device

User Name: CLIENT\A12345

IP: 192.168.1.174

Date/Time: 04/11/2026 16:50 UTC

Successful: Fail

Additional Comments:
It is not possible to install or complete FaceTime calls on the corporate device

-----------------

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
> * **Conclusion:** The test confirmed that setting up a Face ID alternative appearance is permitted on `iPhone_Corp_Device` (`Successful: Pass`), which can be noted as a policy/configuration observation if restricting biometric changes on corporate iOS devices is desired. No unauthorised access or compromise occurred. Closing ticket.
> 
>
