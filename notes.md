
### Jira Closing Comment

**Investigation Summary & Closing Statement – Passkey Registration to Third-Party Password Manager (`CLIENT\A12345`)**

* **Activity Reviewed:** Investigated the simulated passkey registration to a third-party password manager on `iPhone_Device` for user `CLIENT\A12345` from IP `192.168.1.174` around `04/11/2026 14:25 UTC` (`Successful: Fail`).
* **Why No Logs Are Visible:**
1. **Action Blocked Locally Before Cloud Authentication:** Because the corporate iOS device has no access to the App Store or the internet, third-party password managers (such as LastPass) cannot be downloaded or installed. As a result, the test never reached Microsoft Entra ID to attempt a passkey registration or sign-in, generating no Entra sign-in or audit events.
2. **No Mobile Endpoint / Device Log Ingestion:** There is no Mobile Threat Defense (MTD) or Defender for Mobile Endpoint agent on the device, and mobile OS device logs are not collected or forwarded to Splunk or Defender. Consequently, local iOS restrictions, App Store blocks, installation attempts, and device-side actions are not captured in our SIEM or security portals.


* **Jira Scope Note:** Checked logs across Splunk, Defender, Entra, and Intune do not directly show installation attempts, exploits, or on-device iOS activity. Unrelated logs have been excluded.
* **Conclusion:** Expected control behavior (`Successful: Fail`). Third-party password manager installation and passkey registration were prevented, and no compromise occurred. Closing ticket.


### Jira Closing Comment

**Investigation Summary & Closing Statement – Passkey Registration to Third-Party Password Manager (`CLIENT\A12345`)**

* **Activity Reviewed:** Investigated the simulated passkey registration to a third-party password manager on `iPhone_Device` for user `CLIENT\A12345` from IP `192.168.1.174` around `04/11/2026 14:25 UTC` (`Successful: Fail`).
* **Why No Logs Are Visible:**
1. **Action Blocked Locally Before Cloud Authentication:** Because the corporate iOS device has no access to the App Store or the internet, third-party password managers (such as LastPass) cannot be downloaded or installed. As a result, the test never reached Microsoft Entra ID to attempt a passkey registration or sign-in, generating no Entra sign-in or audit events.
2. **No Mobile Endpoint / Device Log Ingestion:** There is no Mobile Threat Defense (MTD) or Defender for Mobile Endpoint agent on the device, and mobile OS device logs are not collected or forwarded to Splunk or Defender. Consequently, local iOS restrictions, App Store blocks, installation attempts, and device-side actions are not captured in our SIEM or security portals.


* **Jira Scope Note:** Checked logs across Splunk, Defender, Entra, and Intune do not directly show installation attempts, exploits, or on-device iOS activity. Unrelated logs have been excluded.
* **Conclusion:** Expected control behavior (`Successful: Fail`). Third-party password manager installation and passkey registration were prevented, and no compromise occurred. Closing ticket.
