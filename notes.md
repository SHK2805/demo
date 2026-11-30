Investigation Note – Device Duplication (Corporate Device - iOS) (CLIENT\A12345)

Test Window & Outcome: 04/11/2026 09:48 AM UTC | Source IP: 192.168.1.174 | Reported Device Name: NA (confirmed as a registered corporate iOS device) | Result: Fail (recorded via manual observation).

Log & Telemetry Review: Checked Microsoft Entra, Intune, Splunk, and Defender around the incident window for CLIENT\A12345 and 192.168.1.174. Because passkey backup to iCloud is not supported on a corporate iPhone, the test failed as observed manually, and no mobile OS device logs or MTD/Defender for Mobile Endpoint telemetry are collected.

Scope Note: Checked logs in Splunk, Defender, Entra, and Intune do not directly show installation attempts, exploits, or on-device backup-restore execution. Unrelated logs have been excluded.
