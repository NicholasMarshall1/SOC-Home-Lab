# Lab 01 - Failed Authentication Detection

## 1. The Overview

| Property | Details |
| --- | --- |
| Investigation ID | SOC-002 |
| Date | December 10, 2026 |
| Environment | SOC Home Lab |
| Endpoint | WIN10-ENDPOINT |
| SIEM | Wazuh |
| Investigation Status | Closed |
| Classification | Benign Positive |

## 2. Our Objective

The objective of this lab was to simulate a failed Windows authentication attempt, verify the generation of Windows security logs, and investigate the corresponding alert within the Wazuh SIEM dashboard.

This lab exercise demonstrates the ability to validate endpoint auditing, analyze authentication events, investigate SIEM alerts, and determine whether the detected activity represents a genuine security threat, benign activity, or a false positive.

## 3. Tools and Technologies

- VMware Workstation Pro
- Ubuntu Server
- Windows 10
- Wazuh SIEM
- Wazuh Agent
- Windows PowerShell
- Windows Event Viewer
- MITRE ATT&CK Framework

## 4. Authentication Auditing Verification

Before generating authentication activity on our Windows endpoint, we needed to verify that Windows authentication auditing was enabled. This was done by using an elevated PowerShell session.
```powershell
auditpol /get /subcategory:"Logon"
```
This PowerShell command confirmed that both successful and failed authentication auditing were enabled.

**Result:** Success and Failure

This ensured that Windows was configured to record authentication activity within its Security event log.

### Screenshot - Authentication Audit Policy

![Windows Authentication Audit Policy](screenshots/windows-logon-audit-policy.jpg)

## 5. Failed Authentication Simulation

To simulate a failed authentication attempt, I locked the Windows endpoint and then entered an incorrect password for the local LabAdmin account through the Windows lock screen.

Windows rejected the authentication attempt and displayed the incorrect password notification.

I then entered the correct password to regain access to the endpoint.

### Screenshot - Failed Authentication Attempt

![Failed Authentication Attempt](screenshots/failed-login-attempt.jpg)

## 6. Windows Event Log Investigation

I then accessed Windows Event Viewer to verify that the operating system successfully recorded the authentication failure.

```text
Event Viewer > Windows Logs > Security
```

The failed authentication attempt was identified through Windows Security Event ID 4625.

### Windows Security Event ID 4625 Details

| Field | Observed Value |
| --- | --- |
| Event ID | 4625 |
| Log Name | Security |
| Task Category | Logon |
| Keywords | Audit Failure |
| Computer | WIN10-ENDPOINT |
| Security ID | NULL SID |
| Target Account | LabAdmin |
| Account Domain | WIN10-ENDPOINT |
| Failure Reason | Unknown user name or bad password |
| Status | 0xC000006D |
| Sub Status | 0xC000006A |
| Logon Type | 2 |
| Source Network Address | 127.0.0.1 |
| Caller Process | C:\Windows\System32\svchost.exe |

### Screenshot - Windows Security Event ID 4625

![Windows Security Event ID 4625](screenshots/windows-event-4625.jpg)

### Windows Security Event ID 4625 Analysis

I investigated the authentication failure using the event's status codes, logon type, source address, and process information.

- Status 0xC000006D indicated a general authentication failure due to incorrect credentials.
- We know this for sure because Sub Status 0xC000006A indicated that an incorrect password was entered.
- The Logon Type being 2 indicated that the logon attempt was an interactive authentication.
- Source address 127.0.0.1 indicated local activity.
- The caller process was the Windows Service Host process.

The evidence collected was consistent with the controlled authentication failure that we performed on the endpoint.

## 7. Wazuh SIEM Detection

I then used the Wazuh Threat Hunting interface to search for the corresponding authentication alert.

### Search Query

```text
data.win.system.eventID: "4625"
```

Wazuh successfully detected the authentication failure and generated an alert.

### The Wazuh Alert Details

| Field | Observed Value |
| --- | --- |
| Agent Name | WIN10-ENDPOINT |
| Windows Event ID | 4625 |
| Wazuh Rule ID | 60122 |
| Rule Level | 5 |
| Rule Description | Logon Failure - Unknown user or bad password |
| Target Username | LabAdmin |
| Logon Type | 2 |
| Source IP Address | 127.0.0.1 |
| Sub Status | 0xC000006A |
| Matching Alerts | 1 |
| Dashboard Timestamp | December 10, 2026, 21:21:53 |

This confirmed that Wazuh was receiving security logs from our Windows endpoint and generating alerts as expected. 

### Screenshot - Wazuh Failed Authentication Detection

![Wazuh Failed Authentication Detection](screenshots/wazuh-failed-authentication-detection.jpg)


## 8. MITRE ATT&CK Framework Analysis

Wazuh associated the alert with the following MITRE ATT&CK technique:

| Property | Value |
| --- | --- |
| Technique ID | T1531 |
| Technique | Account Access Removal |
| Tactic | Impact |

Reference: https://attack.mitre.org/techniques/T1531/

While investigating, there was no evidence of account removal, account disabling, or an account lockout.

In this case, the assigned MITRE ATT&CK technique was not supported by the observed activity on the endpoint.

Repeated authentication failures could potentially indicate a brute-force attack associated with T1110. However, a single failed authentication attempt was insufficient to establish that a brute-force attack had occurred.

Reference: https://attack.mitre.org/techniques/T1110/

## 9. Final Investigation Findings

| Property | Conclusion |
| --- | --- |
| Classification | Benign Positive |
| Root Cause | Intentionally entered incorrect password |
| Activity Origin | Local Windows endpoint |
| Malicious Activity Confirmed | No |
| Account Compromise Identified | No |
| Containment Required | No |
| Remediation Required | No |
| Investigation Status | Closed |

## 10. Lessons Learned

- Verifying Windows authentication audit policies.
- Investigated Windows Security Event ID 4625.
- Interpreting authentication status and substatus codes.
- Identifying local authentication activity.
- Searching and filtering security alerts within Wazuh.
- Validating end-to-end security event detection.
- Distinguishing between a benign positive and a false positive.
- Using the MITRE ATT&CK framework to evaluate an alert and classify it accordingly.
- Documenting and closing security investigations.

---

**Author:** Nicholas Marshall
