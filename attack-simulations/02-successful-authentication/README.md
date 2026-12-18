
# Lab 02 - Successful Authentication Detection

## 1. The Overview

| Property | Details |
| --- | --- |
| Investigation ID | SOC-003 |
| Date | December 13, 2026 |
| Environment | SOC Home Lab |
| Endpoint | WIN10-ENDPOINT |
| SIEM | Wazuh |
| Investigation Status | Closed |
| Classification | Benign Positive |

## 2. Our Objective

The objective of this lab was to simulate a successful Windows authentication attempt, investigate the corresponding Windows security event, and then verify that our Wazuh SIEM successfully detected the activity.

The lab also focuses on the ability to differentiate between Windows logon types and correlate Windows security events with Wazuh alerts.

## 3. Tools and Technologies

- VMware Workstation Pro
- Ubuntu Server
- Windows 10
- Wazuh SIEM
- Wazuh Agent
- Windows PowerShell
- Windows Event Viewer
- XML
- MITRE ATT&CK Framework

## 4. Authentication Auditing Verification

Before generating any authentication activity on our Windows endpoint, I needed to verify that Windows authentication auditing was still enabled using an elevated PowerShell session.

```powershell
auditpol /get /subcategory:"Logon"
```

**Result:** Success and Failure

![Windows Logon Audit Policy](screenshots/windows-logon-audit-policy.png)

## 5. Successful Authentication Simulation

To simulate a successful authentication attempt, I signed out and then back into the Windows endpoint using our LabAdmin account. 

The successful authentication occurred at approximately 6:48 PM according to the Windows endpoint.

## 6. Windows Event Log Investigation

I accessed Windows Event Viewer to locate the successful authentication event.

```text
Event Viewer > Windows Logs > Security
```

While investigating Event ID 4624, I initially encountered several events with a Logon Type of 5, which indicated service logons rather than interactive user logons.

To narrow down the search results, I created an XML filter that only displayed successful interactive logons.

### XML Filter

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">
      *[System[(EventID=4624)]]
      and
      *[EventData[Data[@Name='LogonType']='2']]
    </Select>
  </Query>
</QueryList>
```

This filter narrowed the Security event log from 15,350 events to 64, which allowed me to easily identify the successful authentication associated with the LabAdmin account.

### Windows Security Event ID 4624 Details

| Field | Observed Value |
| --- | --- |
| Event ID | 4624 |
| Log Name | Security |
| Task Category | Logon |
| Keywords | Audit Success |
| Computer | WIN10-ENDPOINT |
| Timestamp | December 13, 2026, 18:48:07 |
| Target Account | LabAdmin |
| Account Domain | WIN10-ENDPOINT |
| Logon Type | 2 |
| Logon ID | 0x410BB2 |
| Linked Logon ID | 0x410B92 |
| Process Name | C:\Windows\System32\svchost.exe |
| Source Network Address | 127.0.0.1 |
| Source Port | 0 |
| Logon Process | User32 |
| Authentication Package | Negotiate |
| Elevated Token | No |
| Key Length | 0 |

![Windows Security Event ID 4624](screenshots/windows-event-4624.png)

### Windows Security Event ID 4624 Analysis

- The Logon Type being 2 indicated that the authentication was an interactive logon.
- The source address of 127.0.0.1 indicated local activity generated from our endpoint.
- The target account was our local LabAdmin account.
- The elevated token field indicated that this particular logon session did not have an elevated token.
- The timestamp was consistent with the successful authentication event that we performed earlier on the endpoint.

## 7. Wazuh SIEM Detection

I then went to the Wazuh SIEM Threat Hunting interface to search for the authentication alert.

### Search Query

```text
data.win.system.eventID: "4624" AND data.win.eventdata.logonType: "2" AND data.win.eventdata.targetUserName: "LabAdmin"
```

The search returned four matching alerts within the one-hour time range. I narrowed it down by looking at the most recent alert and comparing its details with the Windows security event we located earlier.

### Wazuh Alert Details

| Field | Observed Value |
| --- | --- |
| Agent Name | WIN10-ENDPOINT |
| Windows Event ID | 4624 |
| Wazuh Rule ID | 60118 |
| Rule Level | 3 |
| Rule Description | Windows Workstation Logon Success |
| Target Username | LabAdmin |
| Logon Type | 2 |
| Source IP Address | 127.0.0.1 |
| Target Logon ID | 0x410bb2 |
| Elevated Token | %%1843 (No) |
| Matching Alerts | 4 |
| Dashboard Timestamp | December 13, 2026, approximately 21:48:08 |

![Wazuh Successful Authentication Detection](screenshots/wazuh-successful-authentication-detection.png)

### Event Correlation

| Field | Windows Event Viewer | Wazuh |
| --- | --- | --- |
| Target Account | LabAdmin | LabAdmin |
| Logon Type | 2 | 2 |
| Source Address | 127.0.0.1 | 127.0.0.1 |
| Logon ID | 0x410BB2 | 0x410bb2 |
| Elevated Token | No | %%1843 |

By matching the Logon ID, I was able to correlate the Windows logon session with the Wazuh alert. 

Although four alerts were returned, this investigation focused on the specific authentication event identified in Windows Event Viewer.

## 8. MITRE ATT&CK Framework Analysis

Wazuh associated the alert with the following MITRE ATT&CK technique:

| Property | Value |
| --- | --- |
| Technique ID | T1078 |
| Technique | Valid Accounts |
| Tactics Reported by Wazuh | Defense Evasion, Persistence, Privilege Escalation, Initial Access |

Reference: https://attack.mitre.org/techniques/T1078/

While attackers can abuse legitimate account credentials to gain access to systems, a successful authentication event does not necessarily indicate any malicious activity.

In this case, the authentication was intentionally performed using an authorized local account to simulate a successful authentication event.

## 9. Final Investigation Findings

| Property | Conclusion |
| --- | --- |
| Classification | Benign Positive |
| Root Cause | Authorized successful authentication |
| Activity Origin | Local Windows endpoint |
| Malicious Activity Confirmed | No |
| Account Compromise Identified | No |
| Containment Required | No |
| Remediation Required | No |
| Investigation Status | Closed |

## 10. Lessons Learned

- Investigating Windows Security Event ID 4624.
- Differentiating between the different Windows logon types.
- Creating XML filters in Windows Event Viewer.
- Correlating Windows security events with Wazuh alerts using Logon IDs.
- Evaluating different MITRE ATT&CK Framework classifications.

---

**Author:** Nicholas Marshall
