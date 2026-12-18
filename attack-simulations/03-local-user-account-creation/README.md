# Lab 03 - Local User Account Creation Detection

## 1. The Overview

| Property | Details |
|---|---|
| Investigation ID | SOC-004 |
| Date | December 14, 2026 |
| Environment | SOC Home Lab |
| Endpoint | WIN10-ENDPOINT |
| SIEM | Wazuh |
| Investigation Status | Closed |
| Classification | Benign Positive |

During this lab, we simulated the creation of a local user account by an existing account to demonstrate the MITRE ATT&CK technique T1136.001 (Create Account: Local Account). This technique involves creating a new local account for the purpose of persistence.

The Wazuh alert provided evidence that the account was created, but there was no evidence of malicious persistence. Although the account creation was a simulation, in a real-world scenario, it would be the responsibility of the analyst to conduct further investigation and determine whether the account creation was authorized before making a decision on escalation.

Monitoring local account creation is important in cybersecurity because if an attacker gains access to a legitimate account and uses it to create a new one, and that new account flies under the radar, even if the attacker loses access to the original account, they may still have a doorway back into the system.

## 2. Our Objective

- Verify whether auditing was enabled for Windows account management.
- Simulate the creation of a local user account on our endpoint.
- Investigate Windows Event ID 4720.
- Detect local account creation through the Wazuh SIEM.
- Correlate the Windows event information with the Wazuh alert and cross-examine their findings.
- Evaluate the simulated activity using the MITRE ATT&CK framework and determine the technique used.
- Determine the appropriate alert classification based on the investigation findings.
- Remove the temporary account and confirm its deletion through Windows Event ID 4726.

## 3. Tools and Technologies

- VMware Workstation Pro
- Ubuntu Server
- Windows 10
- Wazuh SIEM
- Wazuh Agent
- Windows PowerShell
- Windows Event Viewer
- MITRE ATT&CK Framework


## 4. Account Management Auditing Verification

Before simulating the creation of a local user account, we needed to verify that the auditing policy was enabled. If the policy was only set to Failure, Windows would not generate an audit event for successful account creation.

To verify the auditing policy, we ran the following command in PowerShell as an administrator:

```powershell
auditpol /get /subcategory:"User Account Management"
```

**Result:** Success

The Success result indicates that Windows will generate security audit events for user account management activities. These events can then be collected by the Wazuh Agent and forwarded to the Wazuh SIEM.

Because the auditing policy was already set to Success, no changes to the policy were necessary.

![Windows Account Management Audit Policy](screenshots/windows-account-management-audit-policy.png)

## 5. Local User Account Creation Simulation

We created the temporary local account by running two commands inside an elevated PowerShell session on our Windows endpoint using our local account, LabAdmin.

To create the account, we ran the following command:

```powershell
net user SOC-TestUser * /add
```

We were prompted to create and confirm a password before the account was successfully created.

To verify whether the account creation was successful, we ran the following command:

```powershell
net user SOC-TestUser
```

The command confirmed that the account was successfully created, was active, and belonged to the local Users group. The newly created account was a standard local user account and did not inherit the administrative privileges of LabAdmin.

We created this account in our controlled lab environment to test our SIEM and gain hands-on experience with the process of detecting, investigating, and triaging local account creation activity.

![Local User Account Creation](screenshots/local-user-account-creation.png)

## 6. Windows Event Log Investigation

After successfully creating the local user account, I opened Windows Event Viewer and navigated to the Security logs and then sorted the events by time and located Windows Event ID 4720, which represents the successful creation of a user account.

By examining the event details, I identified LabAdmin as the account responsible for creating SOC-TestUser. I determined that the newly created account was a local account because the Account Domain matched the hostname of the Windows endpoint.

### Windows Event Details

| Field | Observed Value |
|---|---|
| Event ID | 4720 |
| Event Description | A user account was created |
| Date | December 14, 2026 |
| Time | 5:46:38 PM |
| Computer | WIN10-ENDPOINT |
| Subject Account | LabAdmin |
| Subject Domain | WIN10-ENDPOINT |
| Subject Logon ID | 0x410B92 |
| New Account | SOC-TestUser |
| New Account Domain | WIN10-ENDPOINT |
| Audit Result | Audit Success |

![Windows Security Event ID 4720](screenshots/windows-event-4720.png)

The Subject Logon ID acts as a temporary identifier for a specific logon session. I can use this identifier to correlate other Windows security events associated with the same logon session on the endpoint. One of the things I learned is that Logon IDs are only guaranteed to be unique between system restarts.

## 7. Wazuh SIEM Detection and Event Correlation

I located the account creation alert in Wazuh by navigating to the Threat Hunting section and searching for Windows Event ID 4720 within the last hour.

Using the following search query:

```
data.win.system.eventID: "4720"
```

The search returned one matching alert. The rule description indicated that a user account was enabled or created, and the alert was assigned a severity level of 8.

### Wazuh Alert Details

| Field | Observed Value |
|---|---|
| Agent Name | WIN10-ENDPOINT |
| Agent ID | 001 |
| Event ID | 4720 |
| Rule ID | 60109 |
| Rule Level | 8 |
| Rule Description | User account enabled or created |
| Matching Alerts | 1 |
| Search Time Range | Last 1 hour |

![Wazuh Local Account Creation Detection](screenshots/wazuh-local-account-creation-detection.png)

### Event Correlation

I compared the Subject Logon ID, Event ID, Subject Account, Target Account, and their respective domains between Windows Event Viewer and Wazuh and matched them together.

| Field | Windows Event Viewer | Wazuh |
|---|---|---|
| Event ID | 4720 | 4720 |
| Subject Account | LabAdmin | LabAdmin |
| Subject Domain | WIN10-ENDPOINT | WIN10-ENDPOINT |
| Subject Logon ID | 0x410B92 | 0x410b92 |
| Target Account | SOC-TestUser | SOC-TestUser |
| Target Domain | WIN10-ENDPOINT | WIN10-ENDPOINT |

By matching these fields, I was able to correlate the Windows security event with the Wazuh alert and verify that Wazuh successfully detected the local account creation.

## 8. MITRE ATT&CK Framework Analysis

The MITRE ATT&CK technique that Wazuh assigned to the alert was T1098 (Account Manipulation), which involves manipulating an existing account or its access.

### Wazuh MITRE ATT&CK Classification

| Field | Observed Value |
|---|---|
| Technique ID | T1098 |
| Technique | Account Manipulation |
| Tactic | Persistence |

The technique that I determined to be more accurate was T1136.001 (Create Account: Local Account). This technique involves local account creation for persistence, which is more in line with the simulation I performed.

### Analyst-Assessed MITRE ATT&CK Classification

| Field | Observed Value |
|---|---|
| Technique ID | T1136.001 |
| Technique | Create Account: Local Account |
| Tactic | Persistence |

An attacker may create a new account in the hope that the account creation goes unnoticed. If they lose access to the original compromised account, they may still have a doorway back into the system.

The difference between these two techniques is that T1098 involves manipulating existing accounts, whereas T1136.001 involves creating an entirely new local account.

The creation of an account does not inherently prove malicious persistence because the account creation could be part of a test or an authorized administrative activity. It is up to the analyst to conduct further investigation before making a decision on whether to escalate or close the alert.

## 9. Account Removal and Cleanup

I removed the temporary test account because leaving unnecessary accounts on a system can introduce potential security risks. Cleaning up after tests helps ensure that forgotten accounts do not remain active on the systems.

Using the following PowerShell command I removed the temporary local account:

```powershell
net user SOC-TestUser /delete
```
![Local User Account Removal](screenshots/local-user-account-removal.png)

I confirmed the deletion of SOC-TestUser account through Windows Event Viewer by locating Windows Event ID 4726, which represents the deletion of a user account.

### Account Deletion Event Details

| Field | Observed Value |
|---|---|
| Event ID | 4726 |
| Event Description | A user account was deleted |
| Date | December 14, 2026 |
| Time | 6:09:53 PM |
| Subject Account | LabAdmin |
| Subject Domain | WIN10-ENDPOINT |
| Subject Logon ID | 0x410B92 |
| Deleted Account | SOC-TestUser |
| Account Domain | WIN10-ENDPOINT |
| Audit Result | Audit Success |

![Windows Security Event ID 4726](screenshots/windows-event-4726.png)

The removal of the account was simply part of the lab cleanup. However, if this had not been a simulation and the account creation was determined to be unauthorized, disabling or removing the account could be necessary as part of the remediation process.

## 10. Final Investigation Findings

The root cause of the alert was the authorized creation of a temporary local user account, SOC-TestUser, by the LabAdmin account. The purpose of this lab was to simulate the process of detecting, investigating, and triaging local user account creation.

I classified the alert as a benign positive because it accurately detected an authorized test performed on the Windows endpoint. No evidence of malicious activity was identified during the investigation.

If this had been a real-world situation where the authorization of the account creation was unknown, further investigation would have been necessary before closing the alert.

### Final Investigation Summary

| Field | Findings |
|---|---|
| Investigation ID | SOC-004 |
| Root Cause | Authorized local user account creation |
| Responsible Account | LabAdmin |
| Created Account | SOC-TestUser |
| Classification | Benign Positive |
| Malicious Activity Identified | No |
| Containment Required | No |
| Incident Remediation Required | No |
| Lab Cleanup | Completed |
| Investigation Status | Closed |

## 11. Lessons Learned

- Verifying Windows account management auditing.
- Investigating Windows Event IDs 4720 and 4726.
- Correlating different Windows security events with Wazuh alerts.
- Evaluating MITRE ATT&CK techniques and determining whether the assigned techniques are accurate.
- Distinguishing between authorized account creation and malicious persistence.
- Performing post-simulation cleanup by removing accounts that will no longer be used.

---

**Author:** Nicholas Marshall
