# Lab 04 - Local Administrators Group Modification

## 1. The Overview

| Property | Details |
|---|---|
| Investigation ID | SOC-005 |
| Date | December 17, 2026 |
| Environment | SOC Home Lab |
| Endpoint | WIN10-ENDPOINT |
| SIEM | Wazuh |
| Investigation Status | Closed |
| Classification | Benign Positive |

During this lab I simulated what happens when an account with administrative privileges creates a new local user, SOC-Test, and then gives it administrative privileges by adding it to the local Administrators group.

Unauthorized modifications to the Administrators group are a security concern because if an attacker is able to elevate a standard user account to an administrator, they gain the ability to perform actions that a standard user would not normally be allowed to perform.

I classified the alert as a benign positive because the activity was part of an authorized lab simulation designed to detect and investigate changes to local groups in my lab environment.

## 2. Our Objective

- Verify that Windows auditing is enabled for Security Group Management events.
- Create a standard local user account.
- Add the standard user account to the local Administrators group.
- Investigate and understand Windows Event ID 4732.
- Compare how Wazuh's detection rules and severity levels differ between modifications to the Users and Administrators groups.
- Correlate Windows security events with Wazuh alerts.
- Use the MITRE ATT&CK framework to determine which technique best represents the simulated attack.
- Remove administrative privileges from the account and confirm their removal through Windows Event ID 4733.
- Clean up temporary accounts and simulate the removal of unauthorized accounts.

 ## 3. Tools and Technologies

- VMware Workstation Pro
- Ubuntu Server
- Windows 10
- Wazuh SIEM
- Wazuh Agent
- Windows PowerShell
- Windows Event Viewer
- MITRE ATT&CK Framework

## 4. Security Group Management Auditing

Before I ran the simulation, I had to verify that Windows was configured to log any modifications to security groups.

To do this I ran the command in an elevated PowerShell session:

```powershell
auditpol /get /subcategory:"Security Group Management"
```

**Result:** Success

The result showed me that Windows was able to record successful security group management activities in the Windows Security event log.

![Security Group Management Audit Policy](screenshots/windows-security-group-management-audit-policy.png)

## 5. Local User Creation and Privilege Modification

### Creating a Standard User Account

To create a new local user account, I opened an elevated PowerShell session and ran the following command:

```powershell
net user SOC-Test * /add
```

After creating the account, I ran the following command to verify its account information and group memberships:

```powershell
net user SOC-Test
```
The results confirmed that SOC-Test was a standard local user account and belonged to the Users group.

![Standard Local User Account](screenshots/local-user-before-privilege-escalation.png)

### Modifying Administrative Privileges

To give the account administrative privileges, I added the SOC-Test account to the local Administrators group with the following command:

```powershell
net localgroup Administrators SOC-Test /add
```

 Then I ran the previous verification command again:

```powershell
net user SOC-Test
```

The results confirmed that SOC-Test was now a part of both the Users and Administrators groups.

![Administrative Group Membership Modification](screenshots/local-user-after-privilege-escalation.png)

### Group Membership Comparison

| Property | Before Modification | After Modification |
|---|---|---|
| Account Name | SOC-Test | SOC-Test |
| Users Membership | Yes | Yes |
| Administrators Membership | No | Yes |
| Administrative Privileges | No | Yes |

## 6. Windows Event Log Investigation

I filtered the Windows Security event logs for Event ID 4732, which is the event that displays when a member is added to a security-enabled local group.

Inside of the event logs there were two matching events, which checks out because I created SOC-Test as a standard user and then added the same account to the Administrators group.

It's important to note that Windows Event ID 4732 does not distinguish between different levels of privileges. As long as an account is added to a security-enabled local group and the auditing is enabled, the event will be generated and viewable inside of the event viewer.

### Windows Security Event ID 4732 Comparison

| Field | Users Group Modification | Administrators Group Modification |
|---|---|---|
| Event ID | 4732 | 4732 |
| Date | December 17, 2026 | December 17, 2026 |
| Time | 4:29:43 PM | 4:34:10 PM |
| Computer | WIN10-ENDPOINT | WIN10-ENDPOINT |
| Subject Account | LabAdmin | LabAdmin |
| Subject Domain | WIN10-ENDPOINT | WIN10-ENDPOINT |
| Subject Logon ID | 0x410B92 | 0x410B92 |
| Member | SOC-Test | SOC-Test |
| Group Name | Users | Administrators |
| Group Domain | Builtin | Builtin |
| Keywords | Audit Success | Audit Success |

#### Users Group Modification

![Windows Event ID 4732 - Users Group](screenshots/windows-event-4732-standard-user.png)

#### Administrators Group Modification

![Windows Event ID 4732 - Administrators Group](screenshots/windows-event-4732-administrators.png)

## 7. Wazuh SIEM Detection and Event Correlation

 To find the alerts inside of the Wazuh SIEM I went to the Threat Hunting section, and filtered the search for Windows Event ID 4732, and set the time range to the last hour.

### Search Query

```text
data.win.system.eventID: "4732"
```

As expected, the search returned two matching alerts. The addition of SOC-Test to the Users group was given a severity level of 5, while the addition of the same account to the Administrators group was given a severity level of 12.

### Wazuh Alert Comparison

| Field | Users Group Modification | Administrators Group Modification |
|---|---|---|
| Agent Name | WIN10-ENDPOINT | WIN10-ENDPOINT |
| Windows Event ID | 4732 | 4732 |
| Rule ID | 60170 | 60154 |
| Rule Description | Users Group Changed | Administrators Group Changed |
| Rule Level | 5 | 12 |
| Dashboard Time | 7:29:43 PM | 7:34:09 PM |

![Wazuh Group Membership Modification Detection](screenshots/wazuh-group-membership-modification-detection.png)

The Administrators group modification received a higher severity level because of the potential security risks associated with granting an account administrative privileges.

It is important to note that severity score alone does not determine whether an activity is malicious because some activities that can trigger SIEM alerts may be authorized tests or legitimate administrative tasks.

### Event Correlation - Administrators Group Modification

To determine if the events matched, I compared the event details in Windows Event Viewer with the corresponding alert details in Wazuh.

| Field | Windows Event Viewer | Wazuh |
|---|---|---|
| Event ID | 4732 | 4732 |
| Subject Account | LabAdmin | LabAdmin |
| Subject Domain | WIN10-ENDPOINT | WIN10-ENDPOINT |
| Subject Logon ID | 0x410B92 | 0x410b92 |
| Target Group | Administrators | Administrators |
| Group Domain | Builtin | Builtin |

By matching these fields, I was able to confirm both the Windows security event and the Wazuh alert were the same event and that the group membership modification was successfully detected inside of our lab environment.

## 8. MITRE ATT&CK Framework Analysis

Wazuh assigned the following MITRE ATT&CK technique to the Administrators group alert:

| Property | Value |
|---|---|
| Technique ID | T1484 |
| Technique | Domain Policy Modification |
| Tactics Reported by Wazuh | Defense Evasion, Privilege Escalation |

After reading the framework and investigating myself, I felt as though the T1098.007 technique was more in line with the simulation I ran. My goal was to manipulate a user account's group membership as opposed to modifying any of the domain policies, which is why I determined that T1098.007 was a more accurate classification for this lab.

### Analyst-Assessed MITRE ATT&CK Classification

| Property | Value |
|---|---|
| Technique ID | T1098.007 |
| Technique | Additional Local or Domain Groups |
| Parent Technique | Account Manipulation |
| Tactics | Persistence, Privilege Escalation |

But why even do this simulation? Attackers can benefit from modifying administrative group memberships because it increases their capabilities on a compromised system. Granting an account administrative privileges allows an attacker to perform actions that would not normally be permitted under a standard user account. By running this simulation, I can be better equipped to identify and investigate this type of threat if I ever encounter it in my career.

### MITRE ATT&CK References

- [T1484 - Domain Policy Modification](https://attack.mitre.org/techniques/T1484/)
- [T1098.007 - Additional Local or Domain Groups](https://attack.mitre.org/techniques/T1098/007/)

## 9. Account Removal and Cleanup

After completing my investigation, I removed SOC-Test from the local Administrators group. I did this to gain experience with removing unnecessary administrative privileges, which could be part of remediating a compromised account in a real-world situation.

### Removing Administrative Privileges

```powershell
net localgroup Administrators SOC-Test /delete
```
![Administrative Group Membership Removal](screenshots/local-administrators-membership-removal.png)

After running the command, I looked at Windows Event ID 4733 which represents the removal of a member from a security-enabled local group. I used this event to verify that SOC-Test user was successfully removed from the Administrators group before eventually deleting the account.

### Windows Event ID 4733 Details

| Field | Observed Value |
|---|---|
| Event ID | 4733 |
| Event Description | A member was removed from a security-enabled local group |
| Date | December 17, 2026 |
| Time | 4:55:58 PM |
| Computer | WIN10-ENDPOINT |
| Subject Account | LabAdmin |
| Subject Domain | WIN10-ENDPOINT |
| Subject Logon ID | 0x410B92 |
| Removed Member | SOC-Test |
| Target Group | Administrators |
| Group Domain | Builtin |
| Keywords | Audit Success |

![Windows Event ID 4733](screenshots/windows-event-4733.png)

### Deleting the Temporary Account

To delete the user I ran this command and concluded the cleanup of my lab environment.

```powershell
net user SOC-Test /delete
```
![Temporary Local Account Deletion](screenshots/local-test-account-deletion.png)

## 10. Final Investigation Findings

### Final Investigation Summary

| Property | Conclusion |
|---|---|
| Investigation ID | SOC-005 |
| Root Cause | Authorized local group membership modifications |
| Responsible Account | LabAdmin |
| Modified Account | SOC-Test |
| Classification | Benign Positive |
| Malicious Activity Identified | No |
| Containment Required | No |
| Incident Remediation Required | No |
| Lab Cleanup | Completed |
| Investigation Status | Closed |

## 11. Lessons Learned

- Understanding how to audit Security Group Management activity in Windows.
- Learning about Windows Event IDs 4732 and 4733.
- Managing local Administrators group memberships.
- Understanding the differences in Wazuh's alert severity levels.
- Correlating Windows security events with Wazuh alerts.
- Evaluating and classifying simulated attack techniques using the MITRE ATT&CK framework.
- Cleaning up unnecessary administrative privileges and temporary accounts simulating real world remediation.

---

**Author:** Nicholas Marshall
