# SOC Investigation: Unauthorized Account Creation & Privilege Escalation

## Overview

This investigation analyzed Windows Security Event Logs in Splunk to identify unauthorized account management activity and privilege escalation.

The objective was to determine how a newly created account was established, identify the responsible user, uncover any password modification activity, and verify whether elevated privileges were assigned.

---

## Scenario

During routine account activity monitoring, a newly created user account was identified. An investigation was conducted to determine:

- Which account was created
- Who created the account
- The command used to create the account
- Password management activity associated with the account
- Group membership modifications
- Potential privilege escalation activity

---

## Tools Used

- Splunk Enterprise
- Windows Security Event Logs
- Sysmon
- MITRE ATT&CK Framework

---

## Skills Demonstrated

- Windows Security Event Log Analysis
- Splunk Search Processing Language (SPL)
- Account Management Monitoring
- Privilege Escalation Detection
- Process Creation Analysis
- Event Correlation
- Threat Hunting Methodology
- MITRE ATT&CK Mapping
- Security Investigation Documentation



## Investigation Walkthrough

## Step 1: Identify Newly Created Accounts

Windows Event ID **4720** was used to detect account creation activity.

### SPL Query

```spl
index=identity EventCode=4720
```

### Findings

| Field | Value |
|---------|---------|
| Created Account | sql_admin |
| Created By | administrator |
| Date & Time (UTC) | 2024-02-11 16:11:14 |

### Evidence

![Step 1 - Event ID 4720 Account Creation](https://github.com/user-attachments/assets/b9d6b41e-0351-4836-b347-a9d1669426ce)

---

## Step 2: Investigate Password Reset Activity

Windows Event ID **4724** was reviewed to identify password reset attempts associated with the account.

### SPL Query

```spl
index=identity EventCode=4724
```

### Findings

| Field | Value |
|---------|---------|
| Target Account | sql_admin |
| Performed By | administrator |
| Event Time (UTC) | 2024-02-11 16:11:14 |

### Evidence

![Step 2 - Event ID 4724 Password Reset Activity](https://github.com/user-attachments/assets/855cdae6-7270-4ee6-8b09-c13cf865db62)

---

## Step 3: Investigate Process Creation Activity

Windows Event ID **4688** was reviewed to identify administrative commands executed by the administrator account.

### SPL Query

```spl
index=identity EventCode=4688 administrator
earliest="02/11/2024:16:10:00"
latest="02/11/2024:16:12:00"
| table _time Process_Command_Line
```

### Findings

The following command was identified:

```cmd
net user sql_admin P@ssw0rd! /add
```

A second related command was executed shortly afterward:

```cmd
net localgroup Administrators sql_admin /ADD
```

### Analysis

The administrator account created a new local user account and subsequently added the account to the local Administrators group.

This activity represents privilege assignment and should be reviewed during any account management investigation.

### Evidence

![Step 3 - Event ID 4688 Process Creation Activity](https://github.com/user-attachments/assets/e02c3268-05ae-468b-a7b7-8513ae49351a)


---

## Step 4: Investigate Group Membership Changes

Windows Event ID **4732** was reviewed to identify security-enabled local group changes.

### SPL Query

```spl
index=identity EventCode=4732
```

### Findings

| Field | Value |
|---------|---------|
| Account Added | sql_admin |
| Group | Administrators |
| Group Domain | Builtin |

### Analysis

Event ID **4732** confirmed that **sql_admin** was successfully added to the local **Administrators** group.

This event validates the administrative command observed in Event ID 4688 and confirms that elevated privileges were assigned to the account. The addition of **sql_admin** to the Administrators group represents a successful privilege escalation event.


### Evidence

![Step 4 - Event ID 4732 Group Membership Change](https://github.com/user-attachments/assets/2535dbf5-b348-43f9-bd53-8eb46851c6ec)

## MITRE ATT&CK Mapping

| Tactic | Technique | ID | Evidence |
|----------|----------|----------|----------|
| Persistence | Create Account: Local Account | T1136.001 | Event ID 4720 and `net user sql_admin P@ssw0rd! /add` confirmed creation of a new local account. |
| Persistence | Account Manipulation | T1098 | Event ID 4732 confirmed modification of account permissions through group membership changes. |
| Privilege Escalation | Account Manipulation | T1098 | The account **sql_admin** was added to the local **Administrators** group, granting elevated privileges. |


### ATT&CK Analysis

The investigation identified the creation of a new local account (**sql_admin**) followed by assignment to the **Administrators** group.

The use of the `net user` command to create a local account aligns with **MITRE ATT&CK T1136.001 (Create Account: Local Account)**. MITRE notes that adversaries may create local accounts to maintain access to compromised systems.

The subsequent addition of the account to the **Administrators** group aligns with **MITRE ATT&CK T1098 (Account Manipulation)** because account permissions were modified to grant elevated access and administrative capabilities. This behavior is commonly associated with persistence and privilege escalation activities.

## Conclusion

The investigation confirmed that the account **sql_admin** was created by the **administrator** account and subsequently granted elevated privileges.

Analysis of Windows Security Event Logs identified account creation activity (Event ID 4720), password reset activity (Event ID 4724), process execution events (Event ID 4688), and group membership modifications (Event ID 4732). Correlating these events revealed that the account was created using the `net user` command and later added to the local **Administrators** group using the `net localgroup` command.

This investigation demonstrates how Splunk can be used to trace account management activity, validate privilege escalation events, and identify potentially unauthorized administrative actions within a Windows environment.
