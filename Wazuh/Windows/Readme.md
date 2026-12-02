
# Wazuh Windows Detection Rules

Custom Wazuh rules for Windows endpoints, mapped to MITRE ATT&CK. Built and tested in a home SOC lab.

| | |
|---|---|
| Wazuh | 4.14.7 (all-in-one) |
| Endpoint | Windows 10 agent |
| Rule IDs | `100200`-`100205`, `100210`-`100213`, `100220`-`100222` |
| Rules | 13 |
| Rule files | `windows_powershell.xml` (`100220`-`100222`) and the files holding `100200`-`100205` and `100210`-`100213` |

> **TODO:** replace the last row with the exact file names in your repo.

## Contents

1. [How the groups work](#1-how-the-groups-work)
2. [Rule index](#2-rule-index)
3. [Prerequisites](#3-prerequisites)
4. [Rule details and tests](#4-rule-details-and-tests)
5. [Tuning](#5-tuning)
6. [Install](#6-install)
7. [ID ranges](#7-id-ranges)
8. [Notes](#8-notes)

---

## 1. How the groups work

A Wazuh **group** is a tag. Tags make rules easy to find, filter and chain. This ruleset uses them in two places.

**File-level group.** The `<group name="...">` wrapper at the top of each file. Every rule in the file gets these tags.

```xml
<group name="local,custom_detection,windows,">
  ...rules...
</group>
```

**Rule-level group.** The `<group>` line inside one rule. It describes what that rule detects.

```xml
<rule id="100203" level="8">
  ...
  <group>persistence,</group>
</rule>
```

Both kinds end up in the alert field `rule.groups`.

### 1.1 File-level groups

| Group | Meaning | Rules |
|---|---|---|
| `local` | Wazuh convention for custom rules | All 13 |
| `custom_detection` | Marks every rule written in this project. Filter on it to see "my detections" only | All 13 |
| `windows` | Platform tag. Also the group the rules hook onto with `<if_group>windows</if_group>` | All 13 |

> **TODO:** confirm that `windows_powershell.xml` and the other files all use the same wrapper `local,custom_detection,windows,`.

### 1.2 Rule-level groups (detection categories)

| Group | What it means | Rules inside |
|---|---|---|
| `authentication_failures` | Failed logon activity | `100200`, `100201`, `100210` |
| `brute_force` | Many failures in a short time | `100201` |
| `persistence` | Ways to survive a reboot or run again later | `100203`, `100205`, `100212` |
| `privilege_escalation` | Gaining administrator rights | `100204` |
| `defense_evasion` | Hiding activity or weakening logging | `100202`, `100211` |
| `lateral_movement` | Moving between systems | `100213` |
| `powershell` | Any PowerShell-based detection | `100220`, `100221`, `100222` |
| `module_logging` | PowerShell Module Logging events (4103) | `100220` |
| `script_block` | PowerShell Script Block Logging events (4104) | `100221` |
| `suspicious_download` | Commands that download content | `100220` |
| `url_detection` | A watched URL appears in a script | `100221` |
| `discovery` | Information gathering about the system | `100222` |
| `transcription` | PowerShell transcript files | `100222` |

### 1.3 Using groups

In the Wazuh dashboard (Threat Hunting, Events):

```
rule.groups:"custom_detection"          all rules from this project
rule.groups:"persistence"               every persistence rule
rule.groups:"powershell" and rule.level >= 8
```

Inside a rule:

```xml
<if_group>windows</if_group>            run after any rule that carries the windows group
<if_matched_group>authentication_failures</if_matched_group>   count events of that group over time
```

---

## 2. Rule index

| ID | Level | Detects | Source event | MITRE | Groups |
|---|---|---|---|---|---|
| `100200` | 5 | Failed logon (helper for 100201) | Security 4625 | T1110 | `authentication_failures` |
| `100201` | 10 | Brute force: 6 failures in 2 min, same source | Rule 100200, counted | T1110 | `brute_force`, `authentication_failures` |
| `100202` | 12 | Security log cleared | Security 1102 | T1070.001 | `defense_evasion` |
| `100203` | 8 | New local user account | Security 4720 | T1136.001 | `persistence` |
| `100204` | 12 | Member added to local Administrators | Security 4732 | T1098 | `privilege_escalation` |
| `100205` | 9 | New service installed | System 7045 | T1543.003 | `persistence` |
| `100210` | 8 | Account locked out | Security 4740 | T1110 | `authentication_failures` |
| `100211` | 12 | Audit policy changed | Security 4719 | T1562.002 | `defense_evasion` |
| `100212` | 9 | Scheduled task created | Security 4698 | T1053.005 | `persistence` |
| `100213` | 7 | RDP logon (logon type 10) | Security 4624 | T1021.001 | `lateral_movement` |
| `100220` | 10 | PowerShell download command | PowerShell 4103 | T1059.001, T1105 | `powershell`, `module_logging`, `suspicious_download` |
| `100221` | 7 | Script block with a watched URL | PowerShell 4104 | T1059.001 | `powershell`, `script_block`, `url_detection` |
| `100222` | 8 | Defender configuration discovery | Transcript file | T1518.001 | `powershell`, `discovery`, `transcription` |

---

## 3. Prerequisites

### 3.1 Windows auditing

Run in an **administrator PowerShell**. Windows writes events 4625, 4624, 4720, 4732, 4740, 4719 and 4698 only when auditing is on.

```powershell
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable
```

Events 1102 and 7045 are logged by default.

### 3.2 Agent event channels

In `C:\Program Files (x86)\ossec-agent\ossec.conf`, the agent must read these channels:

```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>

<localfile>
  <location>System</location>
  <log_format>eventchannel</log_format>
</localfile>

<localfile>
  <location>Microsoft-Windows-PowerShell/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart after changes: `Restart-Service -Name wazuh`

### 3.3 PowerShell logging (rules 100220 to 100222)

Group Policy (`gpedit.msc`): **Computer Configuration → Administrative Templates → Windows Components → Windows PowerShell**

| Policy | Setting | Produces |
|---|---|---|
| Turn on Module Logging | Enabled, module names `*` | Event 4103 |
| Turn on PowerShell Script Block Logging | Enabled | Event 4104 |
| Turn on PowerShell Transcription | Enabled, set an output directory | Transcript files |

Rule `100222` reads the transcript files, so the agent must collect that folder:

```xml
<localfile>
  <location>C:\PSTranscripts\*\*.txt</location>
  <log_format>syslog</log_format>
</localfile>
```

> **TODO:** replace the path with the output directory you configured. The rule matches file paths containing `PSTranscripts`.

---

## 4. Rule details and tests

Run tests in an administrator PowerShell on the lab VM only. Read the alerts in **Threat Hunting → Events** with the filter `rule.id:<ID>`.

### Authentication

#### 100200: failed logon
- **Level 5, T1110.** Event 4625.
- **Logic:** `if_group windows` and `win.system.eventID` = 4625.
- **Role:** helper. Rule 100201 counts these.

#### 100201: Windows brute force
- **Level 10, T1110.** 6 failures in 120 s from the same `win.eventdata.ipAddress`.
- **Logic:** `if_matched_sid 100200` with `frequency="6"`, `timeframe="120"`, `same_field`.
- **Test:**
  ```powershell
  1..8 | ForEach-Object { net use '\\localhost\IPC$' /user:fakeuser WrongPass123 2>$null }
  ```
- **Expected:** `100200` six times, then `100201`.
- **Note:** for a local test the source field can be `::1` or empty. The rule needs the same value each time.

#### 100210: account locked out
- **Level 8, T1110.** Event 4740.
- **Test:**
  ```powershell
  net user locktest P@ssw0rd123! /add
  net accounts /lockoutthreshold:3
  1..4 | ForEach-Object { net use '\\localhost\IPC$' /user:locktest WrongPass123 2>$null }
  ```
- **Cleanup:**
  ```powershell
  net accounts /lockoutthreshold:0
  net user locktest /delete
  ```

### Persistence and privilege escalation

#### 100203: new local user
- **Level 8, T1136.001.** Event 4720.
- **Test:** `net user testuser P@ssw0rd123! /add`
- **Cleanup:** `net user testuser /delete`

#### 100204: member added to local Administrators
- **Level 12, T1098.** Event 4732 with target group `Administrators`.
- **Logic:** also checks `win.eventdata.targetUserName` with `(?i)^administrators$`.
- **Test:** `net localgroup Administrators testuser /add`
- **Cleanup:** `net localgroup Administrators testuser /delete`

#### 100205: new service installed
- **Level 9, T1543.003.** Event 7045 (System channel).
- **Test:** `sc.exe create TestSvc binPath= "C:\Windows\System32\cmd.exe"`
- **Cleanup:** `sc.exe delete TestSvc`

#### 100212: scheduled task created
- **Level 9, T1053.005.** Event 4698. Needs "Other Object Access Events" auditing.
- **Test:** `schtasks /create /tn TestTask /tr cmd.exe /sc once /st 23:59`
- **Cleanup:** `schtasks /delete /tn TestTask /f`

### Defense evasion

#### 100202: Security log cleared
- **Level 12, T1070.001.** Event 1102.
- **Test (run last, it wipes the log):** `wevtutil cl Security`
- **Note:** the user name may be blank in the description, because event 1102 stores it under a different field path. The alert is still valid.

#### 100211: audit policy changed
- **Level 12, T1562.002.** Event 4719.
- **Test:**
  ```powershell
  auditpol /set /subcategory:"Logon" /failure:disable
  auditpol /set /subcategory:"Logon" /failure:enable
  ```

### Lateral movement

#### 100213: RDP logon
- **Level 7, T1021.001.** Event 4624 with `win.eventdata.logonType` = 10.
- **Test:** open a Remote Desktop session to the VM from another machine.
- **Note:** fires on every RDP logon. Raise the level or add a source-IP exclusion if that is normal in your network.

### PowerShell

#### 100220: suspicious PowerShell download command
- **Level 10, T1059.001 and T1105.** Event 4103 (Module Logging) in the `Microsoft-Windows-PowerShell/Operational` channel.
- **Logic:** payload matches `(?i)(Invoke-WebRequest|Start-BitsTransfer|DownloadString|DownloadFile|Net\.WebClient)`.
- **Test:**
  ```powershell
  Invoke-WebRequest -Uri https://example.com -UseBasicParsing | Out-Null
  ```

#### 100221: script block with a watched URL
- **Level 7, T1059.001.** Event 4104 (Script Block Logging).
- **Logic:** script block text matches `(?i)https://example\.com`.
- **Test:** the same command as 100220.
- **Note:** `example.com` is the lab test pattern. For real use, replace it with a watchlist of domains or patterns you care about.

#### 100222: Defender configuration discovery
- **Level 8, T1518.001.** PowerShell transcript file lines.
- **Logic:** no parent rule. Matches the file location `PSTranscripts` and the text `Get-MpPreference`.
- **Test:** run `Get-MpPreference` in a PowerShell session with transcription enabled.
- **Needs:** the transcript folder collected by the agent (section 3.3).

> **TODO:** add screenshots of one alert per rule (rule ID, level, agent, MITRE tag), for example in a `docs/` folder.

---

## 5. Tuning

| Rule | Common false positive | Fix |
|---|---|---|
| `100200`, `100201`, `100210` | A user mistyping, or a service with an old password | Raise `frequency` to 8 to 10 |
| `100203`, `100204`, `100212` | IT staff working through a normal process | Exclude the known admin account (below) |
| `100205` | Software installs and Windows updates | Exclude known vendor paths on `win.eventdata.imagePath` |
| `100202` | Planned log maintenance | Keep the rule. Document the approved change |
| `100213` | Normal remote administration | Exclude known source IPs |
| `100220`, `100221` | Admin scripts that download content | Exclude known script paths or users |

Example exclusion, added inside a rule:

```xml
<field name="win.eventdata.subjectUserName" negate="yes">^it-admin$</field>
```

After every change: validate, restart, and re-run the test.

---

## 6. Install

1. Copy the rule files to the manager: `/var/ossec/etc/rules/`
2. Validate:
   ```bash
   sudo /var/ossec/bin/wazuh-analysisd -t
   ```
3. Restart:
   ```bash
   sudo systemctl restart wazuh-manager
   ```

Make sure each rule ID appears in only one file. A duplicate ID stops the manager from starting.

---

## 7. ID ranges

| Range | Use |
|---|---|
| `100100`-`100149` | Ubuntu rules |
| `100200`-`100299` | Windows rules (this folder) |
| `100300`-`100399` | FortiGate (reserved) |
| `100400`-`100499` | Suricata (reserved) |

Windows blocks in use: `100200`-`100205` (core), `100210`-`100213` (extra), `100220`-`100222` (PowerShell).

---

## 8. Notes

- **Anchors.** These rules hook onto the built-in `windows` group with `<if_group>windows</if_group>`. In this lab `<decoded_as>` did not match the Windows events, so it is not used.
- **Same group name.** The rule files are themselves tagged `windows`, so the rules can also act as parents of each other. This works. If a rule behaves oddly, test it in **Server management → Ruleset Test**.
- **Level scale used here:** 5 = look at it, 7 to 10 = review today, 12 = investigate now.

> **TODO:** license, author, and a link to the Ubuntu rules README.
