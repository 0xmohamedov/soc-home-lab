# Wazuh Ubuntu Detection Rules

Custom Wazuh rules for Ubuntu (Linux) endpoints, mapped to MITRE ATT&CK. Built and tested in a home SOC lab.

| | |
|---|---|
| Wazuh | 4.14.7 (all-in-one) |
| Endpoint | Ubuntu agent with `sshd`, `auditd` and file integrity monitoring |
| Rule IDs | `100100`-`100104` |
| Rules | 5 |
| Rule file | `local_rules.xml` |

> **TODO:** add the Ubuntu version of the agent, and change the file name if you moved these rules to their own file.

## Contents

1. [How the groups work](#1-how-the-groups-work)
2. [Rule index](#2-rule-index)
3. [Parent rules used](#3-parent-rules-used)
4. [Prerequisites](#4-prerequisites)
5. [Rule details and tests](#5-rule-details-and-tests)
6. [Tuning](#6-tuning)
7. [Install](#7-install)
8. [ID ranges](#8-id-ranges)
9. [Notes](#9-notes)

---

## 1. How the groups work

A Wazuh **group** is a tag. Tags make rules easy to find, filter and chain. This ruleset uses them in two places.

**File-level group.** The `<group name="...">` wrapper at the top of the file. Every rule inside gets these tags.

```xml
<group name="local,custom_detection,">
  ...rules...
</group>
```

**Rule-level group.** The `<group>` line inside one rule. It describes what that rule detects.

```xml
<rule id="100103" level="11">
  ...
  <group>persistence,</group>
</rule>
```

Both kinds end up in the alert field `rule.groups`.

### 1.1 File-level groups

| Group | Meaning | Rules |
|---|---|---|
| `local` | Wazuh convention for custom rules | All 5 |
| `custom_detection` | Marks every rule written in this project. Filter on it to see "my detections" only | All 5 |

### 1.2 Rule-level groups (detection categories)

| Group | What it means | Rules inside |
|---|---|---|
| `brute_force` | Many failed attempts in a short time | `100100`, `100101` |
| `authentication_failures` | Failed login activity | `100100`, `100101` |
| `suspicious_login` | A login that follows suspicious activity | `100102` |
| `persistence` | Ways to survive a reboot or run again later | `100103` |
| `exfiltration` | Tools used to move data out | `100104` |

### 1.3 Using groups

In the Wazuh dashboard (Threat Hunting, Events):

```
rule.groups:"custom_detection"          all rules from this project
rule.groups:"brute_force"               both SSH brute force rules
rule.groups:"persistence" and rule.level >= 10
```

---

## 2. Rule index

| ID | Level | Detects | MITRE | Groups |
|---|---|---|---|---|
| `100100` | 10 | SSH brute force, valid users (6 failures in 2 min, same source IP) | T1110.001 | `brute_force`, `authentication_failures` |
| `100101` | 10 | SSH brute force, invalid users (6 failures in 2 min, same source IP) | T1110.001 | `brute_force`, `authentication_failures` |
| `100102` | 14 | SSH login success after a brute force (within 5 min, same source IP) | T1078 | `suspicious_login` |
| `100103` | 11 | Persistence file changed: cron, `authorized_keys`, systemd units | T1053.003, T1098.004, T1543.002 | `persistence` |
| `100104` | 9 | Possible exfiltration tool run: `rclone`, `scp`, `nc`, `ncat`, `ftp`, `sftp` | T1048 | `exfiltration` |

---

## 3. Parent rules used

Each custom rule builds on a built-in Wazuh rule.

| Custom rule | Hooks onto | What the parent matches |
|---|---|---|
| `100100` | `5760` (counted with `if_matched_sid`) | `sshd`: authentication failed (the final alert for a failed password) |
| `100101` | `5710` (counted with `if_matched_sid`) | `sshd`: login attempt using a non-existent user |
| `100102` | `5715` (`if_sid`) and `100100` (`if_matched_sid`) | `sshd`: authentication success, after rule 100100 fired |
| `100103` | `550`, `554` (`if_sid`) | File integrity monitoring: file modified (550), file added (554) |
| `100104` | `80792`, `92603` (`if_sid`) | auditd command execution |

> **TODO:** describe what rule `92603` matches in your Wazuh version.

Why `5760` and not `5716`: for a failed SSH password, rule `5716` matches first but the final alert is the child rule `5760`. Counting `5716` counts nothing.

---

## 4. Prerequisites

### 4.1 SSH

```bash
sudo apt update
sudo apt install -y openssh-server auditd
sudo systemctl enable --now ssh auditd
```

The tests use password login. Check it is allowed:

```bash
sudo sshd -T | grep -i passwordauthentication
```

### 4.2 auditd key (rule 100104)

Wazuh's built-in audit command rule only recognises the audit key `audit-wazuh-c`. Any other key and rule 100104 never fires.

```bash
echo '-a always,exit -F arch=b64 -S execve -k audit-wazuh-c' | sudo tee /etc/audit/rules.d/wazuh.rules
sudo augenrules --load
sudo auditctl -l
```

`auditctl -l` must show `key=audit-wazuh-c`.

The rule logs every program that starts. It makes the lab noisy. Narrow it once the tests pass.

### 4.3 Agent configuration (rules 100103 and 100104)

In `/var/ossec/etc/ossec.conf` on the agent, before the closing `</ossec_config>`:

```xml
<syscheck>
  <directories realtime="yes" check_all="yes">/etc/cron.d,/etc/cron.daily,/var/spool/cron,/etc/systemd/system,/root/.ssh,/home</directories>
</syscheck>

<localfile>
  <log_format>audit</log_format>
  <location>/var/log/audit/audit.log</location>
</localfile>
```

Restart: `sudo systemctl restart wazuh-agent`

SSH logs (`/var/log/auth.log`) are collected by the default agent configuration.

---

## 5. Rule details and tests

Read the alerts in **Threat Hunting → Events** with the filter `rule.id:<ID>`.

### 100100: SSH brute force, valid users
- **Level 10, T1110.001.**
- **Logic:** `if_matched_sid 5760`, `frequency="6"`, `timeframe="120"`, `same_srcip`.
- **Test:** run the command twice within 2 minutes, typing a wrong password at all 3 prompts each time:
  ```bash
  ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password $USER@localhost
  ```
- **Expected:** `5760` six times, then `100100`.
- **Note:** the source IP is `127.0.0.1` for a local test. Repeat from another machine for a realistic source.

### 100101: SSH brute force, invalid users
- **Level 10, T1110.001.**
- **Logic:** `if_matched_sid 5710`, `frequency="6"`, `timeframe="120"`, `same_srcip`.
- **Test:** run three times, typing any wrong password at each prompt:
  ```bash
  ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password fakeuser@localhost
  ```
- **Expected:** `5710` alerts, then `100101`.

### 100102: SSH login success after brute force
- **Level 14, T1078.**
- **Logic:** `if_sid 5715` (login success) and `if_matched_sid 100100` within `timeframe="300"`, same source IP.
- **Test:** within 5 minutes of the 100100 alert, log in with the **correct** password:
  ```bash
  ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password $USER@localhost
  exit
  ```
- **Expected:** `5715`, then `100102`.
- **Note:** only the source IP has to match the failures. The user does not.

### 100103: persistence file changed
- **Level 11, T1053.003, T1098.004, T1543.002.**
- **Logic:** `if_sid 550,554` and the changed path matches `(cron|authorized_keys|/etc/systemd/system/)`.
- **Test:**
  ```bash
  echo "* * * * * root id" | sudo tee /etc/cron.d/test
  ```
- **Expected:** `554` (file added), then `100103`. The file also appears in **Endpoint Security → File Integrity Monitoring**.
- **Cleanup:** `sudo rm /etc/cron.d/test`

### 100104: possible exfiltration tool
- **Level 9, T1048.**
- **Logic:** `if_sid 80792,92603` and `audit.command` matches `^(rclone|scp|nc|ncat|ftp|sftp)$`.
- **Test:**
  ```bash
  scp /etc/hostname $USER@localhost:/tmp/
  ```
- **Expected:** `80792` (audit command), then `100104`.
- **Cleanup:** `rm -f /tmp/hostname`

> **TODO:** add screenshots of one alert per rule (rule ID, level, agent, MITRE tag), for example in a `docs/` folder.

---

## 6. Tuning

| Rule | Common false positive | Fix |
|---|---|---|
| `100100`, `100101` | A user mistyping a password | Raise `frequency` to 8 to 10 |
| `100102` | A real user logging in soon after their own typos | Keep it. Review each alert |
| `100103` | `apt` updates touching cron files | Exclude the known path with `<field name="file" negate="yes">` |
| `100104` | An admin using `scp` | Exclude the admin account through `audit.auid` |

After every change: validate, restart, and re-run the test.

---

## 7. Install

1. Copy the rules to the manager: `/var/ossec/etc/rules/`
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

## 8. ID ranges

| Range | Use |
|---|---|
| `100100`-`100149` | Ubuntu rules (this folder). `100100`-`100104` in use |
| `100200`-`100299` | Windows rules |
| `100300`-`100399` | FortiGate (reserved) |
| `100400`-`100499` | Suricata (reserved) |

Earlier versions of these rules used `100115`, `100110` and `100114`. They are now `100101`, `100103` and `100104`.

---

## 9. Notes

- **Anchors.** These rules hook onto built-in rules with `if_sid` and `if_matched_sid`. They do not use `<decoded_as>`.
- **Level scale used here:** 9 to 11 = review today, 14 = investigate now.
- **Localhost tests** show source IP `127.0.0.1`. That is expected.

> **TODO:** license, author, and a link to the Windows rules README.
