# SOC Home Lab

A segmented security operations lab built on VirtualBox. A **FortiGate** perimeter firewall separates an outside attacker, a user network (`lan`) and a monitoring network (`soc`). **Wazuh** (SIEM) and **Suricata** (IDS) watch Windows and Linux endpoints plus a Windows Server domain controller, while an external **Kali** machine runs a realistic attack chain through an exposed RDP service.

The goal is the full SOC loop: **attack, detect, triage, respond, document.**

> Status: work in progress. See [Project status](#project-status) for what is finished.
> Everything here runs in an isolated lab. Attacks are only ever run against my own VMs.

---

## Architecture

```mermaid
flowchart TB
    Kali["Kali Linux<br/>external attacker"] -->|"RDP 3389 (DNAT)"| FG["FortiGate-VM<br/>port1 WAN"]
    FG -->|port2| LAN
    FG -->|port3| SOC

    subgraph LAN["lan - 192.168.10.0/24"]
        W10["Windows 10<br/>DNAT target + agent"]
        DC["Windows Server<br/>AD DS + agent"]
        LX["Linux VM<br/>agent"]
    end

    subgraph SOC["soc - 192.168.20.0/24"]
        SUR["Suricata<br/>sniffs lan"]
        WAZ["Wazuh server<br/>SIEM + dashboard"]
    end

    W10 -.->|agent logs| WAZ
    DC -.->|agent logs| WAZ
    LX -.->|agent logs| WAZ
    SUR -->|eve.json| WAZ
    FG -.->|syslog| WAZ
```

**Attack path:** Kali, then port1 (DNAT), then Windows 10, then lateral movement toward the domain controller and the `soc` segment, observed by Suricata and Wazuh.

---

## Why this design

- **Kali sits outside.** A real attacker does not start inside the network. Exposing RDP through a DNAT rule mirrors one of the most common real-world initial access methods.
- **Two internal zones.** `lan` holds the "business" machines. `soc` holds the defenders' tooling, so a compromised endpoint cannot talk to it except through firewall policy.
- **One firewall policy per purpose.** Every allowed flow is deliberate and logged, which also gives Wazuh useful firewall telemetry.

---

## Components

| VM | Role | Network | Notes |
|----|------|---------|-------|
| FortiGate-VM 8.0.2 | Perimeter firewall, DNAT, logging | port1 WAN, port2 lan, port3 soc | 1 vCPU, 2 GB RAM, evaluation license |
| Wazuh server 4.14 | SIEM, dashboard, rules | soc | Ubuntu Server 24.04 |
| Suricata | Network IDS | sniff NIC on lan, management on soc | Alerts shipped to Wazuh as eve.json |
| Windows 10 | User endpoint, RDP target | lan | Wazuh agent + Sysmon |
| Windows Server | Active Directory domain controller | lan | Wazuh agent + Sysmon |
| Linux VM | Server endpoint | lan | Wazuh agent |
| Kali Linux | External attacker | wan | Kept off the real home network |

Rough RAM budget if every VM runs at once: about 24 to 28 GB. Run subsets on smaller hosts.

---

## Network and addressing

| Network | Subnet | Gateway | Static range | DHCP pool |
|---------|--------|---------|--------------|-----------|
| lan | 192.168.10.0/24 | 192.168.10.1 (FortiGate port2) | .2 to .99 | .100 to .200 |
| soc | 192.168.20.0/24 | 192.168.20.1 (FortiGate port3) | all static | none |

Planned static hosts:

| Host | Address |
|------|---------|
| Windows Server (DC) | 192.168.10.10 |
| Windows 10 | 192.168.10.50 |
| Linux VM | 192.168.10.60 |
| Wazuh server | 192.168.20.10 |
| Suricata (management) | 192.168.20.20 |

VirtualBox settings that matter:
- Internal network names are case-sensitive. This lab uses lowercase `lan` and `soc` everywhere.
- Adapter type: Intel PRO/1000 MT Desktop.
- Promiscuous mode "Allow All" on the FortiGate lan/soc adapters and on Suricata's sniffing adapter.

---

## Firewall policy summary

| Policy | Direction | Purpose |
|--------|-----------|---------|
| lan-to-internet | lan to port1, NAT | Normal outbound access, logged |
| wan-to-win10-rdp | port1 to lan via DNAT | The intentional exposure: TCP 3389 to Windows 10 |
| lan-to-soc-agents | lan to soc | Wazuh agent traffic, TCP 1514 and 1515, to the Wazuh server only |
| fortigate-syslog | FortiGate to soc | Syslog to Wazuh, UDP 514 |
| default | everything else | Denied |

Sample configuration (sanitized):

```
config system interface
edit port2
set mode static
set ip 192.168.10.1 255.255.255.0
set allowaccess ping https ssh
set alias lan
next
edit port3
set mode static
set ip 192.168.20.1 255.255.255.0
set allowaccess ping
set alias soc
next
end

config firewall vip
edit "rdp-to-win10"
set extintf port1
set portforward enable
set mappedip 192.168.10.50
set extport 3389
set mappedport 3389
set protocol tcp
next
end
```

---

## Attack scenario and detection plan

| Phase | MITRE ATT&CK | Data source | What I expect to detect |
|-------|--------------|-------------|--------------------------|
| Reconnaissance | T1595 Active Scanning, T1046 Network Service Discovery | Suricata, FortiGate traffic logs | Port scan from the outside |
| Initial access | T1133 External Remote Services, T1110 Brute Force | Windows 4625 failures, FortiGate logs | Burst of failed RDP logons from one source |
| Valid accounts | T1078 Valid Accounts, T1021.001 RDP | Windows 4624 (logon type 10) | Successful RDP logon after repeated failures |
| Discovery | T1087 Account Discovery | Sysmon process creation | Enumeration commands from the new session |
| Credential access | T1558.003 Kerberoasting, T1003 Credential Dumping | Windows 4769 on the DC, Sysmon | Unusual service ticket requests |
| Persistence | T1547.001 Run Keys, T1053.005 Scheduled Task | Sysmon, Wazuh FIM | New autorun entries or tasks |

Attacks are generated manually with Kali tools and with Atomic Red Team tests, then each one is checked against what Wazuh actually raised.

Custom Wazuh rules live in `wazuh/rules/` and each rule is tagged with its MITRE technique.

---

## Repository layout

```
soc-home-lab/
  README.md
  docs/
    topology.png          architecture diagram
    incident-report-01.md first end-to-end write-up
    screenshots/
  fortigate/
    config-sanitized.conf interfaces, DHCP, policies, DNAT
  wazuh/
    rules/                custom detection rules
    decoders/             FortiGate and custom decoders
    ossec-notes.md        agent and manager changes
  suricata/
    suricata.yaml         notable changes only
  attack-scenarios/
    scenario-01-rdp.md    commands, expected alerts
```

---

## Build order

1. Create the VirtualBox internal networks `lan` and `soc`.
2. Import the FortiGate-VM, set its adapters, and activate its evaluation license.
3. Configure FortiGate interfaces, DHCP and the first policy.
4. Move the Wazuh server onto `soc` with a static IP.
5. Add the Windows, Windows Server and Linux VMs on `lan`, then install the Wazuh agents.
6. Add Suricata with one sniffing NIC on `lan`.
7. Forward FortiGate syslog and Suricata eve.json into Wazuh.
8. Add the Kali attacker and the DNAT policy.
9. Run the scenarios, write detections, document the results.

---

## Lessons learned

- FortiGate-VM imports into VirtualBox even though VirtualBox is not an officially supported platform. The OVF declares 10 NICs and VirtualBox keeps 8, so unused adapters must be disabled manually.
- FortiGate 8.0 enforces a strong admin password policy on first login: 12 or more characters with upper case, lower case, a number and a symbol.
- Internal network names in VirtualBox are case-sensitive, so `Lan` and `lan` are different networks.
- Before trusting an older Wazuh install, audit `etc/rules`, `etc/decoders`, `etc/lists`, `etc/shared` and `ossec.conf` for leftovers. A rule placed in the wrong directory is silently ignored.
- A host address like `x.x.x.0` is the network address and cannot be assigned to an interface.

---

## Project status

- [x] FortiGate-VM 8.0.2 deployed and licensed
- [x] Wazuh manager running with a clean baseline
- [ ] FortiGate interfaces, DHCP and policies
- [ ] Wazuh moved to the soc segment
- [ ] Windows 10, Windows Server and Linux endpoints with agents
- [ ] Sysmon on Windows machines
- [ ] Suricata sniffing lan
- [ ] FortiGate and Suricata logs ingested by Wazuh
- [ ] Kali attacker and DNAT exposure
- [ ] Custom detection rules mapped to MITRE ATT&CK
- [ ] Active response (automatic IP block)
- [ ] First incident report

---

## Disclaimer

This is a personal learning lab. The FortiGate runs under a Fortinet evaluation license. All attack traffic stays inside isolated virtual networks and targets only machines I own. Do not expose this lab to the internet.

---

## Author

Your Name | ECE student, cybersecurity | [LinkedIn](https://www.linkedin.com/) | [GitHub](https://github.com/)
