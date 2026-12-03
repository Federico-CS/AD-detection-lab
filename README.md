# Overview

A self-built Active Directory environment for detection engineering.
Each detection follows a standard, repeatable cycle: simulate a real attack technique,
hunt for its traces in Windows event logs with Splunk, and turn the findings
into an SPL rule and a scheduled alert. Every rule is then written as a Sigma rule
to make it portable across SIEMs.

## Lab architecture
Hosted on a single workstation with VMware Workstation. The lab network
(`10.10.10.0/24`) is isolated from the home LAN behind an OPNsense firewall.

| Host | Role | OS |
|------|------|----|
| DC01 | Domain Controller (`corp.internal`) | Windows Server 2022 |
| WS01 | Domain-joined workstation | Windows 11 Enterprise |
| SPLUNK01 | SIEM | Ubuntu Server + Splunk Enterprise |
| Kali (`10.10.10.66`) | Attacker | Kali Linux |
| OPNsense | Firewall / gateway | OPNsense |

```mermaid
flowchart LR
    HOME[Home LAN] --- FW[OPNsense]
    FW --- LAB
    subgraph LAB["Lab network 10.10.10.0/24"]
        DC01
        WS01
        SPLUNK01
        KALI["Kali (.66)"]
    end
    DC01 -. Universal Forwarder .-> SPLUNK01
    WS01 -. Universal Forwarder .-> SPLUNK01
```

## Lab limitations
- The case starts from a real phishing email, analyzed outside the lab.
The compromise that follows is simulated: lverdi's credentials are assumed to have been stolen through that email, and every attack starts from inside the lab network (assume-breach).
No mail infrastructure or payload delivery is reproduced in the lab.
- Low baseline noise (single DC, few users): detection thresholds are tuned for this lab and would need re-tuning in production.
- Sysmon telemetry, no EDR.

## Detections
| # | Technique | MITRE ATT&CK | Log Source | Status |
|---|-----------|--------------|------------|--------|
| 01 | [Password Spray](01-password-spray/) | T1110.003 | 4771 (0x18) - 4768 (0x0) | Done |
| 02 | Kerberoasting | T1558.003 | 4769 | In progress |

## Methodology
Every detection follows the same steps, each mapped to a section of its README:

1. Attack Simulation – launching the attack and hunting for its traces in the logs
2. Detection Logic – interpreting the findings and building the SPL rule
3. Portability (Sigma) – rewriting the rule as Sigma
4. False Positives and Tuning – recognizing the limits of the rule and how to refine it
5. Validation – scheduling the alert, relaunching the attack and confirming the rule triggers

A detection is considered complete only when it covers four points:
1. How the attack works
2. Why Windows generates the events the rule relies on
3. When false positives can arise
4. How an attacker could evade the rule

## Disclaimer
Isolated lab – for educational purposes only – IOCs defanged.