# Enterprise Password Spray Detection - SPL & Sigma

Enterprise-level (Active Directory) password-spray detection via Kerberos

Mapped to MITRE ATT&CK T1110.003


## Overview
Password Spray: Intrusion technique - Few password attempts across many users.
The low number of attempts aims to avoid detection by staying below the lockout threshold.
User enumeration often precedes the spray to build a valid user list - in this lab via kerbrute, visible as Event ID 4768 with result code 0x6 (unknown user).
Kerberos logs pre-auth failures - Event ID 4771.

## Attack Simulation
Lab setup:
- Domain: corp.internal
- DC (DC01): Windows Server 2022
- SIEM: Splunk
- Users machine (WS01): Windows 11 Ent. 
- Attacker: Kali Linux

In this lab the accounts were created by me, so users.txt was compiled from known names 
(plus two deliberately invalid users). kerbrute userenum was then run to reproduce the enumeration step and capture its detection signal (Event ID 4768, result 0x6).

The users list from users.txt was then applied to the password spray:

```bash
kerbrute passwordspray -d corp.internal --dc 10.10.10.10 users.txt 'Autunno2026!'
```

![Kali Password spray - valid login obtained](images/Kali_spray.png)

## Detection Logic
In this lab, the spray is defined by three fundamentals:
- Multiple accounts (>= 3)
- Same source
- Short attempts timeframe (1 hour)

### Event ID 4771 - Failure Code 0x18
4771 needs to be linked to 0x18 - this signals a wrong password exclusively. Failing to correlate the ID to this code could create noise such as a clock skew error (0x25) or a blocked/disabled account (0x12)

### Normalizing the source address
During validation on lab data, the same host appeared under two address formats (::ffff:10.10.10.100 and 10.10.10.66). I needed to avoid a possible false negative, so the source is normalized before the stats field:
```spl
| eval src=replace(Client_Address, "^::ffff:", "")
```

### Enrichment and success correlation
I added enrichment fields in the SPL to immediately identify:
- Targeted users (utenti_bersagliati)
- Attempts (tentativi)
- Failed users (utenti_falliti)
- Timeframe from first to last attempt

The next sensible step would be to verify if the spray was successful and resulted in an intrusion. 
To speed up the process and aid in the investigation, the 4771 was correlated with a 4768 with result 0x0 from the same source. This was indicated by a compromised users (utenti_successo) field.

### Severity
I also added a severity field (severita) with "medium" if the spray was unsuccessful and no user was compromised and "high" if the spray was successful and the attacker obtained a foothold.
This allows the analyst to immediately identify the situation and escalate the alert.

### Full query & result

```spl
index=wineventlog (EventCode=4771 Failure_Code=0x18) OR (EventCode=4768 Result_Code=0x0)
| eval src=replace(Client_Address, "^::ffff:", "")
| stats dc(eval(if(EventCode=4771, Account_Name, null()))) AS utenti_falliti
        values(eval(if(EventCode=4771, Account_Name, null()))) AS utenti_bersagliati
        count(eval(EventCode=4771)) AS tentativi
        values(eval(if(EventCode=4768, Account_Name, null()))) AS utenti_successo
        min(_time) AS primo max(_time) AS ultimo
        by src
| where utenti_falliti >= 3
| eval severita=if(isnotnull(utenti_successo), "alta", "media")
| convert ctime(primo) ctime(ultimo)
```

![Enriched detection output - lverdi compromised](images/Splunk_SPL.png)

## SIEM to SIEM - Sigma
This lab uses Splunk as SIEM.
A Sigma rule was written to aid in translating SPL to any other SIEM query language.
[Sigma-Password Spray](sigma/password-spray.yml)

Sigma 2.0 correlation syntax is currently a WIP and as such automatic conversion might not succeed, so the hand written SPL is still the correct implementation.
The sigma rule is intended as a logic overview

## Alerting
- Schedule: Cycle every 15 minutes (cron */15)
- Detection window: 1 hour
- Throttle: 1 hour set on src field
- Trigger: per result
- Action: added to Triggered Alerts with severity = high

The high cycle frequency overlaps with the detection window - this avoids any holes and spots every spray attempt.
The throttling avoids double alerts on the same event and from the same source within the hour, covering multiple detection cycles.

## False positives and tuning
False positives could vary depending on the environment. This rule relies heavily on the source of the alert and as such a VPN gateway, proxy, NAT, jump host or a shared egress IP could trigger the alert

Whitelisting known shared IPs or increasing the targeted users trigger could help reduce false positives.
This can be most effectively tackled by implementing a timeframe limitation trigger.
In the example observed 14 login attempts were carried out in a 0.025 seconds timeframe, clearly exceeding human capabilities.

## Validation
![Splunk alert correctly triggered](images/Splunk_alert.png)

A launched spray correctly triggered the alert at 01.00 UTC
A second spray during the throttle window was correctly ignored.

## Limitations and future work

### Limitations
- Splunk has a fixed severity setting, set on High with this rule while the SPL itself includes a sub-severity that will not be displayed in the Triggered Alerts section
- This rule only detects Kerberos sprays against existing accounts. It cannot detect NTLM/SMB sprays or an external one through OWA/VPN/M365.

### Future work
- NTLM/SMB spray detection
- External spray detection (EntraID/sign-in)
- Risk based alerting 

## References
- [MITRE ATT&CK - T1110.003 Password Spraying](https://attack.mitre.org/techniques/T1110/003/)
- [kerbrute (ropnop)](https://github.com/ropnop/kerbrute)
- [Sigma - SigmaHQ](https://github.com/SigmaHQ/sigma)
- [Microsoft - Event 4771 (Kerberos pre-authentication failed)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771)
- [Microsoft - Event 4768 (Kerberos TGT requested)](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4768)