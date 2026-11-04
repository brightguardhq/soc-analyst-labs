# Practical 1: Detecting Failed sudo Attempts with Wazuh

## Objective
Install a Wazuh agent on a Kali Linux VM, trigger failed sudo attempts, and detect and investigate them in the Wazuh dashboard.

## Lab Setup
| Machine | Role | Address |
|---|---|---|
| Ubuntu Server VM (hostname `ubuntuserver`) | Wazuh manager, indexer, dashboard (v4.14.9, all-in-one install) | 192.168.122.252 |
| Kali Linux VM | Wazuh agent (monitored endpoint) | 192.168.122.158 |

Platform: KVM/QEMU on an Ubuntu host, default NAT network (192.168.122.0/24).

## What I Did
1. Installed Wazuh 4.14.9 on the Ubuntu Server VM and confirmed the indexer, manager, dashboard and filebeat services were active.
2. Installed the Wazuh agent on Kali and fixed its manager address in `ossec.conf` so it pointed to 192.168.122.252.
3. Confirmed the agent showed as **Active** in the dashboard.
4. On Kali, ran `sudo ls` and typed the wrong password 3 times, then repeated the test with 5 wrong passwords.

## What Wazuh Detected
| Rule ID | Level | Description | Meaning |
|---|---|---|---|
| 5557 | 5 | unix_chkpwd: Password check failed | One alert per wrong password |
| 5503 | 5 | PAM: User login failed | The system reports the failed attempt |
| 5404 | 10 | Three failed attempts to run sudo | Correlation rule: fires after 3 failures |

- 5 wrong passwords produced 8 alerts: 5 x rule 5557, 2 x rule 5503, 1 x rule 5404.
- Rule 5404 fired once, right after the 3rd failure.
- **MITRE ATT&CK:** T1548.003, *Sudo and Sudo Caching* (tactics: Privilege Escalation, Defense Evasion).

## Investigation
Key fields in the alert (Document Details):
- `agent.name`: kali
- `data.srcuser`: kali (account that tried)
- `data.dstuser`: root (account it tried to become)
- `full_log`: "3 incorrect password attempts; USER=root"
- `rule.groups`: syslog, sudo

**Time lesson:** the raw log time is UTC (09:40), the dashboard shows local time (04:40), 5 hours apart. Always check time zones during an investigation.

## What I Learned
- The **agent** collects logs on the endpoint and sends them. The **manager** analyses them with rules and raises alerts.
- Many low-level alerts can combine into one high-level alert (correlation).
- Level 10 is high but not the maximum (scale goes to 15).
- MITRE technique IDs are labels for attacker behaviour, not the source of the attack. The source is found in fields like `data.srcuser` and the agent name.
- Wazuh detects and alerts here; it does not block anything by itself.

## Interview Questions I Can Now Answer
1. What is the difference between a Wazuh agent and manager?
2. What is a correlation rule?
3. What does MITRE T1548.003 describe?
4. Why is time zone awareness important in log analysis?
