# Practical 2: Detecting an SSH Brute-Force Attack with Wazuh

## Objective
Install a Wazuh agent on a second endpoint, simulate an SSH brute-force attack from Kali, and detect, escalate, and investigate it in the Wazuh dashboard.

## Lab Setup

| Machine | Role | Address |
|---|---|---|
| Ubuntu Server VM (hostname `ubuntuserver`) | Wazuh manager, indexer, dashboard (v4.14.x, all-in-one install) | 192.168.122.252 |
| Kali Linux VM | Attacker (Hydra brute-force tool) | 192.168.122.158 |
| CentOS Stream 10 VM (hostname `localhost.localdomain`) | Wazuh agent (monitored victim endpoint), user `kapital` | 192.168.122.189 |

Platform: KVM/QEMU on an Ubuntu host, default NAT network (192.168.122.0/24).

## What I Did
1. Installed the Wazuh agent (4.14.12) on a CentOS Stream 10 VM via the official RPM repository, pointed it at the manager (192.168.122.252), and confirmed it showed as **Active** in the dashboard.
2. Installed Hydra on Kali: `sudo apt install -y hydra`.
3. Ran a brute-force attempt against the victim's SSH service with a short password list (5 attempts): `hydra -l kapital -P passlist.txt ssh://192.168.122.189`.
4. Repeated the attack with a longer password list (15 attempts) to test whether a higher number of failures in a short window would escalate the alert severity.

## What Wazuh Detected

| Rule ID | Level | Description | Meaning |
|---|---|---|---|
| 5760 | 5 | sshd: authentication failure | One alert per wrong SSH password |
| 5503 | 5 | PAM: User login failed | The login system reports the failed attempt |
| 5557 | 5 | unix_chkpwd: Password check failed | The password-check layer reports the failure |
| **2502** | **10** | syslog: User missed the password more than one time | Escalation rule — fires once enough failures happen close together (MITRE: Brute Force / Credential Access) |

**Key finding:** the first, shorter attack (5 attempts) only produced level-5 alerts — it did not cross the threshold needed to trigger the escalation rule. The second, longer attack (15 attempts) did trigger rule 2502 at level 10, confirming that Wazuh's correlation rules require a minimum number of failures within a short timeframe before escalating.

## Investigation
Opened the document details of a rule 2502 alert and found:
- `data.srcip`: **192.168.122.158** (the Kali attacker)
- `data.dstuser`: **kapital** (the targeted account)
- `agent.ip`: **192.168.122.189** (the victim, centos-stream10)
- `full_log`: `"PAM 4 more authentication failures; ... host=192.168.122.158 user=kapital"`

## Incident Summary & Recommendation
A host at 192.168.122.158 attempted a brute-force SSH login against the `kapital` account on 192.168.122.189, generating repeated authentication failures that escalated to a level-10 Wazuh alert (MITRE ATT&CK: Brute Force / Credential Access). **Recommended action:** block 192.168.122.158 at the firewall/network level; consider a temporary account lockout or stronger password policy for `kapital` as a secondary measure.

## What I Learned
- Individual low-level alerts (level 5) and escalated correlation alerts (level 10) serve different purposes — one logs routine events, the other flags a pattern worth human attention.
- A detection rule not firing doesn't always mean "no attack" — it can mean the attack didn't meet the rule's specific threshold (e.g., number of failures in a time window).
- Investigating an alert's raw fields (`srcip`, `dstuser`, `full_log`) is what turns a dashboard notification into an actual incident report.
