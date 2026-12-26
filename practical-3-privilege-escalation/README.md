# Practical 3: Detecting Suspicious Privilege Escalation

## Objective
Simulate a user successfully escalating from a standard account to root privileges using sudo, and detect, investigate, and respond to it in the Wazuh dashboard — building on the account first targeted by a brute-force attack in Practical 2.

## Lab Setup

| Machine | Role | Address |
|---|---|---|
| Ubuntu Server VM (hostname `ubuntuserver`) | Wazuh manager, indexer, dashboard (v4.14.x, all-in-one install) | 192.168.122.252 |
| CentOS Stream 10 VM (hostname `localhost.localdomain`) | Wazuh agent (monitored endpoint), user `kapital` | 192.168.122.189 |

Platform: KVM/QEMU on an Ubuntu host, default NAT network (192.168.122.0/24).

## What I Did
1. Logged into the CentOS VM as `kapital` — the same account that was targeted by the SSH brute-force attack in Practical 2.
2. Ran `sudo -i` to escalate from the standard `kapital` account to a full root shell.
3. Confirmed the escalation worked with `whoami` and `id`, both showing root (`uid=0`).
4. Checked the Wazuh dashboard for the built-in detection rule for successful sudo use.
5. Investigated the resulting alert's raw fields to confirm exactly who escalated, to what, and how.

## What Wazuh Detected

| Rule ID | Level | Description | Meaning |
|---|---|---|---|
| **5402** | **3** | Successful sudo to ROOT executed | Built-in rule — fires whenever a user successfully uses sudo to act as root |

**Key finding:** this is a low-severity rule by default (level 3), because sudo use is routine for legitimate admin work. Severity alone doesn't tell the whole story — context does.

## Investigation
Opened the document details of the rule 5402 alert and found:
- `data.srcuser`: **kapital** (the account that ran the command)
- `data.dstuser`: **root** (the account it became)
- `data.command`: **/bin/bash** (a full interactive root shell, not a single limited command)
- `agent.ip`: **192.168.122.189** (the CentOS endpoint)
- `decoder.ftscomment`: **"First time user executed the sudo command"** — Wazuh flagged this as the first time this specific account had ever used sudo on this machine

## Incident Summary & Recommendation
The account `kapital` on `192.168.122.189` successfully escalated to root privileges via sudo, opening a full interactive shell — and did so for the first time ever on this system. Because `kapital` was also the account targeted by a brute-force attack in Practical 2, this "first-time" escalation is a stronger signal than it would otherwise be. **Recommended action:** confirm with the account owner whether this sudo session was authorized; correlate the timing against any recent suspicious login activity on the same account; and review what commands were actually run inside the resulting shell before deciding whether to disable the account, reset its password, or isolate the machine.

## What I Learned
- A low alert level (3) doesn't mean "ignore it" — successful privilege escalation is routine for admins but still worth a quick sanity check, especially for accounts with a recent history of suspicious activity.
- Matching the response to the evidence matters: blocking an IP makes sense for a brute-force attack with a clear attacker source, but it's the wrong response for a privilege-escalation alert with no external IP involved.
- Correlating alerts across practicals (this account was targeted by brute force earlier) gives much more insight than looking at any single alert in isolation.
