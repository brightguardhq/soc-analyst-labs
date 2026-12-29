# Module 5: Detection Engineering — Custom SSH Brute-Force Rule

## Objective
Write, deploy, and test a custom Wazuh correlation rule that detects SSH brute-force attempts faster than the built-in ruleset, by tuning the detection threshold myself.

## Lab Setup

| Machine | Role | Address |
|---|---|---|
| Ubuntu Server VM (hostname `ubuntuserver`) | Wazuh manager, indexer, dashboard (v4.14.x, all-in-one install) | 192.168.122.252 |
| Kali Linux VM | Attacker (Hydra brute-force tool) | 192.168.122.158 |
| CentOS Stream 10 VM (hostname `localhost.localdomain`) | Wazuh agent (monitored victim endpoint), user `kapital` | 192.168.122.189 |

Platform: KVM/QEMU on an Ubuntu host, default NAT network (192.168.122.0/24).

## What I Did
1. Opened `/var/ossec/etc/rules/local_rules.xml` on the Wazuh manager and added a custom rule, building on the existing SSH-failure rule (5760) I'd already seen fire in a previous practical.
2. Used `if_matched_sid`, `frequency`, and `timeframe` to make the rule fire after just 3 failed SSH logins within 30 seconds from the same source IP — a much lower threshold than the default escalation rule needs.
3. Validated the rule file's syntax with `wazuh-analysisd -t` before restarting anything, to catch mistakes safely.
4. Restarted the Wazuh manager so the new rule took effect, and confirmed it came back up healthy.
5. Simulated an SSH brute-force attack from Kali with Hydra, using a short 4-password list, to test whether the new rule would catch it faster than the built-in one did in my earlier practical.
6. Confirmed the custom alert in the Wazuh dashboard.

## The Custom Rule

```xml
<rule id="100100" level="12" frequency="3" timeframe="30">
  <if_matched_sid>5760</if_matched_sid>
  <same_source_ip />
  <description>Custom: SSH brute force - 3 failed logins in 30 seconds from same IP.</description>
  <mitre>
    <id>T1110</id>
  </mitre>
  <group>authentication_failures,</group>
</rule>
```

## What Wazuh Detected

| Rule ID | Level | Description | Meaning |
|---|---|---|---|
| **100100** | **12** | Custom: SSH brute force - 3 failed logins in 30 seconds from same IP | My own rule, fired after only 4 failed logins — much faster than the built-in rule in my earlier SSH brute-force test |

**Key finding:** the built-in escalation rule (from my earlier practical) needed many more failures in a short window before it fired. My custom rule, tuned to a stricter threshold, caught the same kind of attack with far fewer attempts and in a fraction of the time.

## What I Learned
- `frequency` and `timeframe` only work in a rule when combined with `if_matched_sid` — not `if_sid`.
- Custom rule IDs must be 100000 or higher; this range is reserved so custom rules never collide with Wazuh's built-in ones.
- Always test a rule file's syntax (`wazuh-analysisd -t`) before restarting the manager — it catches mistakes before they can break the service.
- Writing your own detection logic means you're not limited to what a vendor's default rules consider "suspicious" — you can tune sensitivity to match your own environment and risk tolerance.
