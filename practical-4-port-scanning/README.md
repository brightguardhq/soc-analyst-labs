# Practical 4 (Variant): Detecting a Port Scan

## Objective
Turn on firewall logging on a monitored endpoint, simulate a port scan with Nmap, and build a custom Wazuh rule to detect and flag the scan as a security event — since port scans aren't logged by any system out of the box.

## Lab Setup

| Machine | Role | Address |
|---|---|---|
| Ubuntu Server VM (hostname `ubuntuserver`) | Wazuh manager, indexer, dashboard (v4.14.x, all-in-one install) | 192.168.122.252 |
| Kali Linux VM | Attacker (Nmap) | 192.168.122.158 |
| CentOS Stream 10 VM (hostname `localhost.localdomain`) | Wazuh agent (monitored endpoint) | 192.168.122.189 |

Platform: KVM/QEMU on an Ubuntu host, default NAT network (192.168.122.0/24).

## What I Did
1. Turned on firewall logging on the CentOS endpoint with `firewall-cmd --set-log-denied=all`, so every blocked connection attempt gets written to the system log — this isn't on by default, unlike SSH or sudo activity.
2. Ran an Nmap scan from Kali against the CentOS endpoint (`nmap -sT 192.168.122.189`), then a faster one (`-T4`) to generate many rejected connections in a short window.
3. Tested a sample log line with `wazuh-logtest` and discovered Wazuh's built-in firewall rule only recognizes the literal action `DROP` — but this firewall's default zone reports rejections as `filter_IN_public_REJECT:`, so the built-in rule never fired.
4. Wrote a custom base rule matching that exact rejection message, and verified it fired correctly with `wazuh-logtest` before trusting it.
5. Wrote a second custom rule on top of the first, using `frequency`, `timeframe`, and `same_source_ip` to flag 10+ rejections from the same IP within 10 seconds as a probable port scan.
6. Re-ran the Nmap scan and confirmed both rules fired as expected in the dashboard.

## The Custom Rules

```xml
<group name="local,firewall,">
  <rule id="100101" level="5">
    <if_sid>4100</if_sid>
    <action>filter_IN_public_REJECT:</action>
    <description>Firewall: connection rejected by firewalld (public zone).</description>
    <group>firewall,access_denied,</group>
  </rule>

  <rule id="100102" level="10" frequency="10" timeframe="10">
    <if_matched_sid>100101</if_matched_sid>
    <same_source_ip />
    <description>Possible port scan detected: 10+ firewall rejections from the same IP within 10 seconds.</description>
    <mitre>
      <id>T1046</id>
    </mitre>
    <group>recon,port_scan,</group>
  </rule>
</group>
```

## What Wazuh Detected

| Rule ID | Level | Description | Meaning |
|---|---|---|---|
| 100101 | 5 | Firewall: connection rejected by firewalld (public zone) | Fires once per individually blocked connection attempt |
| **100102** | **10** | Possible port scan detected: 10+ firewall rejections from the same IP within 10 seconds | My own correlation rule — fires when the pattern of many rejections from one source in a short time matches a scan |

**Key finding:** a single rejected connection is normal and not alarming (level 5). The same source rejected on many different ports within seconds is a distinctly different pattern — not an accident, but deliberate reconnaissance — which is why it's scored much higher (level 10).

## Investigation
Opened a rule 100102 alert's document details and found:
- `data.srcip`: **192.168.122.158** (Kali, the attacker)
- `data.dstip`: **192.168.122.189** (CentOS, the victim)
- `data.dstport`: a different port on nearly every alert (confirming many ports were probed, not one repeated connection)
- `data.action`: **filter_IN_public_REJECT:** (the firewall's rejection message)

## Incident Summary & Recommendation
A host at `192.168.122.158` rapidly probed many different ports on `192.168.122.189` within seconds — the signature pattern of a port scan (MITRE ATT&CK: Network Service Discovery, T1046), rather than a normal connection attempt. **Recommended action:** block `192.168.122.158` at the firewall/network level, and tune the detection rule with an `ignore` setting so repeated scans from the same source produce one alert instead of hundreds of near-duplicate ones.

## What I Learned
- Not every attack type is logged by default — a port scan requires turning on firewall logging first, unlike SSH or sudo activity which are logged out of the box.
- Always test a log line against Wazuh with `wazuh-logtest` before assuming a built-in rule will catch it — small wording differences (like `REJECT` vs `DROP`) can mean a real attack goes completely undetected.
- The signal that distinguishes a scan from normal traffic isn't "a connection was blocked" — it's "many different ports, from one source, in a short time."
- A working detection rule can still need tuning afterward — alert volume and noise matter just as much as catching the activity in the first place.
