# Practical 7: Sigma Rule Translation (Privileged Account Backdoor Detection)

## Objective
Take a real, publicly-published Sigma detection rule, understand its logic, and manually translate it into a working Wazuh custom rule — since Wazuh 4.x (the version in this lab) does not support Sigma rules natively.

## Real SOC story
Most SIEMs, including older Wazuh versions, don't support Sigma rules out of the box. Sigma is a vendor-neutral "recipe" format the security community uses to share detection logic — one rule, many possible translations. A real SOC analyst routinely takes a Sigma rule written for one tool and rewrites its logic in their own SIEM's native rule language. This practical simulates exactly that workflow, using a real rule from the public Sigma rule library: detecting an attacker secretly creating a second, hidden root-equivalent account as a backdoor.

## Simple picture analogy
Imagine a building where only one person is supposed to have the master key (root). An attacker who gets root access once might secretly cut a second master key and hand it to a fake employee badge, so even if the real master key is taken away, they can still get back in. This rule watches the badge office's logbook for anyone issuing a brand-new badge with master-key-level access.

## Tools
- ubuntuserver — the Wazuh manager, where the custom rule lives
- centos-stream10 — the machine where we simulate the attack
- The public Sigma rule library (reference only — no install needed)

## The source Sigma rule
Rule name: "Privileged User Has Been Created" (SigmaHQ community ruleset)
- Detects the addition of a new user to a privileged group such as "root" or "sudo"
- Logic: the log line must contain "new user" AND at least one of: `UID=0,`, `GID=0,`, `GID=10,` (wheel group), `GID=27,` (sudo group)
- Level: high
- MITRE ATT&CK: T1136.001 (Create Account: Local Account), T1098 (Account Manipulation)
- Known false positive: legitimate admin activity creating a real privileged account on purpose

## Steps

**1. Confirm Wazuh version doesn't support Sigma natively**
Checked official Wazuh documentation: native Sigma rule support is a Wazuh 5.0 feature (new Security Analytics detection engine). This lab runs Wazuh 4.14.x, which still uses the older XML rule format — so the Sigma rule's logic needs to be hand-translated.

**2. Check what Wazuh already detects by default**
Wazuh already has a built-in rule (5902, "New user added to the system," level 8) that fires for *any* new user — too generic to distinguish a normal new employee account from a secret backdoor root account. Our custom rule needed to sit on top of this existing rule and only escalate when the new account specifically has root-level IDs.

**3. Write the translated custom rule**
*Machine: ubuntuserver (via SSH).*

Opened the custom rules file (then exited without editing, since there's a simpler method below):
```
sudo nano /var/ossec/etc/rules/local_rules.xml
```
```
Ctrl+X
```

Added the new rule as its own group at the end of the file:
```
sudo tee -a /var/ossec/etc/rules/local_rules.xml > /dev/null << 'EOF'
<group name="local,privilege_escalation,persistence,">
  <rule id="100110" level="12">
    <if_sid>5902</if_sid>
    <match>UID=0,|GID=0,|GID=10,|GID=27,</match>
    <description>Custom: Privileged user created (root/wheel/sudo group) - possible backdoor account.</description>
    <mitre>
      <id>T1136.001</id>
      <id>T1098</id>
    </mitre>
    <group>privilege_escalation,persistence,</group>
  </rule>
</group>
EOF
```

This rule means: "If Wazuh already flagged this as a new-user event (rule 5902), and the new user's ID numbers show root/wheel/sudo membership, raise it to a serious alert."

Confirmed it landed correctly:
```
sudo tail -12 /var/ossec/etc/rules/local_rules.xml
```

**4. Test the rule file for errors before restarting**
*Machine: ubuntuserver.*
```
sudo /var/ossec/bin/wazuh-analysisd -t
echo $?
```
`0` confirmed no syntax errors.

**5. Restart the manager to load the new rule**
*Machine: ubuntuserver.*
```
sudo systemctl restart wazuh-manager
sudo systemctl status wazuh-manager
```
Confirmed `Active: active (running)`.

**6. Simulate the attack: create a backdoor root account**
*Machine: centos-stream10.*
```
sudo useradd -o -u 0 -g 0 backdooruser
```
- `-o` allows reusing an ID already in use
- `-u 0` sets the user ID to 0 (root's number)
- `-g 0` sets the group ID to 0 (root's group)

Confirmed the account really is root-equivalent:
```
id backdooruser
```
Expected/found output:
```
uid=0(root) gid=0(root) groups=0(root)
```

**7. Confirm Wazuh caught it**
*Machine: browser, Wazuh dashboard (Threat Hunting → Events, newest first).*

**What we found:**

| Rule description | Rule ID | Level |
|---|---|---|
| Custom: Privileged user created (root/wheel/sudo group) - possible backdoor account | 100110 | 12 |

Fired exactly as designed — only on the privileged account, not on ordinary new-user activity.

**8. Clean up the test account**
*Machine: centos-stream10.*
```
sudo userdel backdooruser
```
Got a warning ("currently used by process 1") — expected, since UID 0 is shared with root's own system processes. Forced it through:
```
sudo userdel -f backdooruser
```
Confirmed removal:
```
id backdooruser
```
Expected/found output: `id: 'backdooruser': no such user`

## MITRE ATT&CK mapping
- **T1136.001 — Create Account: Local Account**: creating a new local account is the core persistence technique here.
- **T1098 — Account Manipulation**: assigning root-level IDs to that new account is what escalates it from "ordinary new user" to "privileged backdoor."

## Incident-response notes
A SOC analyst seeing this alert would immediately check: who ran the `useradd` command (and whether that account should have that power), whether the new account has logged in anywhere yet, and whether it should be disabled immediately pending investigation — a UID-0 duplicate account is one of the most serious persistence techniques an attacker can plant, since it survives even if the original compromised admin account is locked out.
```
