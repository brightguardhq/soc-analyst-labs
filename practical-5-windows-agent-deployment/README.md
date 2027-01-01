# Practical 5: Windows Agent Deployment & Failed Logon Detection

## Objective
Connect a Windows 10 machine to the Wazuh SIEM so its security logs are visible to the SOC, then prove detection works by generating and catching failed login attempts.

## Real SOC story
Most companies don't run only Linux servers — they also have Windows laptops and desktops that employees use every day. If an attacker guesses someone's Windows password, or malware tries to brute-force a login, the SOC needs to see that the moment it happens, not after the damage is done. This practical simulates onboarding a new Windows endpoint into the SIEM — something every real SOC analyst does when a new machine joins the company network.

## Simple picture analogy
Imagine every Windows computer keeps its own private diary of everything that happens to it — every time someone tries to unlock it, succeeds, or fails. Normally nobody reads that diary unless something goes wrong. Installing the Wazuh agent is like handing a copy of that diary to the security guard (the Wazuh manager) in real time, so the guard notices trouble the instant it's written down, instead of finding out days later.

## Tools
- Windows 10 VM (win10) — the endpoint being protected
- Wazuh agent (`.msi` installer) — the "diary courier"
- Wazuh manager (ubuntuserver) — the "guard" collecting diary copies
- Wazuh dashboard — where the SOC analyst reads what the guard collected

## Steps

**1. Prepare the host to safely run the Windows VM**
*Machine: host (soc-lab-host, the Ubuntu machine running all the VMs via KVM/QEMU).*

Checked available RAM before starting more VMs:
```
free -h
```
This shows how much memory is free, like checking how much room is left in a fridge before adding another dish. Resized the win10 VM's allowed memory down from 8GB to a safer 4GB so it could run alongside the Wazuh manager without starving the host (win10 must be shut off first):
```
sudo virsh setmaxmem win10 4G --config
sudo virsh setmem win10 4G --config
```
Confirmed with:
```
virsh dominfo win10
```
Expected output: `Max memory` and `Used memory` both showing `4194304 KiB` (4 GiB).

**2. Start the manager and the Windows VM**
*Machine: host.*
```
virsh start ubuntuserver24.04
virsh start win10
```
Found each VM's IP address:
```
virsh domifaddr ubuntuserver24.04
virsh domifaddr win10
```

**3. Download the Wazuh agent installer on win10**
*Machine: win10 (inside the Windows VM, using its own web browser).*

Downloaded the Windows agent `.msi` package from `https://packages.wazuh.com/4.x/windows/`.

**4. Install the agent and point it at the manager**
*Machine: win10, in PowerShell.*
```
cd $env:USERPROFILE\Downloads
msiexec.exe /i wazuh-agent-4.14.1-1.msi /q WAZUH_MANAGER='192.168.122.252'
```
This installs the agent silently (`/q`) and tells it which manager to report to. Then started the agent's Windows service:
```
NET START WazuhSvc
```

**5. Diagnose and fix a wrong manager address**
*Machine: win10, in PowerShell, then Notepad.*

Checked the agent's own log to see what it was doing:
```
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
```
This showed the agent trying to reach the wrong address (`10.0.100.105`) instead of the real manager (`192.168.122.252`) — the install parameter hadn't been applied correctly. Fixed it by opening the config file directly:
```
notepad "C:\Program Files (x86)\ossec-agent\ossec.conf"
```
Used Find and Replace (`Ctrl+H`) to change `10.0.100.105` to `192.168.122.252`, saved, and closed.

**6. Diagnose and fix a protocol mismatch**
*Machine: ubuntuserver (the Wazuh manager), via SSH from the host.*

Checked what connection type the manager accepts:
```
sudo grep -A 5 "<remote>" /var/ossec/etc/ossec.conf
```
Found:
```
<remote>
  <connection>secure</connection>
  <port>1514</port>
  <protocol>tcp</protocol>
  <queue_size>131072</queue_size>
</remote>
```
The manager only accepts `tcp`, but win10's agent config still said `udp` — a mismatch, like one side speaking Morse code and the other expecting regular knocking. Fixed it back on win10 using the same Notepad Find-and-Replace method, changing `<protocol>udp</protocol>` to `<protocol>tcp</protocol>`.

**7. Restart the agent and confirm connection**
*Machine: win10, in PowerShell.*
```
NET STOP WazuhSvc
NET START WazuhSvc
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
```
Expected/found output:
```
wazuh-agent: INFO: Trying to connect to server ([192.168.122.252]:1514/tcp).
wazuh-agent: INFO: (4102): Connected to the server ([192.168.122.252]:1514/tcp).
wazuh-agent: INFO: Agent is now online. Process unlocked, continuing...
```

**8. Confirm the agent shows Active in the dashboard**
*Machine: browser, Wazuh dashboard (`https://192.168.122.252`).*

Checked **Agents → Status**. Result:
```
Name: DESKTOP-5G5JEC5
Status: Active
IP address: 192.168.122.159
Operating system: Microsoft Windows 10 Pro
```

**9. Test detection with a failed login**
*Machine: win10.*

Locked the screen, then deliberately typed the wrong password 3 times, then logged in correctly with the real password.

**10. Confirm Wazuh caught it**
*Machine: browser, Wazuh dashboard (Threat Hunting → Events, filtered/sorted by newest).*

Findings:

| Time | Event | Rule ID | Level |
|---|---|---|---|
| 05:51:27 | Logon Failure - Unknown user or bad password | 60122 | 5 |
| 05:51:53 | Logon Failure - Unknown user or bad password | 60122 | 5 |
| 05:52:04 | Logon Failure - Unknown user or bad password | 60118 | 3 |
| 05:52:34 | Windows Workstation Logon Success | 60118 | 3 |
| 05:52:35 | Special privileges assigned to new logon | 67023 | 3 |
| 05:52:35 | Non service account logged off | 67023 | 3 |

Every failed attempt and the final successful login were captured in order, in real time.

## MITRE ATT&CK mapping
- **T1110 — Brute Force**: repeated failed logon attempts is the exact behavior this technique covers.
- **T1078 — Valid Accounts**: the eventual successful logon shows how a valid account can follow failed attempts, which is why both failures *and* the success that follows matter to an analyst.

## Incident-response notes
