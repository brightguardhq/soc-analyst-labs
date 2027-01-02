# Practical 6: Web Attack Detection (SQL Injection)

## Objective
Stand up a real website, then simulate a SQL injection attack against it and confirm Wazuh's built-in rules catch it — with no custom detection rule needed.

## Real SOC story
Websites are one of the most common things attackers target, because they're usually open to the whole internet. A classic move is SQL injection: sneaking extra database commands into a normal-looking web request, hoping the website foolishly runs them — like handing a librarian a note that says "fetch book #5, also please unlock the safe." A SOC analyst needs to see these attempts the moment they happen, not after data is stolen.

## Simple picture analogy
A website's log file is like a guestbook at the front door of a shop. Every visitor gets written down — their name, what they asked for, what they tried to open. A normal customer's entry looks boring ("looked at the menu"). An attacker's entry looks suspicious ("tried to open the staff-only door," "asked for the safe combination"). Wazuh reads that guestbook in real time and flags the suspicious entries.

## Tools
- centos-stream10 — runs the website (Apache/httpd), already a trusted Wazuh agent
- Kali — plays the attacker
- ubuntuserver — the Wazuh manager, watching the logs

## Steps

**1. Check memory before starting more VMs**
*Machine: host (soc-lab-host).*
```
virsh list --all
free -h
```
Found memory was too tight to safely run a third VM, so shut down the one not needed for this topic (win10) first:
```
virsh shutdown win10
```

**2. Start the web server VM and the attacker VM**
*Machine: host.*
```
virsh start centos-stream10
virsh start Kali-linux2026.1
```
Found their IPs:
```
virsh domifaddr centos-stream10
virsh domifaddr Kali-linux2026.1
```

**3. Install and start a real web server**
*Machine: centos-stream10 (via SSH).*
```
sudo dnf install httpd -y
sudo systemctl start httpd
sudo systemctl enable httpd
sudo systemctl status httpd
```
Confirmed `Active: active (running)` and "listening on: port 80."

**4. Open the firewall so the website is reachable**
*Machine: centos-stream10.*
```
sudo firewall-cmd --permanent --add-service=http
sudo firewall-cmd --reload
```

**5. Confirm the website is reachable from the attacker machine**
*Machine: Kali (via SSH).*
```
curl http://192.168.122.189
```
Got back the default Apache/CentOS test page HTML — confirming the site is live and reachable.

**6. Tell the Wazuh agent to watch the website's logs**
*Machine: centos-stream10.*

Installed a text editor (not present by default on CentOS):
```
sudo dnf install nano -y
```
Added two new log-watching instructions to the Wazuh agent's config file:
```
sudo tee -a /var/ossec/etc/ossec.conf > /dev/null << 'EOF'
<ossec_config>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/httpd/access_log</location>
  </localfile>
  <localfile>
    <log_format>apache</log_format>
    <location>/var/log/httpd/error_log</location>
  </localfile>
</ossec_config>
EOF
```
Confirmed it landed correctly:
```
sudo tail -10 /var/ossec/etc/ossec.conf
```

**7. Restart the agent to apply the change**
*Machine: centos-stream10.*
```
sudo systemctl restart wazuh-agent
sudo systemctl status wazuh-agent
```
Confirmed `Active: active (running)`.

**8. Simulate a SQL injection attack**
*Machine: Kali.*
```
curl "http://192.168.122.189/?id=1%20UNION%20SELECT%20username,password%20FROM%20users"
```
This sends a request shaped exactly like a real attacker's SQL injection attempt, trying to trick the website into revealing usernames and passwords.

**9. Confirm the website's log recorded it**
*Machine: centos-stream10.*
```
sudo tail -5 /var/log/httpd/access_log
```
Expected/found output (line wrapped for readability):
```
192.168.122.158 - - [01/Jan/2027:20:27:06 +0100] "GET /?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 403 ...
```
(The `403` status is expected and harmless — it's just Apache's default "no real content yet" response, not an error with detection.)

**10. Confirm Wazuh caught it**
*Machine: browser, Wazuh dashboard (Threat Hunting → Events, newest first).*

Findings:

| Rule description | Rule ID | Level |
|---|---|---|
| SQL injection attempt | 31103 | 7 |
| Apache: Attempt to access forbidden file or directory | 30306 | 5 |

Both fired automatically from Wazuh's default ruleset — no custom rule was written for this.

## MITRE ATT&CK mapping
- **T1190 — Exploit Public-Facing Application**: SQL injection is a textbook example of attacking an internet-facing web application to gain unauthorized access to data.

## Incident-response notes
A SOC analyst seeing a level-7 "SQL injection attempt" alert would check: which page/parameter was targeted, whether the request succeeded (response code and size), how many times it was tried, and whether the same source IP is probing other pages too (which would suggest automated scanning rather than a one-off).
```
