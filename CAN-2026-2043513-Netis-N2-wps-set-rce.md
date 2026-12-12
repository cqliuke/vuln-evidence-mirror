# Netis N2 wireless router — WPS set handler root command injection (CAN-2026-2043513)

**MITRE CAN:** CAN-2026-2043513
**Evidence date:** 2026-12-12 (mirror)  
**Status:** CVE ID requested via MITRE CNA-LR; this page is the durable evidence mirror for the original report referenced in the request.  
**Contact:** waterhunter2000@gmail.com

---

## MITRE request description

```
MITRE CVE REQUEST — cveform.mitre.org, type "Report Vulnerability / Request CVE ID"
Ready-to-paste field draft (prepared 2026-11-15). Track: Netis N2 wakeup_set/tools_set.

---
Requester name: [your name as on prior correspondence]
Requester email: waterhunter2000@gmail.com
Requester organization: independent security researcher

Vendor: Netis (Netcore Technology Co., Ltd.)
Product: Netis N2 AC1200 Wireless Dual Band Gigabit Router (firmware /bin/netis.cgi, boa web backend)
Affected version: netis_N2(EU)_V1.6.1497 (latest official release from www.netis-systems.com, confirmed current on 2026-11-14)
Other affected/branch: unknown — N2 firmware line has no other public branch; NVD contains no CVEs for Netis N2

Vulnerability type: CWE-78 OS Command Injection (+ CWE-121 stack-based buffer overflow on a 128-byte buffer)
Root cause: two authenticated CGI form handlers concatenate attacker-controlled form values into shell
command strings without validation and pass them to system():
  1. tools_set handler: "IpAddr" -> sprintf(buf[128], "ping -c 4 -s 56 %s -W 1000 > /tmp/result &", IpAddr)
     (type=1) or "traceroute -I -m 20 %s > /tmp/result &" (type=2) -> system(buf)
  2. wakeup_set handler: "wakeup_mac" -> RunSystemCmd("%s %s", ex_wol /* /bin/script/wol.sh */, wakeup_mac)
Impact: authenticated remote command execution as root on the device. CVSS 3.1: 8.8
(AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
Attack requirements: POST to the management web interface (boa enforces HTTP Digest auth, hence PR:L);
LAN or WAN-exposed management interface.

Proof of concept: four-variant differential test (control + 3 injection variants) under user-mode
emulation of the unmodified vendor firmware (qemu-mipsel-static, official rootfs). Injected values
";id>/tmp/pwnX;" produce /tmp/pwnX containing "uid=0(root) gid=0(root) groups=0(root)"; the control
value 1.1.1.1 executes nothing. Public evidence page with full transcript and screenshot:
https://github.com/waterhunter2000-svg/vulnerability-reports/issues/8

Vendor notification: support@netis-systems.com notified 2026-11-14 (email kept on record); no reply
as of 2026-11-15. Vendor website: https://www.netis-systems.com

Deduplication statement: no CVE exists for Netis N2 (checked cve.org/NVD keyword search 2026-11-14).
Independence from related Netis reports: different product, platform binary and handlers from
WF2419E diagnostic-tools injection (being handled separately) and WF2419E/WF2409E config_sequence
injection (separate sink, "other_para" handler). CVE-2019-19356 (WF2419 traceroute), CVE-2023-38829
(WF2409E ping/traceroute) and CVE-2023-42336 (WF2409Ev4 shadow.sample) cover different products
and/or different sinks.

Disclosure plan: coordinated — public proof page already live (URL above); CVE record will be filled
in and published once the ID is reserved; vendor notified with 2026-11-22 disclosure target.
---
NOTES FOR FILING:
- Expect auto-reply with a tracking number (use it for updates); whitelist cve-request@mitre.org / cve@mitre.org
- After RESERVED: submit details via same form ("update"), then "Notify CVE about a publication" once public
- Once filed here, do NOT file this finding at VulDB (duplicate assignment conflict)
- If no response in 30 days, re-send via email to cve-request@mitre.org citing the tracking number
```

## Runtime PoC evidence

```
########## VARIANT A: control (IpAddr=1.1.1.1) ##########
----------[tools_set=1]-----------
/bin/sh: 1: ping: not found
/bin/sh: 2: -W: not found
[loop_set,1035] ret=126, MAP[49].name=tools_set
["SUCCESS"]--- /tmp/pwn* after A:
(none)
########## VARIANT B: ping branch injection ##########
----------[tools_set=1]-----------
/bin/sh: 1: ping: not found
/bin/sh: 2: -W: not found
[loop_set,1035] ret=126, MAP[49].name=tools_set
["SUCCESS"]--- /tmp/pwnB:
uid=0(root) gid=0(root) groups=0(root)
########## VARIANT C: traceroute branch injection (type=2) ##########
----------[tools_set=1]-----------
/bin/sh: 1: traceroute: not found
[loop_set,1035] ret=126, MAP[49].name=tools_set
["SUCCESS"]--- /tmp/pwnC:
uid=0(root) gid=0(root) groups=0(root)
########## VARIANT D: wakeup_set (WOL) injection ##########
----------[wakeup_set=1]-----------
/bin/sh: 1: /bin/script/wol.sh: not found
[loop_set,1035] ret=126, MAP[50].name=wakeup_set
["SUCCESS"]--- /tmp/pwnD:
uid=0(root) gid=0(root) groups=0(root)
```
