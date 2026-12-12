# Descriptions as submitted to MITRE (verbatim) — PART 1/2

# Descriptions as submitted to MITRE (verbatim)

**Purpose:** verbatim English description text from each CNA-LR CVE ID request (for exact comparison against the evidence bundles in this repository).

Note: the following requests were composed directly in the submission portal and their description text is preserved in the corresponding evidence bundles (KB writeup versions):
CAN-2026-2045486, CAN-2026-2045517, CAN-2026-2045587, CAN-2026-2045608, CAN-2026-2045070, CAN-2026-2044057, CAN-2026-2044058, CAN-2026-2044112, CAN-2026-2045955, CAN-2026-2045957.

---

## CAN-2026-2043513 — Netis N2 WPS set handler RCE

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

## CAN-2026-2043621 — AGIBOT OmniHand unauthenticated control

```
The AGILINK OmniHand SDK (AgibotTech/agilink_omnihand_sdk), the official open-source SDK for AGIBOT's dexterous robotic hands, ships a control server (cpp/bin/omnihand/omnihand_server, also exposed as python -m omnihand_server) that provides the full robotic hand control API over HTTP and WebSocket on TCP port 8000, binding 0.0.0.0 by default and implementing no authentication of any kind. We verified the issues at runtime against the unmodified official binary (v1.1.11): no hand hardware is required to demonstrate them. (1) GET /health, GET /v1/hands and GET /v1/hands/methods?product_type=omnihand_2025 return data and the complete command catalog without credentials; the catalog includes motion commands such as set_joint_position, set_all_joint_positions and set_all_active_joint_angles, and the official openapi.yml declares security: [] (no security scheme). The WebSocket endpoint /ws accepts unauthenticated handshakes (HTTP 101). (2) POST /v1/hands accepts conn_method=zlgcan_tcp with an attacker-chosen host and port in conn_config; the server connects to the chosen TCP endpoint and begins emitting CANFD frames (verified: connection to a listener we controlled plus a 9-byte frame, server log line "ZLGCAN-WIFI connected to 127.0.0.1:9999 (channel 0)"), so an unauthenticated attacker can also use the service as a CAN-frame injection client toward any reachable endpoint. (3) CORS is fully open (Access-Control-Allow-Origin: * with GET, POST and DELETE), so any web page visited by an operator on the same network can drive the local hand API from the browser. Impact: an unauthenticated attacker on the robot's network can issue hand motion commands (physical safety) and pivot CAN traffic toward reachable industrial endpoints. CVSS 3.1: AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H (8.3). CWE-306 with a CWE-918 component. Proof: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/11 . Vendor notified at psirt@agibot.com on 2026-11-16 under their coordinated vulnerability disclosure policy; AGIBOT has no CNA, so MITRE CNA-LR assignment is requested. Public disclosure planned 2027-02-14 (90 days).
```

## CAN-2026-2043623 — Netis WF2419E cfgseq RCE

```
MITRE CVE REQUEST — FALLBACK DRAFT (do not file while VulDB path is active)
cveform.mitre.org, type "Report Vulnerability / Request CVE ID". Prepared 2026-11-15.
Track: WF2419E config_sequence. PRIMARY CHANNEL = VulDB (proof issues/7), file here only if
VulDB rejects or stalls 30+ days.

---
Requester email: waterhunter2000@gmail.com
Vendor: Netis (Netcore Technology Co., Ltd.)
Product: Netis WF2419E Wireless N Router (/web/cgi-bin/cgitest.cgi, boa web backend)
Affected versions: V2.2.40982 and V3.2.40537 (both latest official releases for the two hardware
lines, downloaded from www.netis-systems.com, confirmed current November 2026)

Vulnerability type: CWE-78 OS Command Injection (+ CWE-121 stack overflow, 128-byte buffer)
Root cause: "other_para" form handler reads config_sequence via get_form_value() and concatenates it
unescaped into sprintf(buf[128], "echo %s > /tmp/ap_sequence", config_sequence) then system(buf).
Impact: authenticated remote command execution as root. CVSS 3.1 8.8
(AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
Proof of concept: three-variant differential under user-mode emulation of unmodified vendor firmware;
config_sequence=x;id>/tmp/pwnseq; -> /tmp/pwnseq = uid=0(root); control executes nothing.
Public evidence: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/7
Vendor notification: support@netis-systems.com, 2026-11-14 (no reply as of 2026-11-15)
Dedup: no CVE covers config_sequence / /tmp/ap_sequence (checked 2026-11-13); CVE-2019-19356 covers
only traceroute on older firmware; CVE-2019-8985 is a different sink (Authorization overflow);
CVE-2023-38829 targets WF2409E (different product).
Note: sister finding on WF2409E V2.3.40982 (different binary/hardware line) is a separate report
(issues/9); if MITRE prefers one ID per vulnerability, a single ID may cover both products.
---
```

## CAN-2026-2043624 — Netis WF2409E cfgseq RCE

```
MITRE CVE REQUEST — FALLBACK DRAFT (do not file while VulDB path is active)
cveform.mitre.org, type "Report Vulnerability / Request CVE ID". Prepared 2026-11-15.
Track: WF2409E config_sequence. PRIMARY CHANNEL = VulDB (proof issues/9), file here only if
VulDB rejects or stalls 30+ days.

---
Requester email: waterhunter2000@gmail.com
Vendor: Netis (Netcore Technology Co., Ltd.)
Product: Netis WF2409E 300Mbps Multi-Mode Wireless Router (/bin/cgitest.cgi, boa web backend)
Affected version: V2.3.40982 — latest official release for the V2.3 hardware line
(www.netis-systems.com/support/downinfo.html?id=62, published 2017-07-03, still current 2026-11-15;
binary md5 1dfa27c08d0b1926bb7f1c72a324ee03). Not present in v4 firmware (V4.0.1.4296, rewritten
backend) or the Bangladesh V6 image.

Vulnerability type: CWE-78 OS Command Injection (+ CWE-121 stack overflow, 128-byte buffer)
Root cause: "other_para" form handler (reached from netcore_set.cgi, which calls it unconditionally)
reads config_sequence via get_form_value() and concatenates it unescaped into
sprintf(buf[128], "echo %s > /tmp/ap_sequence", config_sequence) then system(buf).
Impact: authenticated remote command execution as root. CVSS 3.1 8.8
(AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H)
Proof of concept: four-variant differential (control + 3 injections) under user-mode emulation of the
unmodified official firmware; injected variants yield /tmp/pwnB|pwnC|pwnD = uid=0(root); control writes
the literal value only. Public evidence:
https://github.com/waterhunter2000-svg/vulnerability-reports/issues/9
