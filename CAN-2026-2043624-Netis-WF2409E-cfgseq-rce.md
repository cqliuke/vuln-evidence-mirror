# Netis WF2409E — configuration sequence handler root command injection (CAN-2026-2043624)

**MITRE CAN:** CAN-2026-2043624
**Evidence date:** 2026-12-12 (mirror)  
**Status:** CVE ID requested via MITRE CNA-LR; this page is the durable evidence mirror for the original report referenced in the request.  
**Contact:** waterhunter2000@gmail.com

---

## MITRE request description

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
Vendor notification: support@netis-systems.com, 2026-11-15 (no reply as of 2026-11-15)
Dedup: CVE-2023-38829 covers only ping/traceroute diagnostic tools on WF2409E; CVE-2023-42336 is a
shadow.sample credential issue on WF2409Ev4; CVE-2026-108898 is XSS in Wireless Settings. No CVE
covers config_sequence / /tmp/ap_sequence (checked 2026-11-15).
---
```
