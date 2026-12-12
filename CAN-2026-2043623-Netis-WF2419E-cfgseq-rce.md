# Netis WF2419E — configuration sequence handler root command injection (CAN-2026-2043623)

**MITRE CAN:** CAN-2026-2043623
**Evidence date:** 2026-12-12 (mirror)  
**Status:** CVE ID requested via MITRE CNA-LR; this page is the durable evidence mirror for the original report referenced in the request.  
**Contact:** waterhunter2000@gmail.com

---

## MITRE request description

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

## MITRE submit log

```
MITRE CNA-LR submission log — Netis config_sequence pair (2026-11-16 evening)
================================================================================
VulDB status at the time: submission form still shows the temporary suspension
("Due to weak or bad submits in the last few weeks you are suspended temporarily
from adding new vulnerability submits. This limitation will be lifted automatically
in a few days.") - checked 2026-11-16 via https://vuldb.com/vuln/add.

Both entries below had never been submitted to any CVE channel before (VulDB was
the planned channel but remained locked since 2026-11-13), so diverting them to
MITRE CNA-LR preserves the one-finding-one-channel rule.

1) Netis WF2419E - config_sequence command injection (CWE-78 + CWE-121)
   Tracking: CAN-2026-2043623 (RESERVED -> submitted)
   Proof: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/7
   Desc: firmware/netis/poc/submission2/MITRE_DESC_WF2419E_CFGSEQ.txt
   Version field: 2.2.40982 (SemVer-safe; V2.2.40982 in the prose)
   Portal: "CAN-2026-2043623 submission was successfully created. We will notify
   you by email about new activity on this submission..."

2) Netis WF2409E - config_sequence command injection (CWE-78 + CWE-121)
   Tracking: CAN-2026-2043624 (RESERVED -> submitted)
   Proof: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/9
   Desc: firmware/netis/WF2409E/poc/MITRE_DESC_WF2409E_CFGSEQ.txt
   Version field: 2.3.40982
   Portal: "CAN-2026-2043624 submission was successfully created. We will notify
   you by email about new activity on this submission..."

Pre-submit state verification (source view Ace model, join of .ace_line):
  WF2419E: cveId=CAN-2026-2043623, descLen=2291, config_sequence x6, cjk=0
  WF2409E: cveId=CAN-2026-2043624, descLen=2563, config_sequence x6, cjk=0

Portal mechanics learned:
- Load CAN silently fails for freshly reserved IDs (loadCVE lacks try/catch).
  Workaround: real Cmd+V the CAN into the cveMetadata.cveId input (synthetic
  events do not commit for this field), then fill the six fields and Submit.
- #output.textContent is contaminated by Ace render layers (it can make one
  description look duplicated and ends with XXXX runs). Read state with
  document.querySelectorAll('#output .ace_line') -> textContent -> join('')
  (no separator!) and JSON.parse. Adding \n breaks long string literals.
- Submitting from the Source view makes getValue() JSON.parse the Ace model and
  inject it into the editor (whole-JSON channel).

Batch totals (MITRE CNA-LR):
  CAN-2026-2043513  Netis N2 (tools_set + wakeup_set + wps_set)   2026-11-15
  CAN-2026-2043621  AGIBOT OmniHand SDK unauthenticated control   2026-11-16
  CAN-2026-2043623  Netis WF2419E config_sequence                 2026-11-16
  CAN-2026-2043624  Netis WF2409E config_sequence                 2026-11-16
```
