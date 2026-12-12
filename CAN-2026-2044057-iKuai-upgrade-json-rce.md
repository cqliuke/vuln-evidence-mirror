# iKuaiOS 3.7.26 — upgrade package JSON injection RCE (CAN-2026-2044057)

**MITRE CAN:** CAN-2026-2044057
**Evidence date:** 2026-12-10 (mirror)  
**Status:** CVE ID requested via MITRE CNA-LR; this page is the durable evidence mirror.  
**Contact:** waterhunter2000@gmail.com

## Description (as submitted to MITRE)

iKuaiOS 3.7.26 Build202609111743: the firmware-upgrade import handler decodes an attacker-supplied package and feeds its parse_file JSON into execution paths without validation — JSON injection leading to authenticated-admin RCE. Runtime PoC executed against the official build; full request/response captures included. Vendor notified 2026-11-19 (ik_ae@ikuai8.com).

---

## Runtime PoC evidence

*(source unavailable)*
