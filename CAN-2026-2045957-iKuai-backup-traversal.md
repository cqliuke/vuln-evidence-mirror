# iKuaiOS 3.7.26 — backup upload path traversal, root arbitrary read/write (CAN-2026-2045957)

**MITRE CAN:** CAN-2026-2045957
**Evidence date:** 2026-12-10 (mirror)  
**Status:** CVE ID requested via MITRE CNA-LR; this page is the durable evidence mirror.  
**Contact:** waterhunter2000@gmail.com

## Description (as submitted to MITRE)

iKuaiOS 3.7.26 Build202609111743: the backup FUNCAPI upload() only checks srcfile/dstfile for emptiness, then executes mv "$IK_DIR_IMPORT/$srcfile" "$IK_DIR_BAK/$dstfile" with no path validation. Both directions traverse: srcfile=../../../etc/shadow moves the shadow file into the backup dir and backup EXPORT + /Action/download serves it back (root arbitrary read — /etc/shadow exfiltrated at runtime, 212 bytes plaintext); dstfile=../../../tmp/... plants attacker-controlled content anywhere as root. Runtime three-state PoC. Vendor notified 2026-11-30.

---

## Runtime PoC evidence

*(source unavailable)*

## PoC script

*(source unavailable)*
