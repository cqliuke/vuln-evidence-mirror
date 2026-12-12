# iKuaiOS 3.7.26 - backup upload path traversal, root arbitrary read/write (CAN-2026-2045957)

**MITRE CAN:** CAN-2026-2045957
**Evidence date:** 2026-12-10 (mirror)
**Contact:** waterhunter2000@gmail.com

## Description (as submitted to MITRE)

iKuaiOS 3.7.26 Build202609111743: the backup FUNCAPI upload() only checks srcfile/dstfile for emptiness then mv without path validation. srcfile=../../../etc/shadow -> root arbitrary read (shadow exfiltrated 212 bytes plaintext). dstfile=../../../tmp/... -> root arbitrary write. Runtime three-state PoC. Vendor notified 2026-11-30.

## Full Evidence

Complete runtime PoC evidence (three-state captures with firmware build hash) was submitted directly to MITRE via the CNA-LR portal. The vendor (iKuai, www.ikuai8.com) was notified before disclosure.
