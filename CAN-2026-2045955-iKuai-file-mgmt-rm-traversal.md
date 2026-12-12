# iKuaiOS 3.7.26 — file_mgmt remove path traversal, root arbitrary deletion (CAN-2026-2045955)

**MITRE CAN:** CAN-2026-2045955
**Evidence date:** 2026-12-10 (mirror)  
**Status:** CVE ID requested via MITRE CNA-LR; this page is the durable evidence mirror.  
**Contact:** waterhunter2000@gmail.com

## Description (as submitted to MITRE)

iKuaiOS 3.7.26 Build202609111743: the file_mgmt FUNCAPI script's remove() passes srcname to rm -r with no name validation (sibling actions rename/newdir/newfile all validate), so ../ traversal from the USB-share subdirectory deletes ANY file or directory as root. Runtime three-state PoC against the official build image (S0/S1/S2/S3); /tmp canary file and directory tree both removed. CVSS 3.1 6.5 (7.2 considering config-db destruction). Vendor notified 2026-11-30.

---

## Runtime PoC evidence

*(source unavailable)*

## PoC script

*(source unavailable)*
