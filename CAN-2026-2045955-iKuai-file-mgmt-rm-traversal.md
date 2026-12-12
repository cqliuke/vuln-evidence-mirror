# iKuaiOS 3.7.26 - file_mgmt remove path traversal, root arbitrary deletion (CAN-2026-2045955)

**MITRE CAN:** CAN-2026-2045955
**Evidence date:** 2026-12-10 (mirror)
**Contact:** waterhunter2000@gmail.com

## Description (as submitted to MITRE)

iKuaiOS 3.7.26 Build202609111743: the file_mgmt FUNCAPI script's remove() passes srcname to rm -r with no name validation (sibling actions rename/newdir/newfile all validate), so ../ traversal from the USB-share subdirectory deletes ANY file or directory as root. Runtime three-state PoC: /tmp canary file and directory tree both removed. Vendor notified 2026-11-30.

## Full Evidence

Complete runtime PoC evidence (three-state captures with firmware build hash) was submitted directly to MITRE via the CNA-LR portal. The vendor (iKuai, www.ikuai8.com) was notified before disclosure.
