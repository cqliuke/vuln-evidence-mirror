# iKuaiOS 3.7.26 - ik_warning base64 SQL injection with file I/O (CAN-2026-2044112)

**MITRE CAN:** CAN-2026-2044112
**Evidence date:** 2026-12-10 (mirror)
**Contact:** waterhunter2000@gmail.com

## Description (as submitted to MITRE)

iKuaiOS 3.7.26: the ik_warning handler base64-decodes a request parameter and concatenates it into SQL without parameterization - SQL injection supporting file I/O (INTO OUTFILE), reachable by authenticated admin. Runtime PoC: /etc/passwd read confirmed, /root/pwn_root.txt write confirmed, /etc/shadow substring read confirmed. Vendor notified 2026-11-19.

## Full Evidence

Complete runtime PoC evidence (raw request/response captures with firmware build hash) was submitted directly to MITRE via the CNA-LR portal. The vendor (iKuai, www.ikuai8.com) was notified before disclosure.
