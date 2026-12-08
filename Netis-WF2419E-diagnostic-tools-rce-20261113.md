# VulDB Submission Draft — Netis WF2419E Diagnostic Tools Command Injection (root RCE)

## Title
Netis WF2419E (latest firmware V2.2.40982 and V3.2.40537) allows an authenticated remote attacker to execute arbitrary commands as root via the network diagnostic tools (ping/traceroute): the user-controlled target address (tools_ip_url) is stored without validation and later concatenated unescaped into shell commands executed by system().

## CVSS 3.1
8.8 High — AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

## CWE
- CWE-78: OS Command Injection
- CWE-121: Stack-based Buffer Overflow (same value, sprintf into 100-byte stack buffer)

## Affected Component
/bin/cscripts (network_test_sh function) + /web/cgi-bin/cgitest.cgi (netcore_set tools handler)
Firmware: WF2419E V2.2.40982 (latest 2.2 line) and V3.2.40537 (latest 3.x line), from www.netis-systems.com

## Description
The diagnostic page target address (tools_ip_url, MIB id 0x8a6) is stored by cgitest.cgi with no validation — adjacent numeric fields (tools_count/pkt_size/timeout/ttl) are validated with check_digit(), but the address field is not. network_test_sh() later builds shell commands without escaping:

  ping:       sprintf(cmd, "ping -c %d -s %d %s -W %d > %s &", ..., tools_ip_url, ...);
  traceroute: sprintf(cmd, "traceroute -I -m %d %s > %s &", ttl, tools_ip_url, ...);
  run_by_system(cmd);   /* system() — runs as root */

A target of `x;id>/tmp/pwn;` yields root command execution. The same value also overflows the 100-byte stack command buffer via sprintf (stack canary abort = DoS variant).

## Proof of Concept
Three-variant differential test against the unmodified vendor binaries (qemu MIPS full-system emulation with flash/MIB emulation):

| variant | tools_ip_url | result |
|---|---|---|
| control | 1.1.1.1 | normal ping output |
| ping branch | x;id>/tmp/pwn; | /tmp/pwn: uid=0(root) gid=0(root) groups=0(root) |
| traceroute branch | x;id>/tmp/pwn2; | /tmp/pwn2: uid=0(root) |

## Vendor Notification
Reported to support@netis-systems.com (2026-11-13). Public evidence page:
https://github.com/waterhunter2000-svg/vulnerability-reports/issues/[N]

## Dedup Statement
- CVE-2019-19356 (WF2419): covered only the traceroute tool on firmware V1.2.31805/V2.2.36123 (2019). The ping branch (tools_type=1, separate sprintf and MIB consumer) was never covered; our testing shows the diagnostics injection remains unfixed in both latest firmware lines seven years later.
- CVE-2023-38829: WF2409E (different product).
- CVE-2019-8985: Authorization header overflow in user_auth/user_ok — different sink and entry point.

## Discoverer
waterhunter2000-svg

