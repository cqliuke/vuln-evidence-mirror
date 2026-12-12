# Vulnerability Report Evidence Mirror

Public evidence mirror for coordinated-disclosure security reports authored by **waterhunter2000-svg**
(the account is temporarily suspended pending a GitHub Support review, ticket #5107691; contactable at waterhunter2000@gmail.com).

These documents mirror the public evidence pages previously hosted at
`github.com/waterhunter2000-svg/vulnerability-reports` (issues #5, #6, #7, #8, #9, #11, #12, #13, #14, #18),
referenced by VulDB submissions and MITRE CNA-LR CVE ID requests.

## VulDB submissions

- VulDB submit #1092649 — ADSLR/飞鱼星 HV:MB4P series wireless AP, firmware upload interface command injection (root, CWE-78/CWE-121)
- VulDB submit #1093909 — Netis WF2419E diagnostic tools command injection (root, CWE-78/CWE-121), firmware V2.2.40982 / V3.2.40537

Files:
- `ADSLR-feiyuxing-MB4P-upload-rce-20261108-EN.md` — **English version** (primary)
- `ADSLR-feiyuxing-MB4P-upload-rce-20261108.md` — Chinese original
- `Netis-WF2419E-diagnostic-tools-rce-20261113.md` — English

## MITRE CNA-LR evidence (CAN requests)

Durable evidence bundles for CVE ID requests submitted to MITRE (cve-request@mitre.org). Each file contains the
report description and the full runtime proof (request/response captures, hashes, PoC) originally hosted on the
waterhunter2000-svg evidence pages now covered by this mirror.

| CAN | File | Subject |
| --- | --- | --- |
| CAN-2026-2043513 | `CAN-2026-2043513-Netis-N2-wps-set-rce.md` | Netis N2 — WPS set handler root command injection |
| CAN-2026-2043621 | `CAN-2026-2043621-AGIBOT-OmniHand-unauth-control.md` | AGIBOT OmniHand — unauthenticated REST/WS control + CAN frame injection |
| CAN-2026-2043623 | `CAN-2026-2043623-Netis-WF2419E-cfgseq-rce.md` | Netis WF2419E — configuration sequence handler root command injection |
| CAN-2026-2043624 | `CAN-2026-2043624-Netis-WF2409E-cfgseq-rce.md` | Netis WF2409E — configuration sequence handler root command injection |
| CAN-2026-2043625 | `CAN-2026-2043625-Ecovacs-T9-reqDo-rce.md` | Ecovacs T9 AIVI — unauthenticated /reqDo.cgi root RCE |
| CAN-2026-2043698 | `CAN-2026-2043698-WPS-pin_host-root-rce.md` | Netis WF2409E/WF2419E — WPS pin_host root command injection |
| CAN-2026-2043760 | `CAN-2026-2043760-LevelOne-WGR8032-peerPin-rce.md` | LevelOne WGR-8032 — WPS peerPin root command injection |
| CAN-2026-2045874 | `CAN-2026-2045874-LevelOne-WGR8032-wlanif-rce.md` | LevelOne WGR-8032 — formWlSiteSurvey wlanif root command injection (3 sinks) |

All findings were reported to the respective vendors before publication (ADSLR: tech@adslr.com 2026-11-08;
Netis: support@netis-systems.com 2026-11-13; LevelOne/CP Technologies: 2026-11-17 / 2026-11-29;
Ecovacs: security@ecovacs.com 2026-11-16; AGIBOT: psirt@agibot.com 2026-11-16).


### Additional CNA-LR requests (evidence bundles)

| CAN | File | Subject |
| --- | --- | --- |
| CAN-2026-2045486 | `CAN-2026-2045486-rosbridge-CSWSH-takeover.md` | rosbridge_suite — cross-origin WebSocket hijack |
| CAN-2026-2045517 | `CAN-2026-2045517-z2m-auth-bypass.md` | zigbee2mqtt — auth_token validation bypass |
| CAN-2026-2045587 | `CAN-2026-2045587-z2m-OTA-traversal.md` | zigbee2mqtt — OTA hex.file_name path traversal |
| CAN-2026-2045608 | `CAN-2026-2045608-rosbridge-DoS.md` | rosbridge_suite — unauthenticated CPU DoS |
| CAN-2026-2045070 | `CAN-2026-2045070-CSAI-skills-path-traversal.md` | CyberStrikeAI — Skills path traversal |
| CAN-2026-2044057 | `CAN-2026-2044057-iKuai-upgrade-json-rce.md` | iKuai — upgrade package JSON injection RCE |
| CAN-2026-2044058 | `CAN-2026-2044058-iKuai-tar-symlink-traversal.md` | iKuai — upgrade tar symlink traversal |
| CAN-2026-2044112 | `CAN-2026-2044112-iKuai-sqli-fileio.md` | iKuai — base64 SQL injection with file I/O |
| CAN-2026-2045955 | `CAN-2026-2045955-iKuai-file-mgmt-rm-traversal.md` | iKuai — file_mgmt remove traversal (root deletion) |
| CAN-2026-2045957 | `CAN-2026-2045957-iKuai-backup-traversal.md` | iKuai — backup upload traversal (root read/write) |

In total this mirror hosts durable evidence for 18 CNA-LR CVE ID requests submitted to MITRE.
