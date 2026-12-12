# Descriptions as submitted to MITRE (verbatim) — PART 2/2

Vendor notification: support@netis-systems.com, 2026-11-15 (no reply as of 2026-11-15)
Dedup: CVE-2023-38829 covers only ping/traceroute diagnostic tools on WF2409E; CVE-2023-42336 is a
shadow.sample credential issue on WF2409Ev4; CVE-2026-108898 is XSS in Wireless Settings. No CVE
covers config_sequence / /tmp/ap_sequence (checked 2026-11-15).
---
```

## CAN-2026-2043625 — Ecovacs T9 reqDo RCE

```
The Ecovacs T9 AIVI robot vacuum firmware 1.4.9 (platform T9AF_px30) runs GoAhead 4.1.2 on all interfaces at TCP port 8888, started at boot by /etc/rc.d/goahead.sh with /etc/www/route.txt. The route table applies authentication only to /auth/basic/ and to the form login on /; the CGI route (extension=cgi, fcgi, mycgi) is not authenticated. POST /reqDo.cgi executes /etc/www/reqDo, which parses JSON commands selected by the "td" key (GetDevInfo, GetCredential, GetWCInfo, GetNetworkLog, SetFct, SetApConfig). The SetApConfig command copies the JSON fields sc, sck2 and lb unescaped into the shell command td="SetApConfig" SSID="%s" PASSPHRASE="%s" sc="%s" sck2="%s" lb="%s" followed by the hook script path, and runs it with popen() as root; SSID and passphrase are Base64-encoded but sc, sck2 and lb are not.

Verification (unmodified vendor firmware, unpacked from the official OTA package, executed in an aarch64 container with the vendor rootfs): an unauthenticated POST /reqDo.cgi with body {"td":"SetApConfig","s":"a","p":"b","sc":"$(id>/tmp/pwn_eco)","sck2":"2","lb":"3"} returns {"ret":"ok"} and /tmp/pwn_eco contains uid=0 gid=0(root) groups=0(root). A quote-break variant in sc also executes (uid=0). The unauthenticated command {"td":"GetDevInfo"} returns device identifiers and IoT credential fields (sn, mid, mach_pwd, wifi_mac, eco_iot, dj_joylink_iot, ali_feiyan_iot).

Impact: any host on the robot's network can execute arbitrary commands as root, read device credentials and persist, without any authentication. CVSS 3.1: AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (8.8 High; AV:N would be 9.8). CWE-78 with a CWE-306 component.

Binaries: reqDo sha256 60c08cb0aa46d161d0336c4dc7592ff3f612bf72b6a8f941c78b51b872f15602; goahead sha256 4d952f6d87b25d5f9dc8a1b3bb5d3045e94d089eaefb6f0ed0ce04507296fdff; libgo.so sha256 49a13b16b938e468f51eff78f4e0700cc29dc629de2bd8ebfc7093cf5f6e41bf.

Dedup: the Ecovacs 2024-2025 batch (16 CVEs including CVE-2024-52331 and CVE-2025-30199, 52325, 52331, 11147, 12078) covers firmware signature, deterministic keys, BLE static keys, WiFi provisioning and TLS. No CVE covers GoAhead, port 8888, reqDo.cgi or the sc parameter (NVD keyword search and public web search, 2026-11-16).

Vendor notified at security@ecovacs.com on 2026-11-16. Proof with the full request and response transcript: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/12
```

## CAN-2026-2043698 — Netis WPS pin_host RCE

```
The Netis WF2409E V2.3.40982 and WF2419E V2.2.40982 routers ship the identical /bin/cgitest.cgi binary (md5 1dfa27c08d0b1926bb7f1c72a324ee03). Its igd_wps_set handler (igd_config.c) contains a command injection in the WPS "pin" flow: when the WPS-configured flag (MIB 0x10e) is set, it executes sprintf(buf,"echo %s > /var/wps_peer_pin", wps_struct+0x41) followed by system(buf), where wps_struct+0x41 holds the unfiltered "pin_host" form value (strcpy'd from get_form_value("pin_host")). The web app (netcore_set_cgi) fills the struct from the request and calls igd_wps_set whenever the "wps_set" form value equals "ap" or "repeater".

Exploitation requires two authenticated POSTs to /cgi-bin/netcore_set.cgi (the web UI uses HTTP Digest authentication):
1) wps_set=ap&wps_mode=enable&wps_enable=0 -> the "enable" branch sets MIB 0x10e=1 (persisted to flash);
2) wps_set=ap&wps_mode=pin&wps_enable=0&pin_host=x;id>/tmp/pwnB; -> the pin branch sees 0x10e != 0 and runs system("echo x;id>/tmp/pwnB; > /var/wps_peer_pin") as root; /tmp/pwnB then contains uid=0(root) gid=0(root) groups=0(root).

Verification: three-variant differential against the unmodified vendor binary (md5 above) under user-mode emulation (qemu-mips-static, vendor rootfs and flash image). Control (pin_host=12345678) performs no execution; the payload variants (x;id>/tmp/pwnB; and x;id>/tmp/pwnC; #) both yield uid=0(root). The system() call was additionally observed via qemu -strace: execve("/bin/sh",{"sh","-c","echo x;id>/tmp/pwnB; > /var/wps_peer_pin",NULL}).

Impact: an authenticated attacker on the network can execute arbitrary commands as root on the router. CVSS 3.1: AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H (8.8 High). CWE-78.

Dedup: CVE-2023-38829 covers only the diagnostic tools (ping/traceroute via tools_ip_url, different handler); CVE-2019-19356 covers the traceroute tool on older firmware; CVE-2019-8985 is an Authorization-header overflow; our separately requested CVEs CAN-2026-2043623/2043624 cover the config_sequence handler (other_para, different form key and command template); CAN-2026-2043513 covers the N2 product (different product and sink). No prior CVE covers igd_wps_set / pin_host / /var/wps_peer_pin (checked 2026-11-17).

Vendor was notified at support@netis-systems.com on 2026-11-17. Proof with the full request transcript, three-variant differential and qemu -strace capture: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/13
```

## CAN-2026-2043760 — LevelOne WGR-8032 peerPin RCE

```
LevelOne WGR-8032 wireless router firmware (image wgr8032.bin, rootfs build 2018-05-17) runs a Realtek-SDK Boa 0.94.14rc21 web server as root. The WPS configuration handler at /boafrm/formWsc copies the "peerPin" form parameter unquoted into a shell command: sprintf(buf, "echo %s > /var/wps_peer_pin", peerPin); system(buf); (boa address 0x43b1a8). A remote attacker who can reach the web UI can execute arbitrary commands as root (CWE-78). No credentials are required: the only request-level gate is a 30-second page-visit token that the server issues to any client that fetches /wlwps.html (the token is a hash of the client IP and MAC, stored in one of four slots). The WPS branch also requires MIB 0x10e (WPS enabled) to be non-zero; the same handler sets that flag through the legitimate request resetUnCfg=1&disableWPS=ON, so the complete chain is: GET /wlwps.html; POST /boafrm/formWsc with resetUnCfg=1&disableWPS=ON (returns 302 /countDownPage.htm); GET /wlwps.html again; POST /boafrm/formWsc with setPIN=12345678&peerPin=12345678;id>/var/tmp/pwn_l1;echo x. The final request executes "echo 12345678;id>/var/tmp/pwn_l1;echo x > /var/wps_peer_pin" as root and /var/tmp/pwn_l1 contains "uid=0(root) gid=0(root) groups=0(root)". A second variant using command substitution (peerPin=12345678$(id>/var/tmp/pwn_cmd)) also executes. A negative control without the resetUnCfg request does not execute the payload: the handler takes the WPS-disabled branch and only passes filtered digits to iwpriv, which confirms the gate semantics. The verification used the vendor rootfs under qemu-user emulation with the byte-identical vendor boa binary (md5 f7a296ad894a30e7711a7b941ead57e7); the only harness change was to the vendor libapmib.so so that apmib_init can run without physical flash, and the WPS gate was set exclusively through the legitimate resetUnCfg request. Affected image sha256 ea9a18ac8dcdc9963bcc6ecfa3d3f4d829afa051737ef299a0e14ab4c7702b17. CVSS 3.1: AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H = 8.8 (High); if the web UI is exposed to WAN the vector becomes AV:N and the score 9.8. Suggested fixes: validate peerPin as ^[0-9]{4,8}$ server-side, never build shell commands from request data, require authentication for all /boafrm handlers, and restrict the web UI to the LAN. Dedup: NVD keyword searches on 2026-11-17 for wgr-8032, LevelOne WGR and wps_peer_pin returned zero results; LevelOne's existing NVD entries cover other models (WBR-3460/6013/6012). The same Realtek SDK WPS pattern was reported separately for Netis WF2409E/WF2419E (CAN-2026-2043698) and is a different vendor and model. Vendor notification was sent on 2026-11-17 to LevelOne and CP Technologies contact addresses after the historic level1tech.com support domain stopped resolving. Public report: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/14 . Disclosure window ends 2027-02-15.
```

## CAN-2026-2045874 — LevelOne WGR-8032 wlanif RCE

```
LevelOne WGR-8032 firmware (image wgr8032.bin, rootfs build 2018-05-17) runs a Realtek-SDK Boa 0.94.14rc21 web server as root. The Pocket Site Survey handler at /boafrm/formWlSiteSurvey copies the "wlanif" form parameter unquoted into three separate shell commands - sprintf("ifconfig %s down"), sprintf("flash set_mib %s") and sprintf("ifconfig %s up") - each followed by system(). A remote attacker who can reach the web UI executes arbitrary commands as root (CWE-78). No credentials or tokens are required: the POST executes without any cookie. Runtime verification with the byte-identical vendor boa binary under emulation captured the exact shell argument strings passed to system(), confirmed all three sinks execute the injected commands, and a marker file written by the injected id command contains uid=0(root) gid=0(root) groups=0(root). The payload must be fully URL-encoded because raw semicolons are truncated by boa's form parser. This is distinct from the known formWlSiteSurvey stack buffer overflow via ifname (CWE-121) and from the WPS peerPin injection reported separately (different handler, parameter and sinks). Public report with runtime proof: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/18 . Vendor notification sent 2026-11-29 to info@level-one.com and support@cptech.com.
```
