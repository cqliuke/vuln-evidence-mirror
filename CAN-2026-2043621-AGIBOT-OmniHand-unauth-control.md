# AGIBOT OmniHand SDK server — unauthenticated hand control API + CAN-frame injection client (CAN-2026-2043621)

**MITRE CAN:** CAN-2026-2043621
**Evidence date:** 2026-12-10 (mirror)  
**Status:** CVE ID requested via MITRE CNA-LR; this page is the durable evidence mirror.  
**Contact:** waterhunter2000@gmail.com

## Description (as submitted to MITRE)

The AGILINK OmniHand SDK (AgibotTech/agilink_omnihand_sdk), the official open-source SDK for AGIBOT's dexterous robotic hands, ships a control server (cpp/bin/omnihand/omnihand_server, also exposed as python -m omnihand_server) that provides the full robotic hand control API over HTTP and WebSocket on TCP port 8000, binding 0.0.0.0 by default and implementing no authentication of any kind. We verified the issues at runtime against the unmodified official binary (v1.1.11): no hand hardware is required to demonstrate them. (1) GET /health, GET /v1/hands and GET /v1/hands/methods?product_type=omnihand_2025 return data and the complete command catalog without credentials; the catalog includes motion commands such as set_joint_position, set_all_joint_positions and set_all_active_joint_angles, and the official openapi.yml declares security: [] (no security scheme). The WebSocket endpoint /ws accepts unauthenticated handshakes (HTTP 101). (2) POST /v1/hands accepts conn_method=zlgcan_tcp with an attacker-chosen host and port in conn_config; the server connects to the chosen TCP endpoint and begins emitting CANFD frames (verified: connection to a listener we controlled plus a 9-byte frame, server log line "ZLGCAN-WIFI connected to 127.0.0.1:9999 (channel 0)"), so an unauthenticated attacker can also use the service as a CAN-frame injection client toward any reachable endpoint. (3) CORS is fully open (Access-Control-Allow-Origin: * with GET, POST and DELETE), so any web page visited by an operator on the same network can drive the local hand API from the browser. Impact: an unauthenticated attacker on the robot's network can issue hand motion commands (physical safety) and pivot CAN traffic toward reachable industrial endpoints. CVSS 3.1: AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:H (8.3). CWE-306 with a CWE-918 component. Proof: https://github.com/waterhunter2000-svg/vulnerability-reports/issues/11 . Vendor notified at psirt@agibot.com on 2026-11-16 under their coordinated vulnerability disclosure policy; AGIBOT has no CNA, so MITRE CNA-LR assignment is requested. Public disclosure planned 2027-02-14 (90 days).


---

## Runtime PoC evidence

```
===== AGIBOT OmniHand Server — runtime PoC evidence (2026-11-16) =====
Server: cpp/bin/omnihand/omnihand_server v1.1.11 (x86-64, official SDK release)
Run: ./omnihand_server --host 0.0.0.0 --port 8000  (defaults; NO hand hardware attached)

--- 1) /health (no auth) ---
{"hands":1,"status":"ok"}
--- 2) /v1/hands list (no auth) ---
[{"capabilities":{"supports_active_joint_angle_cmd":true,"supports_calibration":true,"supports_control_mode":false,"supports_current":true,"supports_current_threshold":true,"supports_fault_state":true,"supports_joint_position_cmd":true,"supports_joint_velocity_cmd":true,"supports_mixed_control":true,"supports_tactile":true,"supports_tactile_3d":false,"supports_temperature":true},"conn_method":"zlgcan_tcp","connection_key":"zlgcan_tcp:127.0.0.1:9999:0:hand_device_id=0","connection_type":"zlgcan_tcp","descriptor":{"dof":10,"product_name":"OmniHand 2025","product_type":"omnihand_2025","supports_left_right":true},"hand_id":1,"hand_side":"left","hand_type":"omnihand_2025","product_type":"omnihand_2025"}]
--- 3) GET /v1/hands/methods?product_type=omnihand_2025 (NO session, NO auth) ---
{
    "commands": [
        {
            "category": "info",
            "name": "get_vendor_info"
        },
        {
            "category": "info",
            "name": "get_device_info"
        },
        {
            "category": "info",
            "name": "get_joint_names"
        },
        {
            "category": "position",
            "name": "get_all_joint_positions"
        },
        {
            "category": "position",
            "name": "get_joint_position",
            "params": [
                "joint_motor_index"
            ]
        },
        {
            "category": "position",
            "name": "set_joint_position",
            "params": [
                "joint_motor_index",
                "posi"
            ]
        },
        {
            "category": "position",
            "name": "set_all_joint_positions",
            "params": [
                "vec_posi"
            ]
        },
--- 4) CORS from attacker origin ---
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
Access-Control-Allow-Methods: GET, POST, DELETE, OPTIONS
Access-Control-Allow-Headers: Content-Type, Authorization
--- 5) WebSocket /ws handshake (no auth) ---
HTTP/1.1 101 Switching Protocols
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=

--- 6) UNAUTH session creation pointing at ARBITRARY TCP host ---
{"already_exists":true,"capabilities":{"supports_active_joint_angle_cmd":true,"supports_calibration":true,"supports_control_mode":false,"supports_current":true,"supports_current_threshold":true,"supports_fault_state":true,"supports_joint_position_cmd":true,"supports_joint_velocity_cmd":true,"supports_mixed_control":true,"supports_tactile":true,"supports_tactile_3d":false,"supports_temperature":true},"conn_method":"zlgcan_tcp","connection_key":"zlgcan_tcp:127.0.0.1:9999:0:hand_device_id=0","connection_type":"zlgcan_tcp","descriptor":{"dof":10,"product_name":"OmniHand 2025","product_type":"omnihand_2025","supports_left_right":true},"hand_id":1,"hand_side":"left","hand_type":"omnihand_2025","product_type":"omnihand_2025"}
--- 7) server log: outbound connect + first CAN frame ---
[ZLGCAN-WIFI] connected to 127.0.0.1:9999 (channel 0)
netcat listener received 9 bytes: 55 50 06 00 00 02 0b 01 0b

===== conclusion =====
Unauthenticated: health, session list, full command catalog (incl. set_all_joint_positions /
set_all_active_joint_angles), session creation with attacker-chosen zlgcan_tcp host:port
(verified outbound connection + CAN frame emission), WebSocket command channel, CORS wildcard.
```
