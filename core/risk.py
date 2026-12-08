"""Risk scoring and the per-finding fix guide.

Scoring (deterministic, documented):
  external_rtsp_open      +35  RTSP port reachable from the internet
  external_camera_port    +12  each other camera port open externally (cap 36)
  external_http_no_auth   +25  camera web page answers without a login prompt
  upnp_camera_forward     +25  UPnP forward to a camera port (cap 40)
  upnp_forward            +5   other UPnP forward (cap 10)
  lan_rtsp_no_auth        +20  RTSP answers on LAN without a login prompt
  lan_http_no_auth        +15  camera web page on LAN without a login prompt
  camera_on_lan           +5   camera device present on the LAN
Total is capped at 100. Levels: <10 SAFE, <30 LOW, <55 MEDIUM,
<80 HIGH, otherwise CRITICAL.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Tuple

POINTS = {
    "external_rtsp_open": 35,
    "external_camera_port": 12,
    "external_http_no_auth": 25,
    "upnp_camera_forward": 25,
    "upnp_forward": 5,
    "lan_rtsp_no_auth": 20,
    "lan_http_no_auth": 15,
    "camera_on_lan": 5,
}
CAPS = {
    "external_camera_port": 36,
    "upnp_camera_forward": 40,
    "upnp_forward": 10,
}

FIX_GUIDE: Dict[str, str] = {
    "external_rtsp_open": (
        "Remove the port-forward for RTSP (554/8554) on the router. "
        "Watch the camera through its official P2P cloud app or a VPN "
        "into your home network instead of direct internet access."),
    "external_camera_port": (
        "Remove port-forwards for camera ports on the router and turn "
        "off remote access / DDNS exposure in the camera settings. "
        "Use the vendor P2P cloud app or a VPN for outside viewing."),
    "external_http_no_auth": (
        "Set a strong, unique camera password right away, enable the "
        "login requirement for the web interface, and remove the "
        "internet port-forward to the camera."),
    "upnp_camera_forward": (
        "Turn off UPnP on the router, delete the automatic forward to "
        "the camera, and restart the router so old mappings clear."),
    "upnp_forward": (
        "Turn off UPnP on the router unless a device truly needs it, "
        "then delete automatic forwards you do not recognise."),
    "lan_rtsp_no_auth": (
        "Enable RTSP authentication in the camera settings and set a "
        "strong, unique password. Keep cameras on a separate IoT "
        "VLAN or guest Wi-Fi network."),
    "lan_http_no_auth": (
        "Set a strong, unique camera password, change any factory "
        "default password, and keep cameras on a separate IoT VLAN "
        "or guest Wi-Fi network."),
    "camera_on_lan": (
        "Keep the camera firmware updated, change the factory default "
        "password, and place cameras on a separate IoT VLAN or guest "
        "Wi-Fi network."),
    "general": (
        "Update camera and router firmware, change default passwords, "
        "disable UPnP, remove unneeded port-forwards, and use VPN or "
        "the vendor P2P cloud app for remote viewing."),
}


def level_for(score: int) -> str:
    if score < 10:
        return "SAFE"
    if score < 30:
        return "LOW"
    if score < 55:
        return "MEDIUM"
    if score < 80:
        return "HIGH"
    return "CRITICAL"


def score_findings(findings: Iterable[Dict]) -> Tuple[int, str]:
    """Score a list of finding dicts, each with a ``code`` key."""
    totals: Dict[str, int] = {}
    for finding in findings:
        code = finding.get("code", "")
        if code in POINTS:
            totals[code] = totals.get(code, 0) + POINTS[code]
    score = 0
    for code, value in totals.items():
        score += min(value, CAPS.get(code, value))
    score = min(score, 100)
    return score, level_for(score)


def fix_for(code: str) -> str:
    return FIX_GUIDE.get(code, FIX_GUIDE["general"])


def attach_fixes(findings: List[Dict]) -> List[Dict]:
    for finding in findings:
        finding.setdefault("fix", fix_for(finding.get("code", "general")))
    return findings
