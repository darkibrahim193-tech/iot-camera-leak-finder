"""External exposure: Shodan lookup for the user's own IP + manual guide.

The Shodan key is read only from the SHODAN_API_KEY environment
variable and is never printed or logged.
"""
from __future__ import annotations

import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from core.constants import CAMERA_PORTS, HTTP_PORTS, PORT_SERVICES
from scanners.camera import banner_is_camera_like

log = logging.getLogger(__name__)
_SHODAN_CAP = 1024 * 1024


def _valid_port(value: object) -> Optional[int]:
    if isinstance(value, bool):
        return None
    try:
        port = int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return port if 1 <= port <= 65535 else None


def parse_banner_hint(banner: str) -> Dict:
    """HTTP status / login-prompt hint from a Shodan service banner."""
    text = banner or ""
    match = re.search(r"HTTP/\d\.\d\s+(\d{3})", text)
    status = int(match.group(1)) if match else 0
    www = ""
    www_match = re.search(r"(?im)^WWW-Authenticate:\s*(.+)$", text)
    if www_match:
        www = www_match.group(1).strip()
    server_match = re.search(r"(?im)^Server:\s*(.+)$", text)
    server = server_match.group(1).strip() if server_match else ""
    auth_required: Optional[bool] = None
    if status:
        auth_required = status == 401 or bool(www)
    return {"status": status, "server": server,
            "www_authenticate": www, "auth_required": auth_required,
            "camera_like": banner_is_camera_like(server, www, "http")}


def parse_shodan_host(data: object,
                      camera_ports: Sequence[int] = CAMERA_PORTS) -> Dict:
    if not isinstance(data, dict):
        data = {}
    ports = sorted({p for p in (_valid_port(v)
                                 for v in data.get("ports", []) or [])
                    if p is not None})
    services: List[Dict] = []
    no_auth_ports: List[int] = []
    items = data.get("data", []) or []
    if not isinstance(items, list):
        items = []
    for item in items:
        if not isinstance(item, dict):
            continue
        port = _valid_port(item.get("port"))
        if port is None:
            continue
        hint = parse_banner_hint(str(item.get("data", "") or ""))
        product = str(item.get("product", "") or "")
        service = {
            "port": port,
            "transport": str(item.get("transport", "") or ""),
            "product": product,
            "version": str(item.get("version", "") or ""),
            "status": hint["status"],
            "server": hint["server"],
            "auth_required": hint["auth_required"],
            "camera_like": hint["camera_like"]
            or banner_is_camera_like(product, "", "http"),
        }
        services.append(service)
        if port in HTTP_PORTS and port in camera_ports \
                and hint["status"] == 200 \
                and hint["auth_required"] is False:
            no_auth_ports.append(port)
    hostnames = data.get("hostnames", []) or []
    return {
        "ip": str(data.get("ip_str", "") or ""),
        "open_ports": ports,
        "camera_ports_open": [p for p in ports if p in camera_ports],
        "http_no_auth_ports": sorted(set(no_auth_ports)),
        "org": str(data.get("org", "") or ""),
        "isp": str(data.get("isp", "") or ""),
        "hostnames": ([str(h) for h in hostnames]
                      if isinstance(hostnames, list) else []),
        "services": services,
        "status": "ok",
    }


def _error_result(status: str, ip: str, message: str) -> Dict:
    return {"status": status, "ip": ip, "open_ports": [],
            "camera_ports_open": [], "http_no_auth_ports": [],
            "services": [], "message": message}


def shodan_lookup(ip: str, timeout: float = 5.0,
                  opener: Optional[Callable] = None,
                  environ: Optional[Dict[str, str]] = None,
                  camera_ports: Sequence[int] = CAMERA_PORTS) -> Dict:
    env = environ if environ is not None else os.environ
    key = env.get("SHODAN_API_KEY", "").strip()
    if not key:
        return _error_result(
            "no_key", ip,
            "SHODAN_API_KEY is not set. Set it in your environment to "
            "run the Shodan check, or use the manual outside check.")
    url = "https://api.shodan.io/shodan/host/%s?key=%s" % (
        urllib.parse.quote(ip), urllib.parse.quote(key))
    request = urllib.request.Request(
        url, headers={"User-Agent": "IoT-CAMERA-LEAK-FINDER/3.2.0"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as handle:
            status = getattr(handle, "status", None)
            if status is None and hasattr(handle, "getcode"):
                status = handle.getcode()
            if status not in (None, 200):
                raise urllib.error.HTTPError(url, status, "HTTP error",
                                             {}, None)
            payload = json.loads(
                handle.read(_SHODAN_CAP).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return _error_result(
                "not_found", ip,
                "Shodan has no record for this IP. "
                "No camera ports are listed for it.")
        if exc.code in (401, 403):
            return _error_result(
                "auth_error", ip,
                "Shodan rejected the API key in SHODAN_API_KEY. "
                "Check the key value in your environment.")
        return _error_result("error", ip,
                             "Shodan returned HTTP %s." % exc.code)
    except (OSError, ValueError) as exc:
        log.debug("shodan lookup failed: %s", type(exc).__name__)
        return _error_result(
            "error", ip,
            "Shodan check did not complete. Check the internet "
            "connection and run it again.")
    if not isinstance(payload, dict):
        return _error_result(
            "error", ip,
            "Shodan check did not complete. Check the internet "
            "connection and run it again.")
    return parse_shodan_host(payload, camera_ports=camera_ports)


def manual_external_guide(public_ip: Optional[str],
                          ports: Iterable[int] = CAMERA_PORTS) -> Dict:
    port_list = list(ports)
    ip_text = public_ip or "your public IP (shown above)"
    steps = [
        "Turn off Wi-Fi on your phone so it uses mobile data. "
        "This gives the true outside view of your home network.",
        "External view: run the Shodan check, or test from mobile "
        "data, for the outside result.",
        "From mobile data, open http://%s:8080 and http://%s in the "
        "phone browser. A camera login page loading here means the "
        "camera is reachable from the internet." % (ip_text, ip_text),
        "Check each camera port from mobile data with a port-check "
        "app or website, using your public IP: %s." % ip_text,
        "Ports to test: " + ", ".join(
            "%d (%s)" % (p, PORT_SERVICES.get(p, "camera service"))
            for p in port_list),
        "Every port answering from mobile data needs a fix: remove "
        "the router port-forward, turn off UPnP, and use the vendor "
        "P2P cloud app or a VPN for remote viewing.",
        "After the fix, repeat this mobile-data check and confirm "
        "the camera ports no longer answer.",
    ]
    return {"status": "manual", "ip": public_ip or "", "steps": steps,
            "ports_to_test": port_list, "open_ports": [],
            "camera_ports_open": [], "http_no_auth_ports": []}
