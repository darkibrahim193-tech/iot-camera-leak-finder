"""External exposure: Shodan lookup for the user's own IP + manual guide.

The Shodan key is read only from the SHODAN_API_KEY environment
variable and is never printed or logged.
"""
from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Callable, Dict, Optional

from core.constants import CAMERA_PORTS, PORT_SERVICES

log = logging.getLogger(__name__)


def parse_shodan_host(data: Dict) -> Dict:
    ports = sorted(int(p) for p in data.get("ports", []) or [])
    services = []
    for item in data.get("data", []) or []:
        services.append({
            "port": item.get("port"),
            "transport": item.get("transport", ""),
            "product": item.get("product", ""),
            "version": item.get("version", ""),
        })
    return {
        "ip": data.get("ip_str", ""),
        "open_ports": ports,
        "camera_ports_open": [p for p in ports if p in CAMERA_PORTS],
        "org": data.get("org", ""),
        "isp": data.get("isp", ""),
        "hostnames": data.get("hostnames", []) or [],
        "services": services,
        "status": "ok",
    }


def shodan_lookup(ip: str, timeout: float = 5.0,
                  opener: Optional[Callable] = None,
                  environ: Optional[Dict[str, str]] = None) -> Dict:
    env = environ if environ is not None else os.environ
    key = env.get("SHODAN_API_KEY", "").strip()
    if not key:
        return {"status": "no_key", "ip": ip, "open_ports": [],
                "camera_ports_open": [],
                "message": "SHODAN_API_KEY is not set. Set it in your "
                           "environment to run the Shodan check, or use "
                           "the manual outside check."}
    url = "https://api.shodan.io/shodan/host/%s?key=%s" % (
        urllib.parse.quote(ip), urllib.parse.quote(key))
    request = urllib.request.Request(
        url, headers={"User-Agent": "IoT-CAMERA-LEAK-FINDER/3.2.0"})
    open_fn = opener or urllib.request.urlopen
    try:
        with open_fn(request, timeout=timeout) as handle:
            payload = json.loads(handle.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"status": "not_found", "ip": ip, "open_ports": [],
                    "camera_ports_open": [],
                    "message": "Shodan has no record for this IP. "
                               "No camera ports are listed for it."}
        if exc.code in (401, 403):
            return {"status": "auth_error", "ip": ip, "open_ports": [],
                    "camera_ports_open": [],
                    "message": "Shodan rejected the API key in "
                               "SHODAN_API_KEY. Check the key value in "
                               "your environment."}
        return {"status": "error", "ip": ip, "open_ports": [],
                "camera_ports_open": [],
                "message": "Shodan returned HTTP %s." % exc.code}
    except (OSError, ValueError) as exc:
        log.debug("shodan lookup failed: %s", type(exc).__name__)
        return {"status": "error", "ip": ip, "open_ports": [],
                "camera_ports_open": [],
                "message": "Shodan check did not complete. Check the "
                           "internet connection and run it again."}
    return parse_shodan_host(payload)


def manual_external_guide(public_ip: Optional[str]) -> Dict:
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
            "%d (%s)" % (p, PORT_SERVICES.get(p, "")) for p in CAMERA_PORTS),
        "Every port answering from mobile data needs a fix: remove "
        "the router port-forward, turn off UPnP, and use the vendor "
        "P2P cloud app or a VPN for remote viewing.",
        "After the fix, repeat this mobile-data check and confirm "
        "the camera ports no longer answer.",
    ]
    return {"status": "manual", "ip": public_ip or "", "steps": steps,
            "ports_to_test": list(CAMERA_PORTS), "open_ports": [],
            "camera_ports_open": []}
