"""Network helpers: public IP, LAN discovery, ARP, OUI, port scanning."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import platform
import re
import socket
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, List, Optional, Sequence

from core.constants import CAMERA_PORTS, CAMERA_SERVICE_PORTS
from core.safety import (RateLimiter, SafetyError, is_global_ipv4,
                         is_lan_ip, is_rfc1918_ip, validate_cidr,
                         validate_rate_timeout)

log = logging.getLogger(__name__)

PUBLIC_IP_SERVICES = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
]
_PUBLIC_IP_CAP = 256

_FALLBACK_OUI = {
    "44:19:B6": "Hikvision", "3C:EF:8C": "Dahua", "50:C7:BF": "TP-Link",
    "64:09:80": "Xiaomi", "EC:71:DB": "Reolink", "00:40:8C": "Axis",
}

# Vendors whose hardware is (almost) always a camera/DVR/NVR.
STRONG_CAMERA_VENDORS = {
    "Hikvision", "Dahua", "Reolink", "Uniview", "Axis", "Vivotek",
    "Wyze", "Foscam", "Lorex",
}
# Vendors that also make routers, phones, access points and other IoT
# gear: a camera only when camera-service evidence supports it.
GENERIC_VENDORS = {"TP-Link", "Xiaomi", "Ubiquiti", "Honeywell"}
CAMERA_VENDORS = STRONG_CAMERA_VENDORS | GENERIC_VENDORS


def vendor_strength(vendor: Optional[str]) -> str:
    if vendor in STRONG_CAMERA_VENDORS:
        return "strong"
    if vendor in GENERIC_VENDORS:
        return "generic"
    return "unknown"


def camera_evidence(open_ports: Iterable[int] = (),
                    banners: Optional[Dict] = None,
                    discovery: Iterable[str] = ()) -> List[str]:
    """Camera-service evidence strings for one device."""
    evidence = []
    for port in open_ports or ():
        if port in CAMERA_SERVICE_PORTS:
            evidence.append("camera service port %d" % port)
    for banner in (banners or {}).values():
        if isinstance(banner, dict) and banner.get("camera_like"):
            evidence.append("camera banner")
            break
    for item in discovery or ():
        text = str(item).lower()
        if "onvif" in text or "rtsp" in text:
            evidence.append("discovery: %s" % item)
    return sorted(set(evidence))


def is_camera_device(vendor: Optional[str], open_ports: Iterable[int] = (),
                     banners: Optional[Dict] = None,
                     discovery: Iterable[str] = ()) -> bool:
    strength = vendor_strength(vendor)
    if strength == "strong":
        return True
    evidence = camera_evidence(open_ports, banners, discovery)
    if strength == "generic":
        return bool(evidence)
    return bool(evidence)


def load_oui(path: Optional[str] = None) -> Dict[str, str]:
    if path is None:
        path = os.path.join(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))), "data", "oui_cameras.json")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        if isinstance(data, dict) and data:
            return {str(k).upper(): str(v) for k, v in data.items()}
    except (OSError, ValueError):
        log.debug("OUI data file not loaded, using built-in table")
    return dict(_FALLBACK_OUI)


def vendor_for_mac(mac: str, oui: Optional[Dict[str, str]] = None) \
        -> Optional[str]:
    if not mac:
        return None
    normalized = mac.strip().upper().replace("-", ":")
    parts = [p.zfill(2) for p in normalized.split(":")]
    prefix = ":".join(parts[:3])
    table = oui if oui is not None else load_oui()
    return table.get(prefix)


def parse_public_ip(text: str) -> Optional[str]:
    """Accept only a genuinely global IPv4 address from a service reply."""
    stripped = (text or "").strip()
    candidate = stripped.split()[0] if stripped else ""
    return candidate if is_global_ipv4(candidate) else None


def _fetch_text(url: str, timeout: float) -> str:
    try:
        import requests  # optional, used when installed
    except ImportError:
        requests = None
    if requests is not None:
        response = requests.get(url, timeout=timeout, stream=True)
        try:
            if response.status_code != 200:
                raise OSError("public IP service HTTP %s"
                              % response.status_code)
            return response.raw.read(_PUBLIC_IP_CAP, decode_content=True) \
                .decode("utf-8", "replace")
        finally:
            response.close()
    request = urllib.request.Request(
        url, headers={"User-Agent": "IoT-CAMERA-LEAK-FINDER/3.2.0"})
    with urllib.request.urlopen(request, timeout=timeout) as handle:
        status = getattr(handle, "status", 200)
        if status != 200:
            raise OSError("public IP service HTTP %s" % status)
        return handle.read(_PUBLIC_IP_CAP).decode("utf-8", "replace")


def detect_public_ip(timeout: float = 3.0,
                     fetch: Callable[[str, float], str] = _fetch_text,
                     services: Iterable[str] = PUBLIC_IP_SERVICES) \
        -> Optional[str]:
    for url in services:
        try:
            ip = parse_public_ip(fetch(url, timeout))
        except Exception as exc:  # network errors vary by platform
            log.debug("public IP service %s: %s", url, type(exc).__name__)
            continue
        if ip:
            return ip
    return None


def local_ip() -> Optional[str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("8.8.8.8", 80))  # route selection only, sends nothing
        return sock.getsockname()[0]
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return None
    finally:
        sock.close()


def local_network(ip: Optional[str] = None) -> Optional[str]:
    """Own LAN /24, or None when this device has no LAN address.

    A public or CGNAT (100.64.0.0/10) address means the device is not
    behind a normal home router, so no neighbouring range is scanned.
    """
    ip = ip if ip is not None else local_ip()
    if not ip or not (is_rfc1918_ip(ip) or str(ip).startswith("169.254.")):
        return None
    try:
        return str(validate_cidr(ip + "/24"))
    except SafetyError:
        return None


_ARP_LINE = re.compile(
    r"\b(\d{1,3}(?:\.\d{1,3}){3})\b[^\n]*?"
    r"\b([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})\b")


def _normalize_mac(mac: str) -> str:
    return ":".join(part.zfill(2) for part in
                    mac.replace("-", ":").upper().split(":"))


def parse_arp_table(text: str) -> Dict[str, str]:
    """Parse /proc/net/arp or Windows/macOS ``arp -a`` output to {ip: mac}."""
    entries: Dict[str, str] = {}
    for line in (text or "").splitlines():
        match = _ARP_LINE.search(line)
        if not match:
            continue
        ip_text, mac = match.group(1), _normalize_mac(match.group(2))
        if mac == "00:00:00:00:00:00" or mac == "FF:FF:FF:FF:FF:FF":
            continue
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            continue
        if isinstance(ip, ipaddress.IPv4Address):
            entries[str(ip)] = mac
    return entries


def read_arp_table(path: str = "/proc/net/arp",
                   runner: Callable = subprocess.run,
                   system: Optional[str] = None) -> Dict[str, str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            entries = parse_arp_table(handle.read())
        if entries:
            return entries
    except OSError:
        pass
    # Windows and macOS have no /proc/net/arp; use the system arp table.
    try:
        result = runner(["arp", "-a"], stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, timeout=5)
        output = getattr(result, "stdout", b"") or b""
        if isinstance(output, bytes):
            output = output.decode("utf-8", "replace")
        return parse_arp_table(output)
    except (OSError, subprocess.SubprocessError):
        return {}


def ping_command(host: str, timeout: float = 1.0,
                 system: Optional[str] = None) -> List[str]:
    name = (system or platform.system()).lower()
    if name.startswith("win"):
        return ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    if name == "darwin":  # macOS -W is milliseconds
        return ["ping", "-c", "1", "-W", str(int(timeout * 1000)), host]
    return ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]


def ping_host(host: str, timeout: float = 1.0,
              runner: Callable = subprocess.run,
              system: Optional[str] = None) -> bool:
    try:
        result = runner(ping_command(host, timeout, system),
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL, timeout=timeout + 2)
    except (OSError, subprocess.SubprocessError):
        return False
    return getattr(result, "returncode", 1) == 0


def tcp_connect(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def scan_ports(host: str, ports: Iterable[int] = CAMERA_PORTS,
               rate: float = 20, timeout: float = 3.0,
               connect: Callable[[str, int, float], bool] = tcp_connect,
               limiter: Optional[RateLimiter] = None) -> List[int]:
    """Threaded TCP connect scan, paced by the rate limiter."""
    validate_rate_timeout(rate, timeout)
    port_list = []
    for port in ports:
        port = int(port)
        if not 1 <= port <= 65535:
            raise SafetyError("Port out of range 1-65535: %d" % port)
        if port not in port_list:
            port_list.append(port)
    if not port_list:
        return []
    limiter = limiter or RateLimiter(rate)

    def probe(port: int) -> Optional[int]:
        limiter.acquire()
        return port if connect(host, port, timeout) else None

    workers = max(1, min(32, len(port_list)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(probe, port_list))
    return sorted(p for p in results if p is not None)


def discover_lan(network: str, rate: float = 20, timeout: float = 3.0,
                 ping: Callable[[str, float], bool] = ping_host,
                 connect: Callable[[str, int, float], bool] = tcp_connect,
                 arp: Optional[Dict[str, str]] = None,
                 oui: Optional[Dict[str, str]] = None,
                 ports: Sequence[int] = CAMERA_PORTS) -> List[Dict]:
    """Find live LAN hosts, then check camera ports on responders.

    The range is validated here as well as in the CLI, so this function
    can never be used to scan a public range or anything over /24.
    """
    validate_rate_timeout(rate, timeout)
    net = validate_cidr(network)
    hosts = [str(h) for h in net.hosts()]
    limiter = RateLimiter(rate)
    arp = arp if arp is not None else read_arp_table()
    arp = {ip: mac for ip, mac in arp.items()
           if is_lan_ip(ip) and ipaddress.ip_address(ip) in net}
    table = oui if oui is not None else load_oui()

    def alive(host: str) -> Optional[str]:
        limiter.acquire()
        if host in arp or ping(host, min(timeout, 1.0)):
            return host
        for port in (80, 554):
            limiter.acquire()
            if connect(host, port, min(timeout, 1.0)):
                return host
        return None

    with ThreadPoolExecutor(max_workers=32) as pool:
        live = [h for h in pool.map(alive, hosts) if h]

    devices = []
    for host in sorted(live, key=lambda h: ipaddress.ip_address(h)):
        open_ports = scan_ports(host, ports, rate, timeout,
                                connect=connect, limiter=limiter)
        mac = arp.get(host, "")
        vendor = vendor_for_mac(mac, table)
        evidence = camera_evidence(open_ports)
        devices.append({
            "ip": host, "mac": mac, "vendor": vendor or "",
            "vendor_strength": vendor_strength(vendor),
            "is_camera_vendor": is_camera_device(vendor, open_ports),
            "camera_evidence": evidence,
            "discovery": [],
            "open_ports": open_ports, "banners": {},
        })
    return devices
