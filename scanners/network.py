"""Network helpers: public IP, LAN discovery, ARP, OUI, port scanning."""
from __future__ import annotations

import ipaddress
import json
import logging
import os
import platform
import socket
import subprocess
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, Iterable, List, Optional

from core.constants import CAMERA_PORTS
from core.safety import RateLimiter

log = logging.getLogger(__name__)

PUBLIC_IP_SERVICES = [
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
]

_FALLBACK_OUI = {
    "44:19:B6": "Hikvision", "3C:EF:8C": "Dahua", "50:C7:BF": "TP-Link",
    "64:09:80": "Xiaomi", "EC:71:DB": "Reolink", "00:40:8C": "Axis",
}

CAMERA_VENDORS = {
    "Hikvision", "Dahua", "TP-Link", "Xiaomi", "Reolink", "Uniview",
    "Axis", "Vivotek", "Wyze", "Foscam", "Ubiquiti", "Lorex", "Honeywell",
}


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


def vendor_for_mac(mac: str, oui: Optional[Dict[str, str]] = None) -> Optional[str]:
    if not mac:
        return None
    normalized = mac.strip().upper().replace("-", ":")
    prefix = ":".join(normalized.split(":")[:3])
    table = oui if oui is not None else load_oui()
    return table.get(prefix)


def parse_public_ip(text: str) -> Optional[str]:
    candidate = (text or "").strip().split()[0] if (text or "").strip() else ""
    try:
        ip = ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return str(ip) if isinstance(ip, ipaddress.IPv4Address) else None


def _fetch_text(url: str, timeout: float) -> str:
    try:
        import requests  # optional, used when installed
        response = requests.get(url, timeout=timeout)
        return response.text
    except ImportError:
        request = urllib.request.Request(
            url, headers={"User-Agent": "IoT-CAMERA-LEAK-FINDER/3.2.0"})
        with urllib.request.urlopen(request, timeout=timeout) as handle:
            return handle.read(256).decode("utf-8", "replace")


def detect_public_ip(timeout: float = 3.0,
                     fetch: Callable[[str, float], str] = _fetch_text,
                     services: Iterable[str] = PUBLIC_IP_SERVICES) -> Optional[str]:
    for url in services:
        try:
            ip = parse_public_ip(fetch(url, timeout))
        except Exception as exc:  # network errors vary by platform
            log.debug("public IP service %s: %s", url, exc)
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


def local_network() -> Optional[str]:
    ip = local_ip()
    if not ip:
        return None
    try:
        return str(ipaddress.ip_network(ip + "/24", strict=False))
    except ValueError:
        return None


def parse_arp_table(text: str) -> Dict[str, str]:
    """Parse /proc/net/arp content into {ip: mac}."""
    entries: Dict[str, str] = {}
    for line in (text or "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4 and ":" in parts[3]:
            mac = parts[3].upper()
            if mac != "00:00:00:00:00:00":
                entries[parts[0]] = mac
    return entries


def read_arp_table(path: str = "/proc/net/arp") -> Dict[str, str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return parse_arp_table(handle.read())
    except OSError:
        return {}


def ping_host(host: str, timeout: float = 1.0,
              runner: Callable = subprocess.run) -> bool:
    if platform.system().lower().startswith("win"):
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout))), host]
    try:
        result = runner(cmd, stdout=subprocess.DEVNULL,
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
    limiter = limiter or RateLimiter(rate)
    port_list = list(ports)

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
                 oui: Optional[Dict[str, str]] = None) -> List[Dict]:
    """Find live LAN hosts, then check camera ports on responders."""
    net = ipaddress.ip_network(network, strict=False)
    hosts = [str(h) for h in net.hosts()]
    limiter = RateLimiter(rate)
    arp = arp if arp is not None else read_arp_table()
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
        open_ports = scan_ports(host, CAMERA_PORTS, rate, timeout,
                                connect=connect, limiter=limiter)
        mac = arp.get(host, "")
        vendor = vendor_for_mac(mac, table)
        devices.append({
            "ip": host, "mac": mac, "vendor": vendor or "",
            "is_camera_vendor": vendor in CAMERA_VENDORS,
            "open_ports": open_ports, "banners": {},
        })
    return devices
