"""Camera service hints: HTTP/RTSP banners, mDNS, ONVIF WS-Discovery.

Banner checks send one unauthenticated HEAD / OPTIONS request and read
the status line and headers. No login is ever attempted and no stream
is requested.
"""
from __future__ import annotations

import ipaddress
import logging
import re
import socket
import ssl
import struct
import time
import urllib.parse
import uuid
from typing import Callable, Dict, Iterable, List, Optional, Tuple

log = logging.getLogger(__name__)

CAMERA_BANNER_WORDS = (
    "hikvision", "dahua", "reolink", "uniview", "axis", "vivotek",
    "foscam", "lorex", "wyze", "ip camera", "ipcamera", "network camera",
    "onvif", "rtsp", "dvr", "nvr", "cctv", "webcam",
)
_MAX_DISCOVERY_RECORDS = 128


def banner_is_camera_like(server: str, www_authenticate: str = "",
                          protocol: str = "") -> bool:
    text = "%s %s" % (server or "", www_authenticate or "")
    text = text.lower()
    if protocol.lower() == "rtsp":
        return True
    return any(word in text for word in CAMERA_BANNER_WORDS)


def _parse_headers(lines: List[str]) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return headers


def parse_http_response(raw: bytes) -> Dict:
    text = raw.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    status = 0
    match = re.match(r"HTTP/\d\.\d\s+(\d{3})", lines[0]) if lines else None
    if match:
        status = int(match.group(1))
    headers = _parse_headers(lines)
    server = headers.get("server", "")
    www = headers.get("www-authenticate", "")
    return {
        "status": status,
        "server": server,
        "www_authenticate": www,
        "auth_required": status == 401 or bool(www),
        "camera_like": banner_is_camera_like(server, www, "http"),
        "headers": headers,
    }


def parse_rtsp_response(raw: bytes) -> Dict:
    text = raw.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    status = 0
    match = re.match(r"RTSP/\d\.\d\s+(\d{3})", lines[0]) if lines else None
    if match:
        status = int(match.group(1))
    headers = _parse_headers(lines)
    server = headers.get("server", "")
    www = headers.get("www-authenticate", "")
    return {
        "status": status,
        "server": server,
        "public": headers.get("public", ""),
        "www_authenticate": www,
        "auth_required": status == 401 or bool(www),
        "camera_like": True,
        "headers": headers,
    }


def _recv_capped(sock: socket.socket, cap: int = 8192) -> bytes:
    chunks = []
    total = 0
    while total < cap:
        try:
            chunk = sock.recv(min(2048, cap - total))
        except OSError:
            break
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
        if b"\r\n\r\n" in b"".join(chunks):
            break
    return b"".join(chunks)


def http_banner(host: str, port: int, timeout: float = 3.0,
                connector: Optional[Callable] = None) -> Optional[Dict]:
    request = ("HEAD / HTTP/1.1\r\nHost: %s\r\n"
               "User-Agent: IoT-CAMERA-LEAK-FINDER/3.2.0\r\n"
               "Connection: close\r\n\r\n" % host).encode("ascii")
    try:
        if connector is not None:
            sock = connector(host, port, timeout)
        else:
            sock = socket.create_connection((host, port), timeout=timeout)
            if port == 443:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                sock = context.wrap_socket(sock, server_hostname=host)
        with sock:
            sock.sendall(request)
            raw = _recv_capped(sock)
    except OSError as exc:
        log.debug("http banner %s:%s: %s", host, port, exc)
        return None
    if not raw:
        return None
    return parse_http_response(raw)


def rtsp_banner(host: str, port: int, timeout: float = 3.0,
                connector: Optional[Callable] = None) -> Optional[Dict]:
    request = ("OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\n"
               "User-Agent: IoT-CAMERA-LEAK-FINDER/3.2.0\r\n\r\n"
               % (host, port)).encode("ascii")
    try:
        sock = (connector(host, port, timeout) if connector is not None
                else socket.create_connection((host, port), timeout=timeout))
        with sock:
            sock.sendall(request)
            raw = _recv_capped(sock)
    except OSError as exc:
        log.debug("rtsp banner %s:%s: %s", host, port, exc)
        return None
    if not raw:
        return None
    return parse_rtsp_response(raw)


# --- mDNS ---------------------------------------------------------------

def build_mdns_query(service: str) -> bytes:
    header = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
    qname = b""
    for label in service.rstrip(".").split("."):
        encoded = label.encode("ascii")
        if not 1 <= len(encoded) <= 63:
            raise ValueError("Invalid mDNS label: %s" % label)
        qname += struct.pack("B", len(encoded)) + encoded
    qname += b"\x00"
    return header + qname + struct.pack(">HH", 12, 1)  # PTR, IN


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Read a DNS name, hardened against pointer loops and bad labels."""
    labels: List[str] = []
    end: Optional[int] = None
    visited = set()
    jumps = 0
    total = 0
    while True:
        if offset < 0 or offset >= len(data):
            raise ValueError("DNS name out of bounds")
        if offset in visited:
            raise ValueError("DNS compression pointer loop")
        visited.add(offset)
        length = data[offset]
        if length == 0:
            if end is None:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("Truncated DNS compression pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > 16:
                raise ValueError("Too many DNS compression pointers")
            offset = pointer
            continue
        if length & 0xC0:
            raise ValueError("Reserved DNS label type")
        if length > 63 or offset + 1 + length > len(data):
            raise ValueError("Invalid DNS label length")
        total += length + 1
        if total > 255:
            raise ValueError("DNS name too long")
        labels.append(data[offset + 1:offset + 1 + length]
                      .decode("utf-8", "replace"))
        offset += 1 + length
    return ".".join(labels), end if end is not None else offset + 1


def parse_mdns_response(data: bytes) -> List[Dict]:
    records: List[Dict] = []
    if len(data) < 12:
        return records
    _tid, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    if qd + an + ns + ar > 512:
        return records
    offset = 12
    try:
        for _ in range(qd):
            _name, offset = _read_name(data, offset)
            offset += 4
            if offset > len(data):
                return records
        for _ in range(an + ns + ar):
            name, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                break
            rdata = data[offset:offset + rdlen]
            value = ""
            try:
                if rtype == 12:  # PTR
                    value, _ = _read_name(data, offset)
                elif rtype == 1 and rdlen == 4:  # A
                    value = socket.inet_ntoa(rdata)
                elif rtype == 33 and rdlen > 6:  # SRV
                    port = struct.unpack(">H", rdata[4:6])[0]
                    target, _ = _read_name(data, offset + 6)
                    value = "%s:%d" % (target, port)
            except ValueError:
                value = ""
            records.append({"name": name, "type": rtype, "value": value})
            offset += rdlen
    except (struct.error, IndexError, ValueError):
        return records
    return records


MDNS_SERVICES = ["_rtsp._tcp.local", "_onvif._tcp.local", "_http._tcp.local"]


def _receive_until(sock: socket.socket, deadline: float,
                   max_records: int = _MAX_DISCOVERY_RECORDS):
    """Yield (data, addr) until the overall deadline, never indefinitely."""
    count = 0
    while count < max_records:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        sock.settimeout(remaining)
        try:
            data, addr = sock.recvfrom(8192)
        except OSError:
            return
        count += 1
        yield data, addr


def mdns_discover(timeout: float = 2.0) -> List[Dict]:
    found: List[Dict] = []
    deadline = time.monotonic() + max(0.0, timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for service in MDNS_SERVICES:
            try:
                sock.sendto(build_mdns_query(service), ("224.0.0.251", 5353))
            except OSError:
                continue
        for data, addr in _receive_until(sock, deadline):
            for record in parse_mdns_response(data):
                record["from"] = addr[0]
                found.append(record)
                if len(found) >= _MAX_DISCOVERY_RECORDS:
                    return found
    finally:
        sock.close()
    return found


# --- ONVIF WS-Discovery ---------------------------------------------------

def build_onvif_probe(message_id: Optional[str] = None) -> bytes:
    mid = message_id or str(uuid.uuid4())
    xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
        'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
        'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
        '<e:Header><w:MessageID>uuid:%s</w:MessageID>'
        '<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>'
        '<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe'
        '</w:Action></e:Header>'
        '<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types>'
        '</d:Probe></e:Body></e:Envelope>' % mid)
    return xml.encode("utf-8")


def parse_onvif_response(data: bytes) -> Dict:
    text = data.decode("utf-8", "replace")

    def grab(tag: str) -> str:
        match = re.search(r"<[^>]*:?%s[^>]*>([^<]*)</" % tag, text)
        return match.group(1).strip() if match else ""

    return {
        "xaddrs": grab("XAddrs").split(),
        "types": grab("Types"),
        "scopes": grab("Scopes").split(),
        "endpoint": grab("Address"),
    }


def onvif_discover(timeout: float = 2.0) -> List[Dict]:
    found: List[Dict] = []
    deadline = time.monotonic() + max(0.0, timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(build_onvif_probe(), ("239.255.255.250", 3702))
        for data, addr in _receive_until(sock, deadline):
            entry = parse_onvif_response(data)
            entry["from"] = addr[0]
            found.append(entry)
    except OSError as exc:
        log.debug("onvif discovery: %s", exc)
    finally:
        sock.close()
    return found


def _host_of_url(url: str) -> str:
    try:
        return urllib.parse.urlparse(url).hostname or ""
    except ValueError:
        return ""


def merge_discovery(devices: List[Dict], mdns: Iterable[Dict] = (),
                    onvif: Iterable[Dict] = ()) -> List[Dict]:
    """Merge mDNS/ONVIF hits into the device list by IP address."""
    by_ip = {d.get("ip"): d for d in devices if isinstance(d, dict)}

    def device_for(ip: str) -> Optional[Dict]:
        if not ip:
            return None
        try:
            parsed = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not isinstance(parsed, ipaddress.IPv4Address):
            return None
        ip = str(parsed)
        if ip not in by_ip:
            device = {"ip": ip, "mac": "", "vendor": "",
                      "vendor_strength": "unknown",
                      "is_camera_vendor": False, "camera_evidence": [],
                      "discovery": [], "open_ports": [], "banners": {}}
            devices.append(device)
            by_ip[ip] = device
        return by_ip[ip]

    for record in mdns or ():
        if not isinstance(record, dict):
            continue
        name = str(record.get("name", ""))
        value = str(record.get("value", ""))
        ip = str(record.get("from", ""))
        if record.get("type") == 1 and value:
            ip = value
        device = device_for(ip)
        if device is None:
            continue
        label = "mDNS %s" % (value or name)
        if label not in device.setdefault("discovery", []):
            device["discovery"].append(label)
        if "_rtsp" in name or "_onvif" in name or "_rtsp" in value \
                or "_onvif" in value:
            device["is_camera_vendor"] = True
            evidence = device.setdefault("camera_evidence", [])
            if "mDNS camera service" not in evidence:
                evidence.append("mDNS camera service")

    for entry in onvif or ():
        if not isinstance(entry, dict):
            continue
        ip = str(entry.get("from", ""))
        for xaddr in entry.get("xaddrs", []) or []:
            host = _host_of_url(str(xaddr))
            if host:
                ip = host
                break
        device = device_for(ip)
        if device is None:
            continue
        label = "ONVIF %s" % (", ".join(entry.get("xaddrs", []) or [])
                               or entry.get("types", "camera"))
        if label not in device.setdefault("discovery", []):
            device["discovery"].append(label)
        device["is_camera_vendor"] = True
        evidence = device.setdefault("camera_evidence", [])
        if "ONVIF discovery" not in evidence:
            evidence.append("ONVIF discovery")
    return devices
