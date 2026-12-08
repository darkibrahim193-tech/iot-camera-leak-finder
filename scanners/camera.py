"""Camera service hints: HTTP/RTSP banners, mDNS, ONVIF WS-Discovery.

Banner checks send one unauthenticated HEAD / OPTIONS request and read
the status line and headers. No login is ever attempted and no stream
is requested.
"""
from __future__ import annotations

import logging
import re
import socket
import ssl
import struct
import uuid
from typing import Callable, Dict, List, Optional, Tuple

log = logging.getLogger(__name__)


def parse_http_response(raw: bytes) -> Dict:
    text = raw.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    status = 0
    match = re.match(r"HTTP/\d\.\d\s+(\d{3})", lines[0]) if lines else None
    if match:
        status = int(match.group(1))
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return {
        "status": status,
        "server": headers.get("server", ""),
        "www_authenticate": headers.get("www-authenticate", ""),
        "auth_required": status == 401,
        "headers": headers,
    }


def parse_rtsp_response(raw: bytes) -> Dict:
    text = raw.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    status = 0
    match = re.match(r"RTSP/\d\.\d\s+(\d{3})", lines[0]) if lines else None
    if match:
        status = int(match.group(1))
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        key, value = line.split(":", 1)
        headers[key.strip().lower()] = value.strip()
    return {
        "status": status,
        "server": headers.get("server", ""),
        "public": headers.get("public", ""),
        "www_authenticate": headers.get("www-authenticate", ""),
        "auth_required": status == 401,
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
        qname += struct.pack("B", len(encoded)) + encoded
    qname += b"\x00"
    return header + qname + struct.pack(">HH", 12, 1)  # PTR, IN


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels = []
    jumped = False
    end = offset
    while offset < len(data):
        length = data[offset]
        if length == 0:
            if not jumped:
                end = offset + 1
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                break
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                end = offset + 2
            jumped = True
            offset = pointer
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), end


def parse_mdns_response(data: bytes) -> List[Dict]:
    records = []
    if len(data) < 12:
        return records
    _tid, _flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    offset = 12
    try:
        for _ in range(qd):
            _name, offset = _read_name(data, offset)
            offset += 4
        for _ in range(an + ns + ar):
            name, offset = _read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, _rclass, _ttl, rdlen = struct.unpack(
                ">HHIH", data[offset:offset + 10])
            offset += 10
            rdata = data[offset:offset + rdlen]
            value = ""
            if rtype == 12:  # PTR
                value, _ = _read_name(data, offset)
            elif rtype == 1 and rdlen == 4:  # A
                value = socket.inet_ntoa(rdata)
            elif rtype == 33 and rdlen > 6:  # SRV
                port = struct.unpack(">H", rdata[4:6])[0]
                target, _ = _read_name(data, offset + 6)
                value = "%s:%d" % (target, port)
            records.append({"name": name, "type": rtype, "value": value})
            offset += rdlen
    except (struct.error, IndexError):
        return records
    return records


MDNS_SERVICES = ["_rtsp._tcp.local", "_onvif._tcp.local", "_http._tcp.local"]


def mdns_discover(timeout: float = 2.0) -> List[Dict]:
    found: List[Dict] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        for service in MDNS_SERVICES:
            try:
                sock.sendto(build_mdns_query(service), ("224.0.0.251", 5353))
            except OSError:
                continue
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except OSError:
                break
            for record in parse_mdns_response(data):
                record["from"] = addr[0]
                found.append(record)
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
    xaddrs = grab("XAddrs").split()
    return {
        "xaddrs": xaddrs,
        "types": grab("Types"),
        "scopes": grab("Scopes").split(),
        "endpoint": grab("Address"),
    }


def onvif_discover(timeout: float = 2.0) -> List[Dict]:
    found = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(build_onvif_probe(), ("239.255.255.250", 3702))
        while True:
            try:
                data, addr = sock.recvfrom(8192)
            except OSError:
                break
            entry = parse_onvif_response(data)
            entry["from"] = addr[0]
            found.append(entry)
    except OSError as exc:
        log.debug("onvif discovery: %s", exc)
    finally:
        sock.close()
    return found
