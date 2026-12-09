"""UPnP/SSDP check: find the gateway and list automatic port forwards."""
from __future__ import annotations

import logging
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Callable, Dict, List, Optional

from core.constants import CAMERA_PORTS, MAX_UPNP_MAPPINGS
from core.safety import is_lan_ip

log = logging.getLogger(__name__)
WAN_SERVICES = ("WANIPConnection", "WANPPPConnection")
_XML_FORBIDDEN = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)


def build_ssdp_search() -> bytes:
    return (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        "\r\n").encode("ascii")


def parse_ssdp_response(data: bytes) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    for line in data.decode("iso-8859-1", "replace").split("\r\n")[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return headers


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _parse_xml(xml_text: str) -> Optional[ET.Element]:
    if not xml_text or _XML_FORBIDDEN.search(xml_text):
        return None
    try:
        return ET.fromstring(xml_text)
    except ET.ParseError:
        return None


def is_private_url(url: str) -> bool:
    """True only for http(s) URLs whose host is a LAN IP literal.

    Hostnames are never trusted: a name that merely looks local could
    resolve anywhere, so the gateway must answer with its LAN address.
    """
    try:
        parsed = urllib.parse.urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.username or parsed.password:
        return False
    host = parsed.hostname or ""
    return is_lan_ip(host)


# Backwards-compatible private alias.
_is_private_url = is_private_url


def parse_device_description(xml_text: str, base_url: str) -> Optional[Dict]:
    """Find the WAN connection service control URL in a device XML."""
    root = _parse_xml(xml_text)
    if root is None:
        return None
    for service in root.iter():
        if _local(service.tag) != "service":
            continue
        fields = {_local(child.tag): (child.text or "").strip()
                  for child in service}
        service_type = fields.get("serviceType", "")
        if any(name in service_type for name in WAN_SERVICES):
            control = fields.get("controlURL", "")
            if control:
                return {
                    "service_type": service_type,
                    "control_url": urllib.parse.urljoin(base_url, control),
                }
    return None


def build_soap_request(service_type: str, index: int) -> bytes:
    body = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        '<s:Body><u:GetGenericPortMappingEntry xmlns:u="%s">'
        '<NewPortMappingIndex>%d</NewPortMappingIndex>'
        '</u:GetGenericPortMappingEntry></s:Body></s:Envelope>'
        % (service_type, index))
    return body.encode("utf-8")


def parse_port_mapping(xml_text: str) -> Optional[Dict]:
    """Parse one GetGenericPortMappingEntry response; None at the end."""
    if not xml_text or "713" in xml_text \
            or "SpecifiedArrayIndexInvalid" in xml_text:
        return None
    root = _parse_xml(xml_text)
    if root is None:
        return None
    fields: Dict[str, str] = {}
    for element in root.iter():
        name = _local(element.tag)
        if name.startswith("New") and element.text:
            fields[name] = element.text.strip()
    if "NewExternalPort" not in fields:
        return None
    try:
        external = int(fields["NewExternalPort"])
        internal = int(fields.get("NewInternalPort", "0") or 0)
    except ValueError:
        return None
    if not (1 <= external <= 65535 and 0 <= internal <= 65535):
        return None
    enabled_raw = fields.get("NewEnabled", "")
    enabled = enabled_raw.strip().lower() in ("1", "true", "yes")
    return {
        "external_port": external,
        "internal_port": internal,
        "internal_client": fields.get("NewInternalClient", ""),
        "protocol": fields.get("NewProtocol", ""),
        "description": fields.get("NewPortMappingDescription", ""),
        "enabled": enabled,
        "enabled_raw": enabled_raw,
        "is_camera_port": enabled and (external in CAMERA_PORTS
                                       or internal in CAMERA_PORTS),
    }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so a gateway reply cannot bounce us elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _open_no_redirect(request: urllib.request.Request, timeout: float):
    if not is_private_url(request.full_url):
        raise OSError("UPnP URL is outside the local network")
    opener = urllib.request.build_opener(_NoRedirect)
    return opener.open(request, timeout=timeout)


def _http_get(url: str, timeout: float) -> str:
    request = urllib.request.Request(
        url, headers={"User-Agent": "IoT-CAMERA-LEAK-FINDER/3.2.0"})
    with _open_no_redirect(request, timeout) as handle:
        return handle.read(262144).decode("utf-8", "replace")


def _soap_post(url: str, service_type: str, index: int, timeout: float) -> str:
    request = urllib.request.Request(
        url, data=build_soap_request(service_type, index), method="POST",
        headers={
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": '"%s#GetGenericPortMappingEntry"' % service_type,
            "User-Agent": "IoT-CAMERA-LEAK-FINDER/3.2.0",
        })
    try:
        with _open_no_redirect(request, timeout) as handle:
            return handle.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:  # SOAP faults arrive as HTTP 500
        return exc.read(65536).decode("utf-8", "replace")


def check_upnp(timeout: float = 3.0,
               discover: Optional[Callable[[float], List[Dict[str, str]]]]
               = None,
               fetch: Callable[[str, float], str] = _http_get,
               soap: Callable[[str, str, int, float], str] = _soap_post,
               max_mappings: int = MAX_UPNP_MAPPINGS) -> Dict:
    responses = (discover(timeout) if discover is not None
                 else ssdp_discover(timeout))
    locations = []
    for headers in responses:
        location = headers.get("location", "") if isinstance(headers, dict) \
            else ""
        if location and location not in locations:
            locations.append(location)
    if not locations:
        return {"status": "no_gateway", "mappings": [],
                "message": "No UPnP gateway responded on this network."}
    for location in locations:
        if not is_private_url(location):
            continue
        try:
            description = fetch(location, timeout)
        except OSError as exc:
            log.debug("upnp description fetch: %s", exc)
            continue
        service = parse_device_description(description, location)
        if not service:
            continue
        control_url = service["control_url"]
        # The control URL comes from device XML: validate it again, and
        # keep it on the same gateway host that answered discovery.
        if not is_private_url(control_url):
            continue
        if urllib.parse.urlparse(control_url).hostname != \
                urllib.parse.urlparse(location).hostname:
            continue
        mappings = []
        for index in range(max_mappings):
            try:
                reply = soap(control_url, service["service_type"],
                             index, timeout)
            except OSError:
                break
            mapping = parse_port_mapping(reply)
            if mapping is None:
                break
            mappings.append(mapping)
        active = [m for m in mappings if m.get("enabled")]
        return {"status": "ok", "gateway": location,
                "service_type": service["service_type"],
                "mappings": mappings,
                "message": "%d automatic port forward(s) found, "
                           "%d active." % (len(mappings), len(active))}
    return {"status": "no_service", "mappings": [],
            "message": "A UPnP device responded, and no WAN connection "
                       "service with port mappings was listed."}


def ssdp_discover(timeout: float = 3.0) -> List[Dict[str, str]]:
    responses: List[Dict[str, str]] = []
    deadline = time.monotonic() + max(0.0, timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(build_ssdp_search(), ("239.255.255.250", 1900))
        while len(responses) < 32:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                data, _addr = sock.recvfrom(4096)
            except OSError:
                break
            headers = parse_ssdp_response(data)
            if headers:
                responses.append(headers)
    except OSError as exc:
        log.debug("ssdp discovery: %s", exc)
    finally:
        sock.close()
    return responses


def mapping_summary(mapping: Dict) -> str:
    state = "active" if mapping.get("enabled") else "disabled"
    return ("%s %d -> %s:%d (%s, %s)" % (
        mapping.get("protocol", ""), mapping.get("external_port", 0),
        mapping.get("internal_client", ""), mapping.get("internal_port", 0),
        mapping.get("description", "") or "no description", state))
