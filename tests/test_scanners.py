import io
import json
import struct
import urllib.error

from scanners import camera, external, network, upnp

ARP_SAMPLE = """IP address  HW type  Flags  HW address         Mask  Device
192.168.1.1      0x1         0x2         50:c7:bf:11:22:33     *        wlan0
192.168.1.50     0x1         0x2         44:19:b6:aa:bb:cc     *        wlan0
192.168.1.60     0x1         0x0         00:00:00:00:00:00     *        wlan0
"""


def test_oui_lookup_known_vendors():
    table = network.load_oui()
    assert network.vendor_for_mac("44:19:B6:AA:BB:CC", table) == "Hikvision"
    assert network.vendor_for_mac("3c-ef-8c-00-11-22", table) == "Dahua"
    assert network.vendor_for_mac("EC:71:DB:00:11:22", table) == "Reolink"
    assert network.vendor_for_mac("50:C7:BF:00:11:22", table) == "TP-Link"
    assert network.vendor_for_mac("64:09:80:00:11:22", table) == "Xiaomi"


def test_oui_lookup_unknown_and_missing_file_fallback():
    assert network.vendor_for_mac("00:11:22:33:44:55", {}) is None
    fallback = network.load_oui("/nonexistent/oui.json")
    assert fallback["44:19:B6"] == "Hikvision"


def test_arp_parsing():
    entries = network.parse_arp_table(ARP_SAMPLE)
    assert entries == {"192.168.1.1": "50:C7:BF:11:22:33",
                       "192.168.1.50": "44:19:B6:AA:BB:CC"}


def test_public_ip_parsing():
    assert network.parse_public_ip("103.145.1.2\n") == "103.145.1.2"
    assert network.parse_public_ip("hello") is None
    assert network.parse_public_ip("") is None


def test_public_ip_fallback_services():
    def fetch(url, timeout):
        if "ipify" in url:
            raise OSError("down")
        return "103.145.9.9"
    assert network.detect_public_ip(fetch=fetch) == "103.145.9.9"


def test_scan_ports_with_mock_connect():
    open_set = {80, 554}
    result = network.scan_ports(
        "192.168.1.50", ports=[80, 443, 554], rate=1000,
        connect=lambda host, port, timeout: port in open_set)
    assert result == [80, 554]


def test_discover_lan_with_mocks():
    arp = {"192.168.1.50": "44:19:B6:AA:BB:CC"}

    def connect(host, port, timeout):
        return host == "192.168.1.50" and port in (80, 554)

    devices = network.discover_lan(
        "192.168.1.48/30", rate=1000, timeout=1,
        ping=lambda host, timeout: False, connect=connect, arp=arp)
    by_ip = {d["ip"]: d for d in devices}
    assert by_ip["192.168.1.50"]["vendor"] == "Hikvision"
    assert by_ip["192.168.1.50"]["is_camera_vendor"] is True
    assert by_ip["192.168.1.50"]["open_ports"] == [80, 554]


def test_http_banner_parsing_auth():
    raw = (b"HTTP/1.1 401 Unauthorized\r\nServer: Hikvision-Webs\r\n"
           b'WWW-Authenticate: Digest realm="IP Camera"\r\n\r\n')
    parsed = camera.parse_http_response(raw)
    assert parsed["status"] == 401
    assert parsed["auth_required"] is True
    assert parsed["server"] == "Hikvision-Webs"


def test_http_banner_parsing_no_auth():
    parsed = camera.parse_http_response(
        b"HTTP/1.1 200 OK\r\nServer: Boa/0.94\r\n\r\n")
    assert parsed["status"] == 200
    assert parsed["auth_required"] is False


def test_rtsp_banner_parsing():
    raw = (b"RTSP/1.0 401 Unauthorized\r\nCSeq: 1\r\n"
           b"Server: Dahua RTSP Server\r\n"
           b'WWW-Authenticate: Digest realm="Login"\r\n\r\n')
    parsed = camera.parse_rtsp_response(raw)
    assert parsed["status"] == 401
    assert parsed["auth_required"] is True
    assert "Dahua" in parsed["server"]
    ok = camera.parse_rtsp_response(
        b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n")
    assert ok["auth_required"] is False
    assert "DESCRIBE" in ok["public"]


class FakeSocket:
    def __init__(self, reply):
        self.reply = reply
        self.sent = b""

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def sendall(self, data):
        self.sent = data

    def recv(self, size):
        chunk, self.reply = self.reply[:size], self.reply[size:]
        return chunk


def test_rtsp_banner_sends_options_only():
    fake = FakeSocket(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")
    result = camera.rtsp_banner("192.168.1.50", 554,
                                connector=lambda h, p, t: fake)
    assert result["status"] == 200
    assert fake.sent.startswith(b"OPTIONS rtsp://192.168.1.50:554/")
    assert b"Authorization" not in fake.sent


def test_http_banner_sends_head_only():
    fake = FakeSocket(b"HTTP/1.1 200 OK\r\nServer: test\r\n\r\n")
    result = camera.http_banner("192.168.1.50", 80,
                                connector=lambda h, p, t: fake)
    assert result["server"] == "test"
    assert fake.sent.startswith(b"HEAD / HTTP/1.1")
    assert b"Authorization" not in fake.sent


def test_mdns_query_and_response_parsing():
    query = camera.build_mdns_query("_rtsp._tcp.local")
    assert b"_rtsp" in query
    # Build a PTR response: _rtsp._tcp.local -> cam._rtsp._tcp.local
    def name(text):
        out = b""
        for label in text.split("."):
            out += struct.pack("B", len(label)) + label.encode()
        return out + b"\x00"
    answer = (name("_rtsp._tcp.local") + struct.pack(">HHIH", 12, 1, 120,
              len(name("cam._rtsp._tcp.local")))
              + name("cam._rtsp._tcp.local"))
    packet = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0) + answer
    records = camera.parse_mdns_response(packet)
    assert records[0]["value"] == "cam._rtsp._tcp.local"


def test_onvif_probe_and_response_parsing():
    probe = camera.build_onvif_probe("test-id")
    assert b"NetworkVideoTransmitter" in probe
    reply = (b'<Envelope><Body><ProbeMatches><ProbeMatch>'
             b'<EndpointReference><Address>urn:uuid:abc</Address>'
             b'</EndpointReference>'
             b'<Types>dn:NetworkVideoTransmitter</Types>'
             b'<Scopes>onvif://www.onvif.org/name/Cam1</Scopes>'
             b'<XAddrs>http://192.168.1.50/onvif/device_service</XAddrs>'
             b'</ProbeMatch></ProbeMatches></Body></Envelope>')
    parsed = camera.parse_onvif_response(reply)
    assert parsed["xaddrs"] == ["http://192.168.1.50/onvif/device_service"]
    assert "NetworkVideoTransmitter" in parsed["types"]


def test_shodan_parse():
    data = {"ip_str": "103.145.1.2", "ports": [554, 80, 22],
            "org": "Example ISP", "isp": "Example",
            "data": [{"port": 554, "transport": "tcp",
                      "product": "RTSP", "version": ""}]}
    parsed = external.parse_shodan_host(data)
    assert parsed["open_ports"] == [22, 80, 554]
    assert parsed["camera_ports_open"] == [80, 554]
    assert parsed["org"] == "Example ISP"


def test_shodan_no_key_path():
    result = external.shodan_lookup("103.145.1.2", environ={})
    assert result["status"] == "no_key"
    assert result["open_ports"] == []


def test_shodan_404_and_401_paths():
    def opener_404(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 404, "nf", {}, None)

    def opener_401(request, timeout):
        raise urllib.error.HTTPError(request.full_url, 401, "no", {}, None)

    env = {"SHODAN_API_KEY": "test-key"}
    assert external.shodan_lookup("1.2.3.4", opener=opener_404,
                                  environ=env)["status"] == "not_found"
    assert external.shodan_lookup("1.2.3.4", opener=opener_401,
                                  environ=env)["status"] == "auth_error"


def test_shodan_success_path_key_not_in_result():
    payload = json.dumps({"ip_str": "1.2.3.4", "ports": [554]}).encode()

    class Handle(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    result = external.shodan_lookup(
        "1.2.3.4", opener=lambda req, timeout: Handle(payload),
        environ={"SHODAN_API_KEY": "secret-test-key"})
    assert result["status"] == "ok"
    assert "secret-test-key" not in json.dumps(result)


def test_manual_guide_lists_ports_and_mobile_data():
    guide = external.manual_external_guide("103.145.1.2")
    text = " ".join(guide["steps"])
    assert "mobile data" in text
    assert "554" in text and "37777" in text
    assert guide["ports_to_test"][0] == 80


DEVICE_XML = """<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL>
</service></serviceList></device></root>"""

MAPPING_XML = """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
<u:GetGenericPortMappingEntryResponse
 xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
<NewRemoteHost></NewRemoteHost><NewExternalPort>554</NewExternalPort>
<NewProtocol>TCP</NewProtocol><NewInternalPort>554</NewInternalPort>
<NewInternalClient>192.168.1.50</NewInternalClient>
<NewEnabled>1</NewEnabled>
<NewPortMappingDescription>Camera RTSP</NewPortMappingDescription>
</u:GetGenericPortMappingEntryResponse></s:Body></s:Envelope>"""

FAULT_XML = ("<s:Fault><detail><UPnPError><errorCode>713</errorCode>"
             "<errorDescription>SpecifiedArrayIndexInvalid"
             "</errorDescription></UPnPError></detail></s:Fault>")


def test_ssdp_parse():
    raw = (b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:1900/desc.xml\r\n"
           b"ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
    headers = upnp.parse_ssdp_response(raw)
    assert headers["location"] == "http://192.168.1.1:1900/desc.xml"


def test_upnp_device_description_parse():
    service = upnp.parse_device_description(
        DEVICE_XML, "http://192.168.1.1:1900/desc.xml")
    assert service["control_url"] == "http://192.168.1.1:1900/ctl/IPConn"
    assert "WANIPConnection" in service["service_type"]


def test_upnp_mapping_parse_and_end():
    mapping = upnp.parse_port_mapping(MAPPING_XML)
    assert mapping["external_port"] == 554
    assert mapping["internal_client"] == "192.168.1.50"
    assert mapping["is_camera_port"] is True
    assert upnp.parse_port_mapping(FAULT_XML) is None


def test_upnp_check_full_flow_with_mocks():
    replies = [MAPPING_XML, FAULT_XML]
    result = upnp.check_upnp(
        discover=lambda timeout: [
            {"location": "http://192.168.1.1:1900/desc.xml"}],
        fetch=lambda url, timeout: DEVICE_XML,
        soap=lambda url, stype, index, timeout: replies[index])
    assert result["status"] == "ok"
    assert len(result["mappings"]) == 1
    assert result["mappings"][0]["is_camera_port"] is True


def test_upnp_check_no_gateway():
    result = upnp.check_upnp(discover=lambda timeout: [])
    assert result["status"] == "no_gateway"
    assert result["mappings"] == []
