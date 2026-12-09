"""Professional-upgrade regression tests: safety scope and hardening."""
import json
import math
import os
import struct

import pytest

import iot_camera_leak_finder as app
from core import history
from core.safety import (RateLimiter, SafetyError, is_global_ipv4, is_lan_ip,
                         parse_ports, validate_cidr, validate_rate_timeout,
                         validate_target)
from reports.report import banner_text, console_report, html_report
from scanners import camera, external, network, upnp


# --- 1/2: target and CIDR scope -------------------------------------------

def test_other_private_network_blocked_without_flag():
    with pytest.raises(SafetyError):
        validate_target("192.168.9.50", own_networks=["192.168.1.0/24"])
    assert validate_target("192.168.9.50", i_own_this_target=True) \
        == "192.168.9.50"


def test_documentation_and_cgnat_are_not_lan():
    assert not is_lan_ip("192.0.2.10")
    assert not is_lan_ip("100.64.1.5")
    assert not is_lan_ip("198.51.100.7")
    with pytest.raises(SafetyError):
        validate_cidr("192.0.2.0/24")
    with pytest.raises(SafetyError):
        validate_cidr("100.64.0.0/24")


def test_cidr_explicit_lan_ranges():
    assert str(validate_cidr("10.0.0.0/24")) == "10.0.0.0/24"
    assert str(validate_cidr("172.16.5.0/24")) == "172.16.5.0/24"
    assert str(validate_cidr("169.254.1.0/24")) == "169.254.1.0/24"
    with pytest.raises(SafetyError):
        validate_cidr("172.32.0.0/24")


# --- 3: discovery enforces scope itself ------------------------------------

def test_discover_lan_rejects_public_range():
    with pytest.raises(SafetyError):
        network.discover_lan("8.8.8.0/24", ping=lambda h, t: False,
                             connect=lambda h, p, t: False, arp={})
    with pytest.raises(SafetyError):
        network.discover_lan("192.168.0.0/16", ping=lambda h, t: False,
                             connect=lambda h, p, t: False, arp={})


def test_local_network_rejects_public_and_cgnat():
    assert network.local_network("103.145.1.2") is None
    assert network.local_network("100.64.3.4") is None
    assert network.local_network("192.168.1.50") == "192.168.1.0/24"


# --- 4: LAN-only stays local ------------------------------------------------

def test_lan_only_does_not_detect_public_ip(monkeypatch, tmp_path):
    monkeypatch.setenv("IOT_CAMERA_LEAK_FINDER_HISTORY",
                       str(tmp_path / "h.json"))
    calls = []
    monkeypatch.setattr(app.net, "detect_public_ip",
                        lambda timeout=3.0: calls.append(1) or "1.2.3.4")
    monkeypatch.setattr(app.net, "local_network",
                        lambda: "192.168.1.0/24")
    monkeypatch.setattr(app.net, "discover_lan",
                        lambda *a, **k: [])
    monkeypatch.setattr(app.camera_scan, "mdns_discover",
                        lambda timeout=2.0: [])
    monkeypatch.setattr(app.camera_scan, "onvif_discover",
                        lambda timeout=2.0: [])
    args = app.build_parser().parse_args(["--lan-only", "--no-history"])
    args.ports_list = []
    report = app.run_scan(args)
    assert calls == []
    assert report["public_ip"] == ""


# --- 5: rate/timeout bounds --------------------------------------------------

def test_rate_timeout_bounds():
    assert validate_rate_timeout(20, 3) == (20.0, 3.0)
    for rate, timeout in [(0, 3), (-1, 3), (101, 3), (math.nan, 3),
                          (math.inf, 3), (20, 0), (20, -1), (20, 31),
                          (20, math.nan), (20, math.inf)]:
        with pytest.raises(SafetyError):
            validate_rate_timeout(rate, timeout)
    with pytest.raises(ValueError):
        RateLimiter(1000)


# --- 6: port parser -----------------------------------------------------------

def test_parse_ports_ranges_dedup():
    assert parse_ports("443,80,8000-8002,80") == [80, 443, 8000, 8001, 8002]
    assert parse_ports("554") == [554]


def test_parse_ports_rejects_bad_values():
    for value in ["", "0", "65536", "80-", "abc", "8010-8000", "80,,443",
                  "1-500"]:
        with pytest.raises(SafetyError):
            parse_ports(value)


def test_cli_ports_flag():
    args = app.build_parser().parse_args(["--lan-only", "--ports", "80,554"])
    assert app.selected_ports(args) == [80, 554]


# --- 7: mDNS/ONVIF surfacing, merge, parser hardening ------------------------

def test_mdns_pointer_loop_rejected():
    # Answer name is a compression pointer to itself.
    packet = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0) \
        + b"\xc0\x0c" + struct.pack(">HHIH", 12, 1, 120, 2) + b"\xc0\x0c"
    assert camera.parse_mdns_response(packet) == []


def test_mdns_bad_label_rejected():
    packet = struct.pack(">HHHHHH", 0, 0x8400, 0, 1, 0, 0) \
        + b"\x40abc\x00" + struct.pack(">HHIH", 12, 1, 120, 0)
    assert camera.parse_mdns_response(packet) == []


def test_merge_discovery_marks_camera():
    devices = [{"ip": "192.168.1.50", "mac": "", "vendor": "TP-Link",
                "is_camera_vendor": False, "open_ports": [80],
                "banners": {}, "discovery": [], "camera_evidence": []}]
    merged = camera.merge_discovery(
        devices,
        mdns=[{"name": "_rtsp._tcp.local", "type": 12,
               "value": "cam._rtsp._tcp.local", "from": "192.168.1.50"}],
        onvif=[{"from": "192.168.1.60", "types": "dn:NetworkVideoTransmitter",
                "xaddrs": ["http://192.168.1.60/onvif/device_service"],
                "scopes": [], "endpoint": ""}])
    by_ip = {d["ip"]: d for d in merged}
    assert by_ip["192.168.1.50"]["is_camera_vendor"] is True
    assert by_ip["192.168.1.60"]["is_camera_vendor"] is True
    assert by_ip["192.168.1.60"]["discovery"]


def test_reports_show_discovery():
    report = {"public_ip": "", "lan_network": "192.168.1.0/24",
              "devices": [], "external": {}, "upnp": {},
              "mdns": [{"name": "_rtsp._tcp.local", "type": 12,
                        "value": "cam._rtsp._tcp.local",
                        "from": "192.168.1.50"}],
              "onvif": [{"from": "192.168.1.50", "types": "dn:Camera",
                         "xaddrs": ["http://192.168.1.50/onvif"]}],
              "findings": [], "risk_score": 0, "risk_level": "SAFE",
              "timestamp": "2026-12-09T00:00:00+00:00"}
    assert "mDNS discovery" in console_report(report, color=False)
    page = html_report(report)
    assert "ONVIF" in page and "2026-12-09" in page
    assert 'name="viewport"' in page


# --- 8: UPnP hardening ---------------------------------------------------------

def test_upnp_private_url_requires_lan_ip_literal():
    assert upnp.is_private_url("http://192.168.1.1:1900/desc.xml")
    assert not upnp.is_private_url("http://router.local/desc.xml")
    assert not upnp.is_private_url("http://gateway/desc.xml")
    assert not upnp.is_private_url("http://8.8.8.8/desc.xml")
    assert not upnp.is_private_url("ftp://192.168.1.1/desc.xml")
    assert not upnp.is_private_url("http://user@192.168.1.1/desc.xml")


def test_upnp_xml_doctype_entity_rejected():
    xml = ('<?xml version="1.0"?><!DOCTYPE root [<!ENTITY x "y">]>'
           "<root><device><serviceList><service>"
           "<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1"
           "</serviceType><controlURL>/ctl</controlURL>"
           "</service></serviceList></device></root>")
    assert upnp.parse_device_description(
        xml, "http://192.168.1.1/desc.xml") is None


def test_upnp_control_url_must_stay_on_gateway():
    device_xml = ("<root><device><serviceList><service>"
                  "<serviceType>urn:schemas-upnp-org:service:"
                  "WANIPConnection:1</serviceType>"
                  "<controlURL>http://8.8.8.8/ctl</controlURL>"
                  "</service></serviceList></device></root>")
    soap_calls = []
    result = upnp.check_upnp(
        discover=lambda timeout: [
            {"location": "http://192.168.1.1:1900/desc.xml"}],
        fetch=lambda url, timeout: device_xml,
        soap=lambda *a: soap_calls.append(a) or "")
    assert result["status"] == "no_service"
    assert soap_calls == []


def test_upnp_disabled_mapping_not_scored():
    mapping_xml = ("<Envelope><Body><Response>"
                   "<NewExternalPort>554</NewExternalPort>"
                   "<NewProtocol>TCP</NewProtocol>"
                   "<NewInternalPort>554</NewInternalPort>"
                   "<NewInternalClient>192.168.1.50</NewInternalClient>"
                   "<NewEnabled>0</NewEnabled>"
                   "</Response></Body></Envelope>")
    mapping = upnp.parse_port_mapping(mapping_xml)
    assert mapping["enabled"] is False
    assert mapping["is_camera_port"] is False
    findings = app.build_findings(
        {"devices": [], "external": {},
         "upnp": {"mappings": [mapping]}})
    assert findings == []


# --- 9/10: vendor strength and no-auth evidence --------------------------------

def test_generic_vendor_needs_camera_evidence():
    assert network.is_camera_device("Hikvision", [80]) is True
    assert network.is_camera_device("TP-Link", [80]) is False
    assert network.is_camera_device("TP-Link", [80, 554]) is True
    assert network.is_camera_device("Xiaomi", [8080]) is False
    assert network.vendor_strength("Ubiquiti") == "generic"


def test_router_http_200_is_not_camera_finding():
    report = {"devices": [{
        "ip": "192.168.1.1", "vendor": "TP-Link",
        "is_camera_vendor": False, "open_ports": [80],
        "banners": {"80": {"status": 200, "server": "RouterOS",
                           "auth_required": False, "camera_like": False}}}],
        "external": {}, "upnp": {}}
    assert app.build_findings(report) == []


def test_camera_banner_http_no_auth_finding():
    report = {"devices": [{
        "ip": "192.168.1.50", "vendor": "", "is_camera_vendor": False,
        "open_ports": [80],
        "banners": {"80": {"status": 200, "server": "Hikvision-Webs",
                           "auth_required": False, "camera_like": True}}}],
        "external": {}, "upnp": {}}
    codes = [f["code"] for f in app.build_findings(report)]
    assert codes == ["lan_http_no_auth"]


# --- 11/12: Shodan + public IP hardening ----------------------------------------

def test_shodan_http_no_auth_generated():
    data = {"ip_str": "103.145.1.2", "ports": [8080, 554],
            "data": [{"port": 8080, "transport": "tcp", "product": "",
                      "data": "HTTP/1.1 200 OK\r\nServer: IP Camera\r\n\r\n"},
                     {"port": 554, "transport": "tcp", "product": "RTSP",
                      "data": "RTSP/1.0 401 Unauthorized\r\n\r\n"}]}
    parsed = external.parse_shodan_host(data)
    assert parsed["http_no_auth_ports"] == [8080]
    findings = app.build_findings(
        {"devices": [], "external": parsed, "upnp": {}})
    assert "external_http_no_auth" in [f["code"] for f in findings]


def test_shodan_malformed_data_hardened():
    parsed = external.parse_shodan_host(
        {"ports": ["x", 0, 70000, 80, 80, None],
         "data": [{"port": "bad"}, "junk", {"port": 80, "data": 5}],
         "hostnames": "not-a-list"})
    assert parsed["open_ports"] == [80]
    assert parsed["hostnames"] == []
    assert external.parse_shodan_host("junk")["open_ports"] == []
    assert external.parse_shodan_host(None)["status"] == "ok"


def test_public_ip_must_be_global():
    assert network.parse_public_ip("103.145.1.2") == "103.145.1.2"
    assert network.parse_public_ip("192.168.1.1") is None
    assert network.parse_public_ip("100.64.1.1") is None
    assert network.parse_public_ip("192.0.2.1") is None
    assert is_global_ipv4("8.8.8.8") is True


# --- 13/14/15: reports and banner ----------------------------------------------

def test_banner_is_ascii_with_exact_line():
    text = banner_text()
    text.encode("ascii")  # raises if any non-ASCII art remains
    assert "v3.2.0 | by DARK IBRAHIM | " \
           "Bug Bounty Hunter & Cyber Security Expert" in text


def test_console_report_wraps_long_fix():
    fix = ("Remove the port forward and turn off UPnP on the router, "
           "then restart the router and confirm the camera port no "
           "longer answers from mobile data at all.")
    report = {"public_ip": "", "lan_network": "", "devices": [],
              "external": {}, "upnp": {},
              "findings": [{"code": "x", "title": "Finding", "fix": fix}],
              "risk_score": 10, "risk_level": "LOW"}
    text = console_report(report, color=False)
    for word in fix.split():
        assert word in text
    assert all(len(line) <= 76 for line in text.splitlines())


def test_html_report_complete_sections():
    report = {"public_ip": "103.145.210.9", "lan_network": "192.168.1.0/24",
              "timestamp": "2026-12-09T00:00:00+00:00", "devices": [],
              "external": {"status": "manual",
                           "steps": ["Turn off Wi-Fi, use mobile data."],
                           "open_ports": []},
              "upnp": {"status": "ok", "message": "1 forward",
                       "mappings": [{"protocol": "TCP",
                                     "external_port": 554,
                                     "internal_client": "192.168.1.50",
                                     "internal_port": 554,
                                     "description": "Camera",
                                     "enabled": True}]},
              "mdns": [], "onvif": [], "findings": [],
              "risk_score": 0, "risk_level": "SAFE"}
    page = html_report(report, mask=True)
    assert "Manual outside check" in page
    assert "mobile data" in page
    assert "192.168.1.50:554" in page
    assert "103.145.xxx.xxx" in page


# --- 16: ARP cross-platform ------------------------------------------------------

def test_arp_parse_windows_and_macos():
    windows = ("Interface: 192.168.1.10 --- 0x6\n"
               "  192.168.1.1           50-c7-bf-11-22-33     dynamic\n"
               "  192.168.1.50          44-19-b6-aa-bb-cc     dynamic\n")
    assert network.parse_arp_table(windows)["192.168.1.50"] \
        == "44:19:B6:AA:BB:CC"
    macos = "? (192.168.1.50) at 44:19:b6:aa:bb:c on en0 ifscope [ethernet]"
    assert network.parse_arp_table(macos)["192.168.1.50"] \
        == "44:19:B6:AA:BB:0C"


def test_ping_command_units_per_platform():
    assert network.ping_command("h", 1, "Darwin")[4] == "1000"
    assert network.ping_command("h", 1, "Linux")[4] == "1"
    assert network.ping_command("h", 1, "Windows")[4] == "1000"


# --- 17: history ------------------------------------------------------------------

def test_history_atomic_permissions_and_malformed(tmp_path):
    path = str(tmp_path / "history.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump([{"open_ports": ["a:80"]}, "junk", 5,
                   {"open_ports": "bad"}], handle)
    loaded = history.load_history(path)
    assert len(loaded) == 2
    history.save_scan({"mode": "lan", "scope": "192.168.1.0/24",
                       "open_ports": ["192.168.1.50:80"]}, path=path)
    assert history.load_history(path)[-1]["open_ports"] \
        == ["192.168.1.50:80"]
    if os.name == "posix":
        assert oct(os.stat(path).st_mode)[-3:] == "600"
    assert not [n for n in os.listdir(tmp_path) if n.endswith(".tmp")]


def test_history_same_scope_and_masked_ip(tmp_path, monkeypatch):
    path = str(tmp_path / "history.json")
    monkeypatch.setenv("IOT_CAMERA_LEAK_FINDER_HISTORY", path)
    base = {"public_ip": "103.145.210.9", "lan_network": "192.168.1.0/24",
            "mode": "lan", "scope": "192.168.1.0/24",
            "devices": [{"ip": "192.168.1.50", "open_ports": [80]}],
            "external": {}, "upnp": {}}
    app.finalize(dict(base), save_history=True, mask=True)
    stored = history.load_history(path)
    assert stored[-1]["public_ip"] == "103.145.xxx.xxx"
    assert "103.145.210.9" not in json.dumps(stored)
    other = dict(base, mode="shodan", scope="103.145.210.9",
                 devices=[{"ip": "192.168.1.50", "open_ports": [80, 554]}])
    done = app.finalize(other, save_history=True, mask=True)
    assert done["new_open_ports"] == []  # different mode/scope: no compare


# --- 18: clean errors ---------------------------------------------------------------

def test_main_blocked_target_clean_exit(monkeypatch, capsys):
    monkeypatch.setattr(app, "confirm_ownership", lambda: True)
    monkeypatch.setattr(app.net, "detect_public_ip",
                        lambda timeout=3.0: "103.145.1.2")
    monkeypatch.setattr(app.net, "local_network",
                        lambda: "192.168.1.0/24")
    code = app.main(["--target", "8.8.8.8", "--no-color", "--no-history"])
    assert code == 2
    assert "Blocked:" in capsys.readouterr().out


def test_main_report_write_failure_clean(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(app, "confirm_ownership", lambda: True)
    monkeypatch.setattr(app, "run_scan", lambda args: {
        "public_ip": "", "lan_network": "", "devices": [], "external": {},
        "upnp": {}, "findings": [], "risk_score": 0, "risk_level": "SAFE"})
    code = app.main(["--public-ip", "--no-color",
                     "--json-out", str(tmp_path / "nope" / "r.json")])
    assert code == 1
    assert "could not be written" in capsys.readouterr().out


def test_main_bad_rate_rejected(capsys):
    with pytest.raises(SystemExit) as exc:
        app.main(["--lan-only", "--rate", "1000"])
    assert exc.value.code == 2
