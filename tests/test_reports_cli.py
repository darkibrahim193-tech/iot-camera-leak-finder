import json

import iot_camera_leak_finder as app
from core import history
from reports.report import (apply_mask, banner_text, console_report,
                            html_report, json_report, mask_ip)

SAMPLE = {
    "tool": "IoT-CAMERA-LEAK-FINDER", "version": "3.2.0",
    "public_ip": "103.145.210.9", "lan_network": "192.168.1.0/24",
    "devices": [{
        "ip": "192.168.1.50", "mac": "44:19:B6:AA:BB:CC",
        "vendor": "Hikvision", "is_camera_vendor": True,
        "open_ports": [80, 554],
        "banners": {"554": {"status": 200, "server": "RTSP Server",
                            "auth_required": False,
                            "www_authenticate": ""}},
    }],
    "external": {"status": "ok", "message": "", "open_ports": [554],
                 "camera_ports_open": [554]},
    "upnp": {"status": "ok", "message": "1 automatic port forward(s) found.",
             "mappings": [{"protocol": "TCP", "external_port": 554,
                           "internal_client": "192.168.1.50",
                           "internal_port": 554, "is_camera_port": True}]},
    "findings": [{"code": "external_rtsp_open",
                  "title": "RTSP port 554 is reachable from the internet",
                  "fix": "Remove the port-forward."}],
    "risk_score": 85, "risk_level": "CRITICAL",
    "new_open_ports": ["public:554"],
}


def test_banner_exact_line():
    text = banner_text()
    assert "v3.2.0 | by DARK IBRAHIM | " \
           "Bug Bounty Hunter & Cyber Security Expert" in text


def test_mask_ip():
    assert mask_ip("103.145.210.9") == "103.145.xxx.xxx"
    assert mask_ip("") == ""


def test_apply_mask_everywhere():
    masked = apply_mask(SAMPLE)
    assert masked["public_ip"] == "103.145.xxx.xxx"
    assert "103.145.210.9" not in json.dumps(masked)
    assert SAMPLE["public_ip"] == "103.145.210.9"  # original untouched


def test_console_report_plain():
    text = console_report(SAMPLE, color=False)
    assert "DARK IBRAHIM" in text
    assert "85/100" in text and "CRITICAL" in text
    assert "NEW open ports since last scan: public:554" in text
    assert "Hikvision" in text


def test_console_report_masked():
    text = console_report(SAMPLE, mask=True, color=False)
    assert "103.145.xxx.xxx" in text
    assert "103.145.210.9" not in text


def test_json_report_shape_and_mask():
    data = json.loads(json_report(SAMPLE, mask=True))
    assert data["version"] == "3.2.0"
    assert data["public_ip"] == "103.145.xxx.xxx"
    assert data["devices"][0]["open_ports"] == [80, 554]
    assert data["risk_level"] == "CRITICAL"


def test_html_report_dark_and_masked():
    page = html_report(SAMPLE, mask=True)
    assert page.startswith("<!DOCTYPE html>")
    assert "103.145.xxx.xxx" in page
    assert "103.145.210.9" not in page
    assert "CRITICAL" in page
    assert "NEW open ports" in page


def test_history_save_load_and_diff(tmp_path):
    path = str(tmp_path / "history.json")
    first = {"devices": [{"ip": "192.168.1.50", "open_ports": [80]}],
             "external": {"open_ports": []}}
    history.save_scan({"open_ports": history.open_port_keys(first)},
                      path=path)
    loaded = history.load_history(path)
    assert loaded[-1]["open_ports"] == ["192.168.1.50:80"]
    second = {"devices": [{"ip": "192.168.1.50", "open_ports": [80, 554]}],
              "external": {"open_ports": [8080]}}
    assert history.new_open_ports(second, loaded[-1]) == [
        "192.168.1.50:554", "public:8080"]
    assert history.new_open_ports(second, None) == []


def test_history_missing_file_is_empty(tmp_path):
    assert history.load_history(str(tmp_path / "nope.json")) == []


def test_build_findings_and_finalize(tmp_path, monkeypatch):
    monkeypatch.setenv("IOT_CAMERA_LEAK_FINDER_HISTORY",
                       str(tmp_path / "history.json"))
    report = {
        "public_ip": "103.145.210.9", "lan_network": "192.168.1.0/24",
        "devices": SAMPLE["devices"], "external": SAMPLE["external"],
        "upnp": SAMPLE["upnp"],
    }
    done = app.finalize(report, save_history=True)
    codes = [f["code"] for f in done["findings"]]
    assert "camera_on_lan" in codes
    assert "lan_rtsp_no_auth" in codes
    assert "external_rtsp_open" in codes
    assert "upnp_camera_forward" in codes
    assert all(f["fix"] for f in done["findings"])
    assert done["risk_score"] == 85
    assert done["risk_level"] == "CRITICAL"
    # Second identical scan: no new ports.
    again = app.finalize(dict(report), save_history=True)
    assert again["new_open_ports"] == []


def test_cli_parsing_defaults():
    args = app.build_parser().parse_args(["--scan-all"])
    assert args.scan_all is True
    assert args.rate == 20
    assert args.timeout == 3
    assert args.lang == "en"


def test_cli_parsing_full_flags():
    args = app.build_parser().parse_args([
        "--lan-only", "--report", "html,json", "--mask", "--rate", "10",
        "--timeout", "2", "--lang", "en", "--target", "192.168.1.50",
        "--i-own-this-target"])
    assert args.lan_only and args.mask and args.i_own_this_target
    assert app.parse_report_formats(args.report) == ["html", "json"]


def test_report_format_validation():
    assert app.parse_report_formats("") == []
    assert app.parse_report_formats("json") == ["json"]
    try:
        app.parse_report_formats("pdf")
        raise AssertionError("pdf must be rejected")
    except ValueError:
        pass


def test_version_flag(capsys):
    try:
        app.build_parser().parse_args(["--version"])
        raise AssertionError("--version must exit")
    except SystemExit as exc:
        assert exc.code == 0
    assert "3.2.0" in capsys.readouterr().out
