"""Report generators: boxed console, JSON, and dark-theme HTML."""
from __future__ import annotations

import copy
import html
import io
import json
import re
from typing import Dict, List, Optional

from core.constants import PORT_SERVICES, TITLE, TOOL_NAME, VERSION

BANNER = r"""
                      ██████████
                     ██        ██
                     ██        ██
                ██████████████████████
█████  ███  █████      ████  ███  █   █ █████ ████   ███
  █   █   █   █       █     █   █ ██ ██ █     █   █ █   █
  █   █   █   █       █     █████ █ █ █ ████  ████  █████
  █   █   █   █       █     █   █ █   █ █     █  █  █   █
█████  ███    █        ████ █   █ █   █ █████ █   █ █   █
█     █████  ███  █   █     █████ █████ █   █ ████  █████ ████
█     █     █   █ █  █      █       █   ██  █ █   █ █     █   █
█     ████  █████ ███       ████    █   █ █ █ █   █ ████  ████
█     █     █   █ █  █      █       █   █  ██ █   █ █     █  █
█████ █████ █   █ █   █     █     █████ █   █ ████  █████ █   █
""".strip("\n")

RED = "\033[91m"
BLUE = "\033[94m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
RESET = "\033[0m"


def banner_text(color: bool = False) -> str:
    line = "v%s | by DARK IBRAHIM | %s" % (VERSION, TITLE)
    if color:
        rows = BANNER.split("\n")
        colors = [BLUE] * 4 + [CYAN] * 5 + [BLUE] * 5
        art = "\n".join(
            "%s%s%s" % (colors[index], row, RESET)
            for index, row in enumerate(rows))
        return "%s\n%s%s%s" % (art, YELLOW, line, RESET)
    return "%s\n%s" % (BANNER, line)


def mask_ip(ip: Optional[str]) -> str:
    """103.145.210.9 -> 103.145.xxx.xxx"""
    if not ip:
        return ""
    parts = str(ip).split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        return "%s.%s.xxx.xxx" % (parts[0], parts[1])
    return str(ip)


def apply_mask(report: Dict) -> Dict:
    """Return a copy with the public IP partially masked everywhere."""
    masked = copy.deepcopy(report)
    public_ip = masked.get("public_ip") or ""
    if public_ip:
        replacement = mask_ip(public_ip)
        text = json.dumps(masked)
        masked = json.loads(text.replace(public_ip, replacement))
        masked["public_ip"] = replacement
    return masked


def _prepare(report: Dict, mask: bool) -> Dict:
    return apply_mask(report) if mask else report


def _lines(report: Dict) -> List[str]:
    lines = []
    lines.append("Public IP   : %s" % (report.get("public_ip") or "not detected"))
    lines.append("LAN range   : %s" % (report.get("lan_network") or "-"))
    lines.append("Risk score  : %s/100  [%s]" % (
        report.get("risk_score", 0), report.get("risk_level", "SAFE")))
    new_ports = report.get("new_open_ports") or []
    if new_ports:
        lines.append("NEW open ports since last scan: %s"
                     % ", ".join(new_ports))
    lines.append("")
    lines.append("Devices on LAN:")
    devices = report.get("devices") or []
    if not devices:
        lines.append("  No LAN device results in this run.")
    for device in devices:
        vendor = device.get("vendor") or "unknown vendor"
        tag = " [CAMERA]" if device.get("is_camera_vendor") else ""
        lines.append("  %s  %s  %s%s" % (
            device.get("ip", ""), device.get("mac") or "-", vendor, tag))
        for port in device.get("open_ports", []):
            banner = (device.get("banners") or {}).get(str(port), {})
            extra = ""
            if banner:
                auth = ("login required (401)" if banner.get("auth_required")
                        else "answers without login prompt")
                server = banner.get("server") or ""
                extra = " - %s%s" % (auth, (" | " + server) if server else "")
            lines.append("    port %d (%s) open%s" % (
                port, PORT_SERVICES.get(port, ""), extra))
    external = report.get("external") or {}
    if external:
        lines.append("")
        lines.append("External exposure (%s): %s" % (
            external.get("status", ""), external.get("message", "")))
        if external.get("open_ports"):
            lines.append("  Open ports on public IP: %s" % ", ".join(
                str(p) for p in external["open_ports"]))
        for step in external.get("steps", []) or []:
            lines.append("  - %s" % step)
    upnp = report.get("upnp") or {}
    if upnp:
        lines.append("")
        lines.append("UPnP: %s" % upnp.get("message", upnp.get("status", "")))
        for mapping in upnp.get("mappings", []):
            mark = " [CAMERA PORT]" if mapping.get("is_camera_port") else ""
            lines.append("  %s %s -> %s:%s%s" % (
                mapping.get("protocol", ""), mapping.get("external_port"),
                mapping.get("internal_client"), mapping.get("internal_port"),
                mark))
    findings = report.get("findings") or []
    lines.append("")
    lines.append("Findings and fixes:")
    if not findings:
        lines.append("  No exposure findings. Keep firmware updated and "
                     "passwords strong and unique.")
    for index, finding in enumerate(findings, 1):
        lines.append("  %02d. %s" % (index, finding.get("title", "")))
        lines.append("      Fix: %s" % finding.get("fix", ""))
    return lines


def _boxed(lines: List[str], color: bool, title: str) -> str:
    width = min(76, max([len(title) + 4] + [len(line) + 4 for line in lines]))
    def paint(text: str, code: str) -> str:
        return "%s%s%s" % (code, text, RESET) if color else text
    out = [paint("+" + "-" * (width - 2) + "+", RED)]
    out.append(paint("| ", RED) + paint(title.ljust(width - 4), CYAN)
               + paint(" |", RED))
    out.append(paint("+" + "-" * (width - 2) + "+", RED))
    for line in lines:
        text = line[:width - 4].ljust(width - 4)
        if color:
            text = re.sub(r"\b(\d{2,5})\b",
                          lambda m: YELLOW + m.group(1) + CYAN, text)
            text = CYAN + text + RESET
        out.append(paint("| ", RED) + text + paint(" |", RED))
    out.append(paint("+" + "-" * (width - 2) + "+", RED))
    return "\n".join(out)


def _rich_console(report: Dict, lines: List[str]) -> Optional[str]:
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
    except ImportError:
        return None
    buffer = io.StringIO()
    console = Console(file=buffer, width=78, force_terminal=False)
    console.print(Panel("\n".join(lines),
                        title="%s v%s" % (TOOL_NAME, VERSION),
                        border_style="red"))
    table = Table(title="Risk", border_style="red")
    table.add_column("Score", style="yellow")
    table.add_column("Level", style="cyan")
    table.add_row("%s/100" % report.get("risk_score", 0),
                  str(report.get("risk_level", "SAFE")))
    console.print(table)
    return buffer.getvalue()


def console_report(report: Dict, mask: bool = False,
                   color: bool = True) -> str:
    data = _prepare(report, mask)
    lines = _lines(data)
    if color:
        rich_text = _rich_console(data, lines)
        if rich_text:
            return rich_text
    header = _boxed([
        "Version : %s" % VERSION,
        "Author  : DARK IBRAHIM",
        "GitHub  : https://github.com/darkibrahim193-tech",
    ], color, TOOL_NAME)
    return header + "\n" + _boxed(lines, color, "Scan Report")


def json_report(report: Dict, mask: bool = False) -> str:
    return json.dumps(_prepare(report, mask), indent=2, sort_keys=True)


def html_report(report: Dict, mask: bool = False) -> str:
    data = _prepare(report, mask)
    esc = html.escape
    device_rows = ""
    for device in data.get("devices") or []:
        ports = ", ".join(str(p) for p in device.get("open_ports", [])) or "-"
        device_rows += ("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>"
                        % (esc(str(device.get("ip", ""))),
                           esc(str(device.get("mac") or "-")),
                           esc(str(device.get("vendor") or "unknown")),
                           esc(ports)))
    if not device_rows:
        device_rows = '<tr><td colspan="4">No LAN device results.</td></tr>'
    finding_items = ""
    for finding in data.get("findings") or []:
        finding_items += "<li><strong>%s</strong><br>Fix: %s</li>" % (
            esc(str(finding.get("title", ""))),
            esc(str(finding.get("fix", ""))))
    if not finding_items:
        finding_items = "<li>No exposure findings.</li>"
    new_ports = data.get("new_open_ports") or []
    new_html = ("<p class='new'>NEW open ports since last scan: %s</p>"
                % esc(", ".join(new_ports))) if new_ports else ""
    external = data.get("external") or {}
    upnp = data.get("upnp") or {}
    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{tool} Report v{version}</title>
<style>
body{{background:#0a0e12;color:#d6e4ea;font-family:Consolas,monospace;
margin:2rem auto;max-width:900px;padding:0 1rem}}
h1{{color:#00e5ff}} h2{{color:#ff3b3b}}
.card{{border:1px solid #ff3b3b;border-radius:8px;padding:1rem 1.2rem;
margin:1rem 0;background:#10161d}}
.score{{color:#ffd600;font-size:1.6rem}}
.new{{color:#ffd600;font-weight:bold}}
table{{border-collapse:collapse;width:100%}}
td,th{{border:1px solid #2a3642;padding:.4rem .6rem;text-align:left}}
th{{color:#00e5ff}}
</style></head><body>
<h1>{tool}</h1>
<p>v{version} | by DARK IBRAHIM | {title}</p>
<div class="card"><h2>Summary</h2>
<p>Public IP: {public_ip}<br>LAN range: {lan}</p>
<p class="score">{score}/100 [{level}]</p>{new}</div>
<div class="card"><h2>Devices</h2>
<table><tr><th>IP</th><th>MAC</th><th>Vendor</th><th>Open camera ports</th></tr>
{devices}</table></div>
<div class="card"><h2>External exposure</h2><p>{external}</p>
<h2>UPnP</h2><p>{upnp}</p></div>
<div class="card"><h2>Findings and fixes</h2><ul>{findings}</ul></div>
</body></html>""".format(
        tool=esc(TOOL_NAME), version=esc(VERSION), title=esc(TITLE),
        public_ip=esc(str(data.get("public_ip") or "not detected")),
        lan=esc(str(data.get("lan_network") or "-")),
        score=esc(str(data.get("risk_score", 0))),
        level=esc(str(data.get("risk_level", "SAFE"))),
        new=new_html, devices=device_rows,
        external=esc(str(external.get("message") or external.get("status")
                         or "Not run in this scan.")),
        upnp=esc(str(upnp.get("message") or upnp.get("status")
                     or "Not run in this scan.")),
        findings=finding_items)


def write_reports(report: Dict, formats: List[str], mask: bool = False,
                  base: str = "iot_camera_report") -> List[str]:
    written = []
    for fmt in formats:
        fmt = fmt.strip().lower()
        if fmt == "json":
            path = base + ".json"
            content = json_report(report, mask)
        elif fmt == "html":
            path = base + ".html"
            content = html_report(report, mask)
        else:
            continue
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        written.append(path)
    return written
