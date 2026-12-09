#!/usr/bin/env python3
"""IoT-CAMERA-LEAK-FINDER v3.2.0 by DARK IBRAHIM.

Defensive checker: is a home/office CCTV or IP camera exposed to the
internet, and how to fix it. Authorized use only, on networks and
cameras you own or have written permission to test.
"""
from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone
from typing import Dict, List, Optional

from core.constants import (CAMERA_PORTS, DEFAULT_RATE, DEFAULT_TIMEOUT,
                            HTTP_PORTS, MAX_RATE, MAX_TIMEOUT, RTSP_PORTS,
                            VERSION)
from core.history import (load_history, new_open_ports, open_port_keys,
                          previous_same_scope, save_scan)
from core.risk import attach_fixes, score_findings
from core.safety import (RateLimiter, SafetyError, confirm_ownership,
                         is_lan_ip, parse_ports, validate_cidr,
                         validate_rate_timeout, validate_target)
from reports.report import (banner_text, console_report, json_report,
                            mask_ip, write_reports)
from scanners import camera as camera_scan
from scanners import external as external_scan
from scanners import network as net
from scanners import upnp as upnp_scan

log = logging.getLogger("iot_camera_leak_finder")


def parse_report_formats(value: Optional[str]) -> List[str]:
    if not value:
        return []
    formats = [part.strip().lower() for part in value.split(",") if part.strip()]
    for fmt in formats:
        if fmt not in ("html", "json"):
            raise ValueError("Report format must be html and/or json: %s" % fmt)
    return formats


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iot_camera_leak_finder.py",
        description="Check whether your CCTV/IP cameras are exposed to "
                    "the internet, and how to fix it. Authorized use only.")
    parser.add_argument("--scan-all", action="store_true",
                        help="public IP + LAN discovery + UPnP + external guide")
    parser.add_argument("--lan-only", action="store_true",
                        help="LAN camera discovery only")
    parser.add_argument("--lan", action="store_true", help="same as --lan-only")
    parser.add_argument("--external", action="store_true",
                        help="external exposure check (manual outside guide)")
    parser.add_argument("--shodan", action="store_true",
                        help="Shodan check for your own public IP "
                             "(key from SHODAN_API_KEY environment variable)")
    parser.add_argument("--manual", action="store_true",
                        help="manual mobile-data outside check guide")
    parser.add_argument("--upnp", action="store_true",
                        help="UPnP automatic port-forward check")
    parser.add_argument("--public-ip", action="store_true",
                        help="show your public IP")
    parser.add_argument("--target", help="single target IP you own")
    parser.add_argument("--cidr", help="own LAN range, /24 or smaller")
    parser.add_argument("--i-own-this-target", action="store_true",
                        help="confirm a target outside your LAN/public IP "
                             "is yours or covered by written permission")
    parser.add_argument("--report", default="",
                        help="report formats, comma separated: html,json")
    parser.add_argument("--json-out", default="",
                        help="write the JSON report to this path")
    parser.add_argument("--mask", action="store_true",
                        help="partially mask the public IP in reports")
    parser.add_argument("--ports", default="",
                        help="camera ports to check, for example "
                             "80,443,554,8000-8010 (default: built-in "
                             "camera port list)")
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE,
                        help="connections per second (default 20, "
                             "maximum %d)" % MAX_RATE)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT,
                        help="timeout in seconds (default 3, "
                             "maximum %g)" % MAX_TIMEOUT)
    parser.add_argument("--lang", choices=["en", "bn"], default="en",
                        help="output language (en)")
    parser.add_argument("--no-color", action="store_true")
    parser.add_argument("--no-history", action="store_true",
                        help="do not save this scan to local history")
    parser.add_argument("--version", action="version",
                        version="IoT-CAMERA-LEAK-FINDER v%s" % VERSION)
    return parser


def enrich_banners(device: Dict, timeout: float,
                   limiter: RateLimiter) -> Dict:
    banners = {}
    for port in device.get("open_ports", []):
        result = None
        if port in RTSP_PORTS:
            limiter.acquire()
            result = camera_scan.rtsp_banner(device["ip"], port, timeout)
        elif port in HTTP_PORTS:
            limiter.acquire()
            result = camera_scan.http_banner(device["ip"], port, timeout)
        if result:
            banners[str(port)] = {
                "status": result["status"], "server": result["server"],
                "auth_required": result["auth_required"],
                "www_authenticate": result["www_authenticate"],
                "camera_like": bool(result.get("camera_like")),
            }
    device["banners"] = banners
    evidence = net.camera_evidence(device.get("open_ports", []), banners,
                                   device.get("discovery", []))
    if evidence:
        merged = sorted(set(device.get("camera_evidence", [])) | set(evidence))
        device["camera_evidence"] = merged
    device["is_camera_vendor"] = bool(
        device.get("is_camera_vendor")
        or net.is_camera_device(device.get("vendor") or None,
                                device.get("open_ports", []), banners,
                                device.get("discovery", [])))
    return device


def build_findings(report: Dict) -> List[Dict]:
    findings: List[Dict] = []
    for device in report.get("devices", []):
        host = device.get("ip", "")
        if device.get("is_camera_vendor"):
            findings.append({
                "code": "camera_on_lan",
                "title": "Camera device on LAN: %s (%s)"
                         % (host, device.get("vendor", ""))})
        for port_text, banner in (device.get("banners") or {}).items():
            port = int(port_text)
            if banner.get("status") and not banner.get("auth_required"):
                camera_evidence = bool(
                    device.get("is_camera_vendor")
                    or device.get("explicit_target")
                    or banner.get("camera_like")
                    or port in RTSP_PORTS)
                if not camera_evidence:
                    continue
                if port in RTSP_PORTS:
                    findings.append({
                        "code": "lan_rtsp_no_auth",
                        "title": "RTSP on %s:%d answers without a login "
                                 "prompt" % (host, port)})
                elif port in HTTP_PORTS:
                    findings.append({
                        "code": "lan_http_no_auth",
                        "title": "Camera web page on %s:%d answers without "
                                 "a login prompt" % (host, port)})
    external = report.get("external") or {}
    if external.get("status") == "ok":
        for port in external.get("camera_ports_open", []):
            if port in RTSP_PORTS:
                findings.append({
                    "code": "external_rtsp_open",
                    "title": "RTSP port %d is reachable from the internet"
                             % port})
            else:
                findings.append({
                    "code": "external_camera_port",
                    "title": "Camera port %d is reachable from the "
                             "internet" % port})
        for port in external.get("http_no_auth_ports", []) or []:
            findings.append({
                "code": "external_http_no_auth",
                "title": "Camera web page on port %d answers from the "
                         "internet without a login prompt" % port})
    upnp = report.get("upnp") or {}
    for mapping in upnp.get("mappings", []) or []:
        if not mapping.get("enabled", True):
            continue
        if mapping.get("is_camera_port"):
            findings.append({
                "code": "upnp_camera_forward",
                "title": "UPnP forwards internet port %s to camera "
                         "device %s:%s" % (mapping.get("external_port"),
                                            mapping.get("internal_client"),
                                            mapping.get("internal_port"))})
        else:
            findings.append({
                "code": "upnp_forward",
                "title": "UPnP automatic forward: %s -> %s:%s" % (
                    mapping.get("external_port"),
                    mapping.get("internal_client"),
                    mapping.get("internal_port"))})
    return attach_fixes(findings)


def scan_mode_scope(report: Dict) -> tuple:
    return (str(report.get("mode", "")), str(report.get("scope", "")))


def finalize(report: Dict, save_history: bool = True,
             mask: bool = False) -> Dict:
    report["findings"] = build_findings(report)
    score, level = score_findings(report["findings"])
    report["risk_score"] = score
    report["risk_level"] = level
    report["timestamp"] = datetime.now(timezone.utc).isoformat()
    mode, scope = scan_mode_scope(report)
    previous = None
    if save_history:
        previous = previous_same_scope(load_history(), mode, scope)
    report["new_open_ports"] = new_open_ports(report, previous)
    if save_history:
        try:
            stored_ip = report.get("public_ip", "")
            if mask and stored_ip:
                stored_ip = mask_ip(stored_ip)
            save_scan({
                "timestamp": report["timestamp"],
                "mode": mode, "scope": scope,
                "public_ip": stored_ip,
                "open_ports": open_port_keys(report),
                "risk_score": score, "risk_level": level,
            })
        except OSError as exc:
            log.debug("history save: %s", exc)
    return report


def selected_ports(args: argparse.Namespace) -> List[int]:
    ports = getattr(args, "ports_list", None)
    if ports:
        return list(ports)
    if getattr(args, "ports", ""):
        return parse_ports(args.ports)
    return list(CAMERA_PORTS)


def run_scan(args: argparse.Namespace) -> Dict:
    validate_rate_timeout(args.rate, args.timeout)
    ports = selected_ports(args)
    lan_mode = bool(args.scan_all or args.lan_only or args.lan or args.cidr)
    # Public-IP services are contacted only by modes that need the
    # outside view. A LAN-only or UPnP-only run stays fully local.
    needs_public = bool(args.scan_all or args.external or args.shodan
                        or args.manual or args.public_ip)
    if args.target and not is_lan_ip(args.target):
        needs_public = True
    mode_parts = [name for name, flag in (
        ("scan-all", args.scan_all), ("lan", args.lan_only or args.lan),
        ("external", args.external), ("shodan", args.shodan),
        ("manual", args.manual), ("upnp", args.upnp),
        ("public-ip", args.public_ip), ("target", bool(args.target)),
        ("cidr", bool(args.cidr))) if flag]
    report: Dict = {"tool": "IoT-CAMERA-LEAK-FINDER", "version": VERSION,
                    "mode": "+".join(mode_parts) or "menu",
                    "devices": [], "external": {}, "upnp": {},
                    "mdns": [], "onvif": [], "ports_checked": ports}
    limiter = RateLimiter(args.rate)
    public_ip = (net.detect_public_ip(timeout=args.timeout)
                 if needs_public else None)
    report["public_ip"] = public_ip or ""
    network = None
    if args.cidr:
        network = str(validate_cidr(args.cidr))
    elif lan_mode or args.target:
        network = net.local_network()
    report["lan_network"] = network or ""
    report["scope"] = (args.target or report["lan_network"]
                       or report["public_ip"] or report["mode"])

    if args.target:
        target = validate_target(
            args.target, own_public_ip=public_ip,
            own_networks=[report["lan_network"]]
            if report["lan_network"] else [],
            i_own_this_target=args.i_own_this_target)
        open_ports = net.scan_ports(target, ports, args.rate,
                                    args.timeout, limiter=limiter)
        device = {"ip": target, "mac": "", "vendor": "",
                  "vendor_strength": "unknown",
                  "is_camera_vendor": False, "camera_evidence": [],
                  "discovery": [], "explicit_target": True,
                  "open_ports": open_ports, "banners": {}}
        report["devices"] = [enrich_banners(device, args.timeout, limiter)]
    elif lan_mode:
        if report["lan_network"]:
            devices = net.discover_lan(report["lan_network"], args.rate,
                                       args.timeout, ports=ports)
            report["mdns"] = camera_scan.mdns_discover(
                timeout=min(args.timeout, 2.0))
            report["onvif"] = camera_scan.onvif_discover(
                timeout=min(args.timeout, 2.0))
            devices = camera_scan.merge_discovery(
                devices, report["mdns"], report["onvif"])
            report["devices"] = [enrich_banners(d, args.timeout, limiter)
                                 for d in devices
                                 if d.get("open_ports")
                                 or d.get("is_camera_vendor")
                                 or d.get("discovery")]
        else:
            report["lan_message"] = (
                "No local LAN range was detected on this device, so "
                "LAN discovery was not run.")

    if args.scan_all or args.upnp:
        report["upnp"] = upnp_scan.check_upnp(timeout=args.timeout)

    if args.shodan:
        if public_ip:
            report["external"] = external_scan.shodan_lookup(
                public_ip, timeout=max(args.timeout, 5.0),
                camera_ports=ports)
        else:
            report["external"] = {
                "status": "no_public_ip", "open_ports": [],
                "camera_ports_open": [], "http_no_auth_ports": [],
                "message": "Public IP was not detected, so the Shodan "
                           "check was not run."}
    elif args.scan_all or args.external or args.manual:
        report["external"] = external_scan.manual_external_guide(
            public_ip, ports=ports)
    return finalize(report, save_history=not args.no_history,
                    mask=bool(getattr(args, "mask", False)))


def print_menu(color: bool = True) -> None:
    red = "\033[94m" if color else ""
    cyan = "\033[96m" if color else ""
    yellow = "\033[93m" if color else ""
    reset = "\033[0m" if color else ""
    items = [
        ("01", "Full check", "LAN + external + UPnP"),
        ("02", "My public IP", "show public address"),
        ("03", "LAN camera discovery", "find cameras at home"),
        ("04", "UPnP port-forward check", "router auto-forwards"),
        ("05", "Shodan external check", "outside exposure view"),
        ("06", "Manual outside check", "mobile-data guide"),
        ("00", "Exit", ""),
    ]
    width = 58
    print("%s+%s%s+" % (red, "=" * width, reset))
    header = "DARK IBRAHIM  |  Version: %s  |  Authorized use only" % VERSION
    print("%s|%s %s%-56s%s %s|%s" % (
        red, reset, yellow, header, reset, red, reset))
    print("%s+%s%s+" % (red, "=" * width, reset))
    for number, label, note in items:
        print("%s|%s %s[%s]%s  %s%-25s%s %-24s %s|%s" % (
            red, reset, yellow, number, reset, cyan, label, reset,
            note, red, reset))
    print("%s+%s%s+" % (red, "=" * width, reset))


def menu_loop(args: argparse.Namespace) -> int:
    actions = {
        "1": "scan_all", "01": "scan_all", "3": "lan_only", "03": "lan_only",
        "4": "upnp", "04": "upnp", "5": "shodan", "05": "shodan",
        "6": "manual", "06": "manual",
    }
    while True:
        print_menu(color=not args.no_color and sys.stdout.isatty())
        try:
            choice = input("Select option: ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0
        if choice in ("0", "00"):
            return 0
        if choice in ("2", "02"):
            print("Public IP: %s" % (net.detect_public_ip() or "not detected"))
            continue
        action = actions.get(choice)
        if not action:
            print("Choose a number from the menu.")
            continue
        run_args = argparse.Namespace(**vars(args))
        setattr(run_args, action, True)
        try:
            report = run_scan(run_args)
        except SafetyError as exc:
            print("Blocked: %s" % exc)
            continue
        except KeyboardInterrupt:
            print()
            return 130
        except OSError as exc:
            print("Check did not complete: %s" % exc)
            continue
        print(console_report(report, mask=args.mask,
                             color=not args.no_color))


def main(argv: Optional[List[str]] = None) -> int:
    logging.basicConfig(level=logging.WARNING,
                        format="%(levelname)s %(message)s")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        formats = parse_report_formats(args.report)
        validate_rate_timeout(args.rate, args.timeout)
        args.ports_list = parse_ports(args.ports) if args.ports else []
    except ValueError as exc:
        parser.error(str(exc))
        return 2
    print(banner_text(color=not args.no_color and sys.stdout.isatty()))
    if not confirm_ownership():
        print("Ownership not confirmed. Exiting.")
        return 1
    has_action = any([args.scan_all, args.lan_only, args.lan, args.external,
                      args.shodan, args.manual, args.upnp, args.public_ip,
                      args.target, args.cidr])
    if not has_action:
        return menu_loop(args)
    try:
        report = run_scan(args)
    except SafetyError as exc:
        print("Blocked: %s" % exc)
        return 2
    except KeyboardInterrupt:
        print()
        print("Stopped by user.")
        return 130
    except OSError as exc:
        print("Check did not complete: %s" % exc)
        return 1
    print(console_report(report, mask=args.mask, color=not args.no_color))
    try:
        for path in write_reports(report, formats, mask=args.mask):
            print("Report written: %s" % path)
        if args.json_out:
            with open(args.json_out, "w", encoding="utf-8") as handle:
                handle.write(json_report(report, mask=args.mask))
            print("Report written: %s" % args.json_out)
    except OSError as exc:
        print("Report could not be written: %s" % exc)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
