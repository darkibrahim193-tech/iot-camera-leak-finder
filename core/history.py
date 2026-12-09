"""Local scan history: ~/.iot-camera-leak-finder/history.json."""
from __future__ import annotations

import json
import os
import tempfile
from typing import Dict, List, Optional


def history_path() -> str:
    override = os.environ.get("IOT_CAMERA_LEAK_FINDER_HISTORY")
    if override:
        return override
    return os.path.join(os.path.expanduser("~"),
                        ".iot-camera-leak-finder", "history.json")


def _clean_entry(entry: object) -> Optional[Dict]:
    if not isinstance(entry, dict):
        return None
    ports = entry.get("open_ports")
    entry = dict(entry)
    entry["open_ports"] = ([str(p) for p in ports]
                           if isinstance(ports, list) else [])
    return entry


def load_history(path: Optional[str] = None) -> List[Dict]:
    path = path or history_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [clean for clean in (_clean_entry(e) for e in data)
            if clean is not None]


def save_scan(entry: Dict, path: Optional[str] = None, keep: int = 50) -> str:
    """Append one scan atomically with owner-only permissions on POSIX."""
    path = path or history_path()
    history = load_history(path)
    history.append(entry)
    history = history[-keep:]
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
    fd, tmp_path = tempfile.mkstemp(prefix=".history-", suffix=".tmp",
                                    dir=directory)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(history, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    if os.name == "posix":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path


def previous_same_scope(history: List[Dict], mode: str,
                        scope: str) -> Optional[Dict]:
    """Latest previous scan with the same mode and scope, if any."""
    for entry in reversed(history or []):
        if entry.get("mode", "") == mode and entry.get("scope", "") == scope:
            return entry
    return None


def open_port_keys(report: Dict) -> List[str]:
    """Stable 'host:port' keys for every open port in a report."""
    keys = []
    devices = report.get("devices") if isinstance(report, dict) else []
    for device in devices or []:
        if not isinstance(device, dict):
            continue
        host = device.get("ip", "")
        for port in device.get("open_ports", []) or []:
            keys.append("%s:%s" % (host, port))
    external = (report.get("external") or {}) if isinstance(report, dict) \
        else {}
    if isinstance(external, dict):
        for port in external.get("open_ports", []) or []:
            keys.append("public:%s" % port)
    return sorted(set(keys))


def new_open_ports(report: Dict, previous: Optional[Dict]) -> List[str]:
    """Ports open in this scan that were not open in the previous one."""
    if not previous or not isinstance(previous, dict):
        return []
    before_ports = previous.get("open_ports")
    before = set(before_ports) if isinstance(before_ports, list) else set()
    return [key for key in open_port_keys(report) if key not in before]
