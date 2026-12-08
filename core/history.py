"""Local scan history: ~/.iot-camera-leak-finder/history.json."""
from __future__ import annotations

import json
import os
from typing import Dict, List, Optional


def history_path() -> str:
    override = os.environ.get("IOT_CAMERA_LEAK_FINDER_HISTORY")
    if override:
        return override
    return os.path.join(os.path.expanduser("~"),
                        ".iot-camera-leak-finder", "history.json")


def load_history(path: Optional[str] = None) -> List[Dict]:
    path = path or history_path()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    return data if isinstance(data, list) else []


def save_scan(entry: Dict, path: Optional[str] = None, keep: int = 50) -> str:
    path = path or history_path()
    history = load_history(path)
    history.append(entry)
    history = history[-keep:]
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(history, handle, indent=2)
    return path


def open_port_keys(report: Dict) -> List[str]:
    """Stable 'host:port' keys for every open port in a report."""
    keys = []
    for device in report.get("devices", []):
        host = device.get("ip", "")
        for port in device.get("open_ports", []):
            keys.append("%s:%s" % (host, port))
    external = report.get("external", {}) or {}
    for port in external.get("open_ports", []) or []:
        keys.append("public:%s" % port)
    return sorted(set(keys))


def new_open_ports(report: Dict, previous: Optional[Dict]) -> List[str]:
    """Ports open in this scan that were not open in the previous one."""
    if not previous:
        return []
    before = set(previous.get("open_ports", []))
    return [key for key in open_port_keys(report) if key not in before]
