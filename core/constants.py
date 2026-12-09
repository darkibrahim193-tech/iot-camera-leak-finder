"""Shared constants for IoT-CAMERA-LEAK-FINDER."""
from __future__ import annotations

VERSION = "3.2.0"
TOOL_NAME = "IoT-CAMERA-LEAK-FINDER"
AUTHOR = "DARK IBRAHIM"
TITLE = "Bug Bounty Hunter & Cyber Security Expert"
GITHUB = "https://github.com/darkibrahim193-tech"

CAMERA_PORTS = [80, 443, 554, 8000, 8080, 8554, 8899, 34567, 37777, 5000,
                9000, 1935]
RTSP_PORTS = {554, 8554}
HTTP_PORTS = {80, 443, 8000, 8080, 8899, 5000, 9000}
# Ports whose presence is itself camera/DVR service evidence.
CAMERA_SERVICE_PORTS = {554, 8554, 8899, 34567, 37777, 1935}
DEFAULT_RATE = 20
MAX_RATE = 100
DEFAULT_TIMEOUT = 3.0
MAX_TIMEOUT = 30.0
MAX_PORTS = 128
MAX_UPNP_MAPPINGS = 32

PORT_SERVICES = {
    80: "HTTP", 443: "HTTPS", 554: "RTSP", 8000: "HTTP-alt / DVR",
    8080: "HTTP-alt", 8554: "RTSP-alt", 8899: "HTTP-alt / ONVIF",
    34567: "DVR / NVR", 37777: "Dahua DVR", 5000: "HTTP-alt",
    9000: "HTTP-alt", 1935: "RTMP",
}
