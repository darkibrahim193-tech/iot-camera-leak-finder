# Changelog

## v3.2.0

- First release of IoT-CAMERA-LEAK-FINDER by DARK IBRAHIM.
- Ownership confirmation gate and own-network scan scope.
- Public IP detection, LAN camera discovery (ARP, MAC OUI vendor
  identification, mDNS, ONVIF WS-Discovery), camera port checks.
- External exposure check with Shodan (SHODAN_API_KEY environment
  variable) and a manual mobile-data outside check guide.
- UPnP/SSDP automatic port-forward enumeration.
- HTTP and RTSP banner hints with login-prompt detection.
- Risk score 0-100 with SAFE / LOW / MEDIUM / HIGH / CRITICAL levels
  and a per-finding fix guide.
- Boxed console, JSON and dark-theme HTML reports, public IP masking,
  and local scan history with new-open-port highlighting.
