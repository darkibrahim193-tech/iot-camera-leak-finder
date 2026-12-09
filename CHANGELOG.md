# Changelog

## v3.2.0

- Professional hardening update: stricter own-LAN target scope,
  LAN-only runs stay fully local, rate/timeout bounds, `--ports`
  option with a validated port parser, mDNS/ONVIF results merged
  into device identification and shown in console/HTML reports,
  stronger UPnP gateway validation, camera-evidence based vendor
  and login-prompt findings, Shodan banner login hints, wrapped
  console report, complete dark-theme HTML report, ASCII banner,
  Windows/macOS ARP support, atomic private scan history, and
  clean error messages. Test suite: 90 tests.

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
