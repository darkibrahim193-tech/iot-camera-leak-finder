![IoT-CAMERA-LEAK-FINDER demo](docs/demo.png)

<p align="center">
  <img src="logo.jpg" alt="DARK IBRAHIM logo" width="140">
</p>

# IoT-CAMERA-LEAK-FINDER v3.2.0

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-3.2.0-red)
![Platforms](https://img.shields.io/badge/platforms-Kali%20%7C%20Arch%20%7C%20macOS%20%7C%20Windows%20%7C%20Termux-lightgrey)
![Tests](https://img.shields.io/badge/tests-90%20passed-brightgreen)

```
v3.2.0 | by DARK IBRAHIM | Bug Bounty Hunter & Cyber Security Expert
```

Check whether your home or office CCTV / IP cameras are exposed to the
internet, and get a clear fix guide for every finding. Defensive tool
for your own network.

- **Author:** DARK IBRAHIM (Bug Bounty Hunter & Cyber Security Expert)
- **GitHub:** https://github.com/darkibrahim193-tech/iot-camera-leak-finder
- **Telegram:** https://t.me/Hunter_1B4H14
- **Website:** https://darkibrahim193-tech.github.io/
- **License:** MIT
- **Version:** 3.2.0

## Features

- Ownership confirmation at start; scans stay on your own public IP
  and your own LAN by default
- Public IP detection
- LAN camera discovery: ping + TCP probes, ARP table, MAC OUI vendor
  identification (Hikvision, Dahua, TP-Link Tapo, Xiaomi, Reolink,
  Uniview, Axis and more), mDNS and ONVIF WS-Discovery
- Camera port check: 80, 443, 554, 8000, 8080, 8554, 8899, 34567,
  37777, 5000, 9000, 1935, or your own list with `--ports`
  (for example `--ports 80,443,554,8000-8010`)
- External exposure check: Shodan lookup for your own public IP, plus
  a manual mobile-data outside check guide
- UPnP/SSDP check listing automatic router port forwards
- HTTP and RTSP banner hints with login-prompt detection
- Risk score 0-100: SAFE / LOW / MEDIUM / HIGH / CRITICAL
- Per-finding fix guide: disable UPnP, remove port forwards, change
  default passwords, update firmware, use VPN or vendor P2P cloud,
  separate IoT VLAN / guest Wi-Fi
- Boxed colored console report, JSON report, dark-theme HTML report
- `--mask` partially masks your public IP in every report
- Scan history in `~/.iot-camera-leak-finder/history.json` with
  NEW open port highlighting since the previous scan
- Rate limited (default 20 connections/second, maximum 100),
  threaded scanner,
  Python 3.9+, core features run on the standard library, no root
  needed. Platforms: Kali Linux, Arch Linux, Termux, Windows, macOS.

External view: run the Shodan check, or test from mobile data, for
the outside result.

## Install

Clone the repository:

```bash
git clone https://github.com/darkibrahim193-tech/iot-camera-leak-finder.git
```

Enter the folder:

```bash
cd iot-camera-leak-finder
```

Optional packages for richer console output:

```bash
pip install -r requirements.txt
```

Kali Linux / Debian setup:

```bash
sudo apt update && sudo apt install -y python3 python3-pip git
```

Arch Linux setup:

```bash
sudo pacman -S python python-pip git
```

Termux setup:

```bash
pkg install python git
```

## Run

Interactive menu:

```bash
python3 iot_camera_leak_finder.py
```

Full check (public IP + LAN + UPnP + external guide):

```bash
python3 iot_camera_leak_finder.py --scan-all
```

LAN discovery only:

```bash
python3 iot_camera_leak_finder.py --lan-only
```

External exposure guide:

```bash
python3 iot_camera_leak_finder.py --external
```

Shodan check for your own public IP:

```bash
python3 iot_camera_leak_finder.py --shodan
```

HTML and JSON reports with masked public IP:

```bash
python3 iot_camera_leak_finder.py --scan-all --report html,json --mask
```

Custom camera ports:

```bash
python3 iot_camera_leak_finder.py --lan-only --ports 80,443,554,8000-8010
```

Custom rate and timeout:

```bash
python3 iot_camera_leak_finder.py --scan-all --rate 20 --timeout 3
```

Version:

```bash
python3 iot_camera_leak_finder.py --version
```

## Shodan API key

The Shodan check reads the key from the `SHODAN_API_KEY` environment
variable. Keep the key in your own environment only: never paste it
into chat, code, or GitHub.

Set it on Linux / macOS:

```bash
export SHODAN_API_KEY="your-own-shodan-key"
```

Set it on Windows PowerShell:

```powershell
$env:SHODAN_API_KEY = "your-own-shodan-key"
```

## Safety design

- The tool asks for ownership / written-permission confirmation at
  start and exits on No.
- Default scope is your own public IP and your own LAN. Another
  target needs the `--i-own-this-target` flag.
- Public internet ranges are blocked; LAN ranges are /24 or smaller.
- Banner checks read the HTTP status/headers and RTSP OPTIONS reply
  and report whether a login prompt is present.

## Authorized use

For educational purposes and authorized security testing of networks
and cameras you own or have written permission to test. DARK IBRAHIM
is not responsible for misuse.

## License

MIT. See [LICENSE](LICENSE).

---

# বাংলা নির্দেশিকা

## IoT-CAMERA-LEAK-FINDER v3.2.0

বাসা বা অফিসের CCTV / IP Camera ইন্টারনেটে ফাঁস (exposed) হয়ে আছে
কিনা তা চেক করার ডিফেন্সিভ টুল। প্রতিটি সমস্যার পাশে সহজ সমাধান
দেওয়া থাকে।

## মূল ফিচার

- শুরুতে মালিকানা / লিখিত অনুমতির কনফার্মেশন; ডিফল্টে শুধু নিজের
  Public IP ও নিজের LAN স্ক্যান হয়
- Public IP বের করা
- LAN-এ ক্যামেরা খোঁজা: ping, ARP, MAC OUI দিয়ে ভেন্ডর চেনা
  (Hikvision, Dahua, TP-Link Tapo, Xiaomi, Reolink, Uniview),
  mDNS ও ONVIF WS-Discovery
- ক্যামেরা পোর্ট চেক: 80, 443, 554, 8000, 8080, 8554, 8899, 34567,
  37777, 5000, 9000, 1935; নিজের পোর্ট তালিকা দিতে `--ports` ব্যবহার
  করুন (যেমন `--ports 80,443,554,8000-8010`)
- বাইরে থেকে এক্সপোজার চেক: Shodan (নিজের Public IP) এবং মোবাইল
  ডেটা থেকে ম্যানুয়াল চেকের ধাপ
- UPnP দিয়ে রাউটার অটোমেটিক পোর্ট ফরোয়ার্ড করেছে কিনা চেক
- Risk Score 0-100: SAFE / LOW / MEDIUM / HIGH / CRITICAL
- Console, JSON ও HTML (dark theme) রিপোর্ট; `--mask` দিলে Public IP
  আংশিক ঢাকা থাকে
- Scan history সেভ থাকে এবং আগের স্ক্যানের তুলনায় নতুন খোলা পোর্ট
  আলাদা করে দেখায়

বাইরের আসল ফলাফলের জন্য Shodan চেক চালান, অথবা মোবাইল ডেটা থেকে
টেস্ট করুন।

## সমাধানের মূল ধাপ

- রাউটারে UPnP বন্ধ করুন এবং অটোমেটিক পোর্ট ফরোয়ার্ড মুছে ফেলুন
- ক্যামেরার পোর্ট ফরোয়ার্ড সরিয়ে ফেলুন
- Default password বদলে শক্তিশালী, আলাদা পাসওয়ার্ড দিন
- ক্যামেরা ও রাউটারের firmware আপডেট রাখুন
- বাইরে থেকে দেখতে VPN বা ক্যামেরার নিজস্ব P2P cloud app ব্যবহার করুন
- ক্যামেরাগুলো আলাদা IoT VLAN বা Guest Wi-Fi নেটওয়ার্কে রাখুন

## চালানোর নিয়ম

উপরের English অংশে প্রতিটি কমান্ড আলাদা code block-এ দেওয়া আছে।
Shodan key শুধু `SHODAN_API_KEY` environment variable-এ রাখুন; key
কখনো chat, code বা GitHub-এ পেস্ট করবেন না।

## অনুমোদিত ব্যবহার

শুধুমাত্র শিক্ষামূলক উদ্দেশ্যে এবং নিজের নেটওয়ার্ক/ক্যামেরা বা
লিখিত অনুমতি থাকা নেটওয়ার্কে অনুমোদিত সিকিউরিটি টেস্টিংয়ের জন্য।
অপব্যবহারের দায় DARK IBRAHIM-এর নয়।
