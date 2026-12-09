"""Safety gates: ownership, target scope, rate limiting, port parsing."""
from __future__ import annotations

import ipaddress
import math
import threading
import time
from typing import Callable, Iterable, List, Optional, Tuple

from core.constants import MAX_PORTS, MAX_RATE, MAX_TIMEOUT

# Explicit LAN ranges. ipaddress' is_private also covers documentation,
# reserved and other special ranges, so it is never used for scope here.
LAN_NETWORKS: Tuple[ipaddress.IPv4Network, ...] = tuple(
    ipaddress.ip_network(net) for net in (
        "10.0.0.0/8",          # RFC1918
        "172.16.0.0/12",       # RFC1918
        "192.168.0.0/16",      # RFC1918
        "127.0.0.0/8",         # loopback
        "169.254.0.0/16",      # link-local
    ))
RFC1918_NETWORKS = LAN_NETWORKS[:3]


class SafetyError(ValueError):
    """Raised when a requested target is outside the allowed scope."""


def is_lan_ip(value: object) -> bool:
    """True only for RFC1918, loopback or link-local IPv4 addresses."""
    try:
        ip = (value if isinstance(value, ipaddress.IPv4Address)
              else ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv4Address) and any(
        ip in net for net in LAN_NETWORKS)


def is_rfc1918_ip(value: object) -> bool:
    try:
        ip = (value if isinstance(value, ipaddress.IPv4Address)
              else ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return False
    return isinstance(ip, ipaddress.IPv4Address) and any(
        ip in net for net in RFC1918_NETWORKS)


def is_global_ipv4(value: object) -> bool:
    """True only for a genuinely global (public internet) IPv4 address."""
    try:
        ip = (value if isinstance(value, ipaddress.IPv4Address)
              else ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return False
    if not isinstance(ip, ipaddress.IPv4Address):
        return False
    # is_global is False for private, CGNAT, documentation, reserved,
    # loopback, link-local and multicast ranges.
    return bool(ip.is_global) and not is_lan_ip(ip)


def confirm_ownership(input_fn: Callable[[str], str] = input) -> bool:
    """Ask for ownership confirmation. Default answer is No."""
    print("Authorized use only.")
    print("I own this network/camera or have written permission to test it.")
    try:
        answer = input_fn("Confirm ownership / written permission? (y/N): ")
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() in ("y", "yes")


def validate_rate(rate: float) -> float:
    try:
        value = float(rate)
    except (TypeError, ValueError) as exc:
        raise SafetyError("--rate must be a number") from exc
    if not math.isfinite(value) or value <= 0 or value > MAX_RATE:
        raise SafetyError(
            "--rate must be greater than 0 and at most %d connections "
            "per second" % MAX_RATE)
    return value


def validate_timeout(timeout: float) -> float:
    try:
        value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise SafetyError("--timeout must be a number") from exc
    if not math.isfinite(value) or value <= 0 or value > MAX_TIMEOUT:
        raise SafetyError(
            "--timeout must be greater than 0 and at most %g seconds"
            % MAX_TIMEOUT)
    return value


def validate_rate_timeout(rate: float, timeout: float) -> Tuple[float, float]:
    return validate_rate(rate), validate_timeout(timeout)


class RateLimiter:
    """Thread-safe pacing limiter: at most ``rate`` starts per second."""

    def __init__(self, rate: float = 20,
                 clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self.rate = validate_rate(rate)
        self._interval = 1.0 / self.rate
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._next_at = 0.0

    def acquire(self) -> None:
        with self._lock:
            now = self._clock()
            start = max(now, self._next_at)
            self._next_at = start + self._interval
            wait = start - now
        if wait > 0:
            self._sleep(wait)


def parse_ports(value: str, max_ports: int = MAX_PORTS) -> List[int]:
    """Parse '80,443,8000-8010' into a sorted, deduplicated port list."""
    if value is None or not str(value).strip():
        raise SafetyError("--ports needs at least one port, "
                          "for example 80,443,554")
    ports = set()
    for part in str(value).split(","):
        part = part.strip()
        if not part:
            raise SafetyError("Invalid --ports value: %s" % value)
        if "-" in part:
            bounds = part.split("-")
            if len(bounds) != 2:
                raise SafetyError("Invalid port range: %s" % part)
            try:
                start, end = int(bounds[0]), int(bounds[1])
            except ValueError as exc:
                raise SafetyError("Invalid port range: %s" % part) from exc
            if start > end:
                raise SafetyError(
                    "Port range start is after its end: %s" % part)
            candidates = range(start, end + 1)
        else:
            try:
                candidates = [int(part)]
            except ValueError as exc:
                raise SafetyError("Invalid port: %s" % part) from exc
        for port in candidates:
            if not 1 <= port <= 65535:
                raise SafetyError("Port out of range 1-65535: %d" % port)
            ports.add(port)
            if len(ports) > max_ports:
                raise SafetyError(
                    "--ports accepts at most %d ports" % max_ports)
    return sorted(ports)


def _parse_ip(value: str) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise SafetyError("Invalid IP address: %s" % value) from exc
    if not isinstance(ip, ipaddress.IPv4Address):
        raise SafetyError("Only IPv4 targets are supported: %s" % value)
    return ip


def validate_target(target: str, own_public_ip: Optional[str] = None,
                    own_networks: Iterable[str] = (),
                    i_own_this_target: bool = False) -> str:
    """Return the target if it is in scope, else raise SafetyError.

    In scope by default: loopback, the user's own public IP, and hosts
    on the user's own LAN (``own_networks``). A private address on some
    other network is out of scope and needs --i-own-this-target, exactly
    like another public address.
    """
    ip = _parse_ip(target)
    if ip in LAN_NETWORKS[3]:  # loopback: this device itself
        return str(ip)
    if own_public_ip and is_global_ipv4(own_public_ip) \
            and str(ip) == str(own_public_ip).strip():
        return str(ip)
    for net_text in own_networks or ():
        if not net_text:
            continue
        try:
            net = validate_cidr(str(net_text))
        except SafetyError:
            continue
        if ip in net:
            return str(ip)
    if i_own_this_target:
        return str(ip)
    raise SafetyError(
        "%s is not your own public IP or an address on your own LAN. "
        "Add --i-own-this-target only for a target you own or have "
        "written permission to test." % ip)


def validate_cidr(cidr: str) -> ipaddress.IPv4Network:
    """Validate a scan range: RFC1918/loopback/link-local, /24 or smaller."""
    try:
        net = ipaddress.ip_network(str(cidr).strip(), strict=False)
    except ValueError as exc:
        raise SafetyError("Invalid CIDR range: %s" % cidr) from exc
    if not isinstance(net, ipaddress.IPv4Network):
        raise SafetyError("Only IPv4 ranges are supported: %s" % cidr)
    if net.prefixlen < 24:
        raise SafetyError(
            "Range %s is larger than /24 and is blocked. "
            "Use a /24 or smaller LAN range." % cidr)
    if not any(net.subnet_of(lan) for lan in LAN_NETWORKS):
        raise SafetyError(
            "Public internet ranges are blocked. Scan your own LAN "
            "range, for example 192.168.1.0/24.")
    return net
