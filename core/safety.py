"""Safety gates: ownership confirmation, target validation, rate limiting."""
from __future__ import annotations

import ipaddress
import threading
import time
from typing import Callable, Iterable, Optional


class SafetyError(ValueError):
    """Raised when a requested target is outside the allowed scope."""


def confirm_ownership(input_fn: Callable[[str], str] = input) -> bool:
    """Ask for ownership confirmation. Default answer is No."""
    print("Authorized use only.")
    print("I own this network/camera or have written permission to test it.")
    try:
        answer = input_fn("Confirm ownership / written permission? (y/N): ")
    except (EOFError, KeyboardInterrupt):
        return False
    return answer.strip().lower() in ("y", "yes")


class RateLimiter:
    """Thread-safe pacing limiter: at most ``rate`` starts per second."""

    def __init__(self, rate: float = 20, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = float(rate)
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


def _parse_ip(value: str) -> ipaddress.IPv4Address:
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise SafetyError("Invalid IP address: %s" % value) from exc
    if not isinstance(ip, ipaddress.IPv4Address):
        raise SafetyError("Only IPv4 targets are supported: %s" % value)
    return ip


def validate_target(target: str, own_public_ip: Optional[str] = None,
                    own_networks: Iterable[str] = (),
                    i_own_this_target: bool = False) -> str:
    """Return the target if it is in scope, else raise SafetyError.

    In scope by default: the user's own public IP, loopback, and hosts on
    the user's own LAN. Any other address needs --i-own-this-target.
    """
    ip = _parse_ip(target)
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return str(ip)
    if own_public_ip and str(ip) == own_public_ip.strip():
        return str(ip)
    for net in own_networks:
        try:
            if ip in ipaddress.ip_network(net, strict=False):
                return str(ip)
        except ValueError:
            continue
    if i_own_this_target:
        return str(ip)
    raise SafetyError(
        "%s is not your own public IP or LAN address. "
        "Add --i-own-this-target only for a target you own or have "
        "written permission to test." % ip)


def validate_cidr(cidr: str) -> ipaddress.IPv4Network:
    """Validate a scan range: private networks only, /24 or smaller."""
    try:
        net = ipaddress.ip_network(cidr.strip(), strict=False)
    except ValueError as exc:
        raise SafetyError("Invalid CIDR range: %s" % cidr) from exc
    if not isinstance(net, ipaddress.IPv4Network):
        raise SafetyError("Only IPv4 ranges are supported: %s" % cidr)
    if not (net.is_private or net.is_loopback or net.is_link_local):
        raise SafetyError(
            "Public internet ranges are blocked. Scan your own LAN "
            "range, for example 192.168.1.0/24.")
    if net.prefixlen < 24:
        raise SafetyError(
            "Range %s is larger than /24 and is blocked. "
            "Use a /24 or smaller LAN range." % cidr)
    return net
