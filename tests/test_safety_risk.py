import pytest

from core.risk import FIX_GUIDE, fix_for, level_for, score_findings
from core.safety import (RateLimiter, SafetyError, confirm_ownership,
                         validate_cidr, validate_target)


def test_ownership_yes():
    assert confirm_ownership(lambda prompt: "y") is True
    assert confirm_ownership(lambda prompt: "YES") is True


def test_ownership_default_no():
    assert confirm_ownership(lambda prompt: "") is False
    assert confirm_ownership(lambda prompt: "n") is False


def test_ownership_eof_is_no():
    def raise_eof(prompt):
        raise EOFError
    assert confirm_ownership(raise_eof) is False


def test_own_public_ip_allowed():
    assert validate_target("103.145.1.2", own_public_ip="103.145.1.2") \
        == "103.145.1.2"


def test_private_and_loopback_allowed():
    assert validate_target("192.168.1.50",
                           own_networks=["192.168.1.0/24"]) == "192.168.1.50"
    assert validate_target("127.0.0.1") == "127.0.0.1"


def test_other_public_ip_blocked_without_flag():
    with pytest.raises(SafetyError):
        validate_target("8.8.8.8", own_public_ip="103.145.1.2")


def test_other_public_ip_allowed_with_flag():
    assert validate_target("8.8.8.8", i_own_this_target=True) == "8.8.8.8"


def test_invalid_target_blocked():
    with pytest.raises(SafetyError):
        validate_target("not-an-ip")


def test_private_24_cidr_allowed():
    assert str(validate_cidr("192.168.1.0/24")) == "192.168.1.0/24"
    assert str(validate_cidr("192.168.1.0/25")) == "192.168.1.0/25"


def test_larger_than_24_blocked():
    with pytest.raises(SafetyError):
        validate_cidr("192.168.0.0/23")
    with pytest.raises(SafetyError):
        validate_cidr("10.0.0.0/8")


def test_public_cidr_blocked():
    with pytest.raises(SafetyError):
        validate_cidr("8.8.8.0/24")


def test_rate_limiter_pacing():
    now = [0.0]
    sleeps = []

    def clock():
        return now[0]

    def sleep(seconds):
        sleeps.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(20, clock=clock, sleep=sleep)
    for _ in range(5):
        limiter.acquire()
    # 20/sec -> 0.05s spacing; first is immediate, next four wait.
    assert sleeps == pytest.approx([0.05, 0.05, 0.05, 0.05])


def test_rate_limiter_rejects_zero():
    with pytest.raises(ValueError):
        RateLimiter(0)


def test_risk_levels():
    assert level_for(0) == "SAFE"
    assert level_for(9) == "SAFE"
    assert level_for(10) == "LOW"
    assert level_for(30) == "MEDIUM"
    assert level_for(55) == "HIGH"
    assert level_for(80) == "CRITICAL"
    assert level_for(100) == "CRITICAL"


def test_risk_scoring_external_rtsp():
    score, level = score_findings([{"code": "external_rtsp_open"}])
    assert score == 35
    assert level == "MEDIUM"


def test_risk_scoring_caps_and_max():
    findings = ([{"code": "external_camera_port"}] * 10
                + [{"code": "external_rtsp_open"}]
                + [{"code": "external_http_no_auth"}]
                + [{"code": "upnp_camera_forward"}] * 5)
    score, level = score_findings(findings)
    assert score == 100
    assert level == "CRITICAL"


def test_risk_scoring_empty_is_safe():
    assert score_findings([]) == (0, "SAFE")


def test_fix_guide_covers_every_code():
    for code in ("external_rtsp_open", "external_camera_port",
                 "external_http_no_auth", "upnp_camera_forward",
                 "upnp_forward", "lan_rtsp_no_auth", "lan_http_no_auth",
                 "camera_on_lan"):
        assert fix_for(code) == FIX_GUIDE[code]
        assert len(FIX_GUIDE[code]) > 30
    assert fix_for("unknown-code") == FIX_GUIDE["general"]
