"""Tests for IOC detection, refanging, and defanging."""

from triageiq.detector import defang, detect_ioc, refang
from triageiq.models import IOCType


def test_detect_public_ipv4() -> None:
    ioc = detect_ioc("45.33.32.156")
    assert ioc.ioc_type == IOCType.IPV4
    assert ioc.value == "45.33.32.156"
    assert ioc.is_private is False


def test_detect_private_ipv4() -> None:
    for addr in ("10.0.0.5", "192.168.1.1", "127.0.0.1", "172.16.0.10"):
        ioc = detect_ioc(addr)
        assert ioc.ioc_type == IOCType.IPV4
        assert ioc.is_private is True


def test_detect_ipv4_with_port_and_defanged() -> None:
    ioc = detect_ioc("45[.]33[.]32[.]156:443")
    assert ioc.ioc_type == IOCType.IPV4
    assert ioc.value == "45.33.32.156"


def test_detect_ipv6() -> None:
    public_v6 = detect_ioc("2001:4860:4860::8888")
    assert public_v6.ioc_type == IOCType.IPV6
    assert public_v6.is_private is False

    loopback_v6 = detect_ioc("::1")
    assert loopback_v6.ioc_type == IOCType.IPV6
    assert loopback_v6.is_private is True


def test_detect_hashes() -> None:
    md5 = detect_ioc("44D88612FEA8A8F36DE82E1278ABB02F")
    assert md5.ioc_type == IOCType.MD5
    assert md5.value == "44d88612fea8a8f36de82e1278abb02f"

    sha1 = detect_ioc("3395856ce81f2b7382dee72602f798b642f14140")
    assert sha1.ioc_type == IOCType.SHA1

    sha256 = detect_ioc("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
    assert sha256.ioc_type == IOCType.SHA256


def test_detect_url_and_domain() -> None:
    url = detect_ioc("hxxps://evil[.]example[.]com/login?id=1")
    assert url.ioc_type == IOCType.URL
    assert url.value == "https://evil.example.com/login?id=1"

    domain = detect_ioc("malware[.]example[.]org")
    assert domain.ioc_type == IOCType.DOMAIN
    assert domain.value == "malware.example.org"


def test_detect_unknown() -> None:
    assert detect_ioc("not an ioc!").ioc_type == IOCType.UNKNOWN
    assert detect_ioc("").ioc_type == IOCType.UNKNOWN


def test_refang_and_defang() -> None:
    assert refang("hxxp://bad[.]site[.]com/a") == "http://bad.site.com/a"
    assert defang("https://bad.site.com/a") == "hxxps://bad[.]site[.]com/a"
    assert defang("45.33.32.156") == "45[.]33[.]32[.]156"
