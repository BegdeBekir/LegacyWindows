import argparse
import asyncio
import struct
from datetime import date

from legacywindows import _ntlm as ntlm
from legacywindows import _smb as smb
from legacywindows import _winver as wv
from legacywindows import cli

TODAY = date(2026, 12, 8)


def challenge_bytes(version=(6, 1, 7601), names=None):
    """A minimal NTLM CHALLENGE message as a Windows server would send it."""
    names = names or {2: "CORP", 1: "SRV01", 4: "corp.local", 3: "srv01.corp.local", 5: "corp.local"}
    info = b"".join(struct.pack("<HH", k, len(v.encode("utf-16-le"))) + v.encode("utf-16-le") for k, v in names.items())
    info += struct.pack("<HH", 0, 0)
    flags = ntlm.NEGOTIATE_UNICODE | ntlm.NEGOTIATE_VERSION
    target = "CORP".encode("utf-16-le")
    head_len = 56
    msg = b"NTLMSSP\x00" + struct.pack("<I", 2) + struct.pack("<HHI", len(target), len(target), head_len)
    msg += struct.pack("<I", flags) + b"\x11" * 8 + b"\x00" * 8
    msg += struct.pack("<HHI", len(info), len(info), head_len + len(target))
    msg += struct.pack("<BBH3xB", version[0], version[1], version[2], 15)
    return msg + target + info


def test_parse_challenge_version_and_names():
    c = ntlm.parse_challenge(b"junk" + challenge_bytes())
    assert c.version == (6, 1, 7601)
    d = c.as_dict()
    assert d["netbios_name"] == "SRV01" and d["dns_domain"] == "corp.local" and d["os_version"] == "6.1.7601"


def test_md4_rfc1320_vectors():
    assert ntlm.md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0"
    assert ntlm.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d"
    assert ntlm.nt_hash("password").hex() == "8846f7eaee8fb117ad06bdd830b7586c"


def test_winver_end_of_life_and_supported():
    assert wv.evaluate(5, 2, 3790, "server", TODAY).status == "end-of-life"
    v = wv.evaluate(6, 1, 7601, "server", TODAY)
    assert v.status == "end-of-life" and "2008 R2" in v.os
    assert wv.evaluate(10, 0, 26100, "", TODAY).status == "supported"
    v = wv.evaluate(6, 3, 9600, "server", TODAY)
    assert v.status == "end-of-life" and "Extended Security Updates ended" in v.note


def test_winver_server_hint_for_shared_build():
    # 17763 is Windows 10 1809 (ended) and Server 2019 (supported): a DC must be judged as the server.
    assert "Server 2019" in wv.evaluate(10, 0, 17763, "server", TODAY).os
    assert wv.evaluate(10, 0, 17763, "server", TODAY).status in ("supported", "ends-soon")


def test_winver_ends_soon_window():
    v = wv.evaluate(10, 0, 14393, "server", date(2026, 10, 1), soon_days=180)
    assert v.status == "ends-soon"


def test_winver_unknown_build():
    assert wv.evaluate(10, 0, 1234, "", TODAY).status == "unknown"
    assert wv.evaluate(6, 1, 7000, "", TODAY).status == "end-of-life"  # every NT 6.1 edition is out of support


def test_from_native_os():
    assert wv.from_native_os("Windows Server 2008 R2 Standard 7601 Service Pack 1") == ("server", 7601)
    assert wv.from_native_os("Windows Server 2003 3790 Service Pack 2") == ("server", 3790)
    assert wv.from_native_os("Windows 5.1") == ("client", 2600)
    assert wv.from_native_os("Unix") is None


def test_samba_detection():
    samba = ntlm.parse_challenge(challenge_bytes((6, 1, 0)))
    assert cli.looks_like_samba(samba)
    assert not cli.looks_like_samba(ntlm.parse_challenge(challenge_bytes()))
    assert cli.looks_like_samba(None, "Unix")


def _args(**kw):
    a = argparse.Namespace(timeout=1, port_set={445}, no_smb1=False, no_ms17=False, no_dc_check=True, today=TODAY, soon_days=180)
    a.__dict__.update(kw)
    return a


def test_check_host_end_of_life_with_ms17(monkeypatch):
    monkeypatch.setattr(cli.ni, "via_smb", lambda h, p, t: ntlm.parse_challenge(challenge_bytes((6, 1, 7601))))
    info = smb.SMB1Info(supported=True, native_os="Windows Server 2008 R2 Standard 7601 Service Pack 1", ms17_010="vulnerable")
    monkeypatch.setattr(cli.smb, "smb1_probe", lambda h, p, t, m: info)
    row = asyncio.run(cli.check_host("10.0.0.9", _args()))
    assert row["status"] == "end-of-life" and row["build"] == "6.1.7601" and row["name"] == "srv01.corp.local"
    checks = {f.check: f.severity for f in cli.findings_for(row, TODAY)}
    assert checks == {"windows-end-of-life": "high", "smb1-enabled": "medium", "ms17-010": "critical"}


def test_check_host_xp_is_critical(monkeypatch):
    monkeypatch.setattr(cli.ni, "via_smb", lambda h, p, t: ntlm.parse_challenge(challenge_bytes((5, 1, 2600))))
    monkeypatch.setattr(cli.smb, "smb1_probe", lambda h, p, t, m: smb.SMB1Info(supported=False))
    row = asyncio.run(cli.check_host("10.0.0.10", _args()))
    f = cli.findings_for(row, TODAY)
    assert [x.severity for x in f] == ["critical"]


def test_check_host_no_answer(monkeypatch):
    monkeypatch.setattr(cli.ni, "via_smb", lambda h, p, t: None)
    monkeypatch.setattr(cli.smb, "smb1_probe", lambda h, p, t, m: smb.SMB1Info(supported=False))
    assert asyncio.run(cli.check_host("10.0.0.11", _args())) is None


def test_check_host_supported_has_no_findings(monkeypatch):
    monkeypatch.setattr(cli.ni, "via_smb", lambda h, p, t: ntlm.parse_challenge(challenge_bytes((10, 0, 26100))))
    monkeypatch.setattr(cli.smb, "smb1_probe", lambda h, p, t, m: smb.SMB1Info(supported=False))
    row = asyncio.run(cli.check_host("10.0.0.12", _args()))
    assert row["status"] == "supported" and cli.findings_for(row, TODAY) == []
