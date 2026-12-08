"""LegacyWindows — finds Windows systems that are out of support (or about to be), without credentials.

The OS build is read from the NTLM challenge every Windows host sends before authentication (SMB, RDP with NLA,
WinRM / IIS / Exchange over HTTP) and from the SMB1 native-OS string where SMB1 is still enabled. SMB1 hosts are also
checked for MS17-010 (EternalBlue) with the read-only PeekNamedPipe test."""
from __future__ import annotations

import asyncio
import functools
from datetime import date

from . import __version__
from . import _core as core
from . import _ntlminfo as ni
from . import _smb as smb
from . import _winver as wv

DEFAULT_PORTS = {"smb": 445, "rdp": 3389, "winrm": 5985, "winrm-https": 5986}


def looks_like_samba(chal, native_os: str = "") -> bool:
    if native_os and ("samba" in native_os.lower() or native_os.lower().startswith("unix")):
        return True
    # Samba answers NTLM with a fixed 6.1.0 version (no real build number).
    return bool(chal and chal.version and chal.version[2] == 0)


async def check_host(host: str, args) -> dict | None:
    loop_t = args.timeout
    jobs = {}
    if 445 in args.port_set:
        jobs["smb"] = asyncio.to_thread(ni.via_smb, host, 445, loop_t)
        if not args.no_smb1:
            jobs["smb1"] = asyncio.to_thread(smb.smb1_probe, host, 445, loop_t, not args.no_ms17)
    if 3389 in args.port_set:
        jobs["rdp"] = asyncio.to_thread(ni.via_rdp, host, 3389, loop_t)
    for port, tls in ((5985, False), (5986, True), (80, False), (443, True)):
        if port in args.port_set:
            paths = ("/wsman",) if port in (5985, 5986) else ni.HTTP_PATHS[1:]
            jobs["http%d" % port] = asyncio.to_thread(ni.via_http, host, port, tls, loop_t, paths)
    if not args.no_dc_check:
        jobs["kdc"] = _port_open(host, 88, min(loop_t, 2))
    keys = list(jobs)
    vals = await asyncio.gather(*jobs.values(), return_exceptions=True)
    res = {k: (None if isinstance(v, BaseException) else v) for k, v in zip(keys, vals)}

    chal, source = None, ""
    if res.get("smb"):
        chal, source = res["smb"], "smb"
    rdp_sel = None
    if res.get("rdp"):
        rchal, rdp_sel = res["rdp"]
        if rchal and not chal:
            chal, source = rchal, "rdp"
    for k in sorted(k for k in res if k.startswith("http")):
        if res[k] and res[k][0] and not chal:
            chal, source = res[k][0], ("winrm" if k in ("http5985", "http5986") else "http") + ":" + k[4:]
    s1: smb.SMB1Info | None = res.get("smb1")
    native = s1.native_os if s1 and s1.supported else ""
    if s1 and "samba" in (s1.native_lanman or "").lower():
        native = s1.native_lanman
    if not chal and not native:
        return None
    row = {"host": host, "source": source or "smb1", "name": "", "domain": "", "os": "", "build": "", "support_ends": "",
           "status": "", "smb1": None, "ms17_010": "", "domain_controller": bool(res.get("kdc")), "note": ""}
    if chal:
        d = chal.as_dict()
        row["name"] = d["dns_name"] or d["netbios_name"]
        row["domain"] = d["dns_domain"] or d["netbios_domain"]
        row["netbios_name"] = d["netbios_name"]
        row["forest"] = d["forest"]
    if s1:
        row["smb1"] = s1.supported
        row["ms17_010"] = s1.ms17_010 or ("not tested" if s1.supported else "")
        if s1.native_os:
            row["native_os"] = s1.native_os
    if looks_like_samba(chal, native):
        row.update(os="Samba (not Windows)", status="not-windows", note=native or "NTLM version 6.1.0 is Samba's fixed value")
        return row
    kind = "server" if row["domain_controller"] else ""
    ver = None
    nat = wv.from_native_os(native) if native else None
    if nat:
        kind = nat[0]
        ver = (10, 0, nat[1]) if nat[1] >= 10240 else (_nt_for(nat[1]) + (nat[1],))
    elif chal and chal.version:
        ver = chal.version
    if not ver:
        row.update(os=native or "unknown", status="unknown")
        return row
    v = wv.evaluate(ver[0], ver[1], ver[2], kind, args.today, args.soon_days)
    row.update(os=v.os, build="%d.%d.%d" % ver, support_ends=v.end.isoformat() if v.end else "", status=v.status, note=v.note)
    if rdp_sel is not None:
        row["rdp_security"] = {0: "standard RDP", 1: "TLS", 2: "NLA", 8: "RDSTLS"}.get(rdp_sel, str(rdp_sel))
    row["_verdict"] = v
    return row


def _nt_for(build: int) -> tuple:
    for (lo, hi), nt in {(2195, 2195): (5, 0), (2600, 2600): (5, 1), (3790, 3790): (5, 2), (6000, 6003): (6, 0),
                         (7600, 7601): (6, 1), (9200, 9200): (6, 2), (9600, 9600): (6, 3)}.items():
        if lo <= build <= hi:
            return nt
    return (6, 0)


async def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        _, w = await core.tcp_open(host, port, timeout)
        await core.close(w)
        return True
    except (OSError, asyncio.TimeoutError):
        return False


def findings_for(row: dict, today: date) -> list[core.Finding]:
    out = []
    v = row.pop("_verdict", None)
    host = row["host"]
    if v and v.status == "end-of-life":
        old = v.build < 7600
        out.append(core.Finding(host, None, "windows-end-of-life",
                                "End-of-life Windows: %s (support ended %s)" % (row["os"], row["support_ends"]),
                                "critical" if old else "high",
                                "Build %s on %s%s. Microsoft no longer ships security updates for this release, so every "
                                "vulnerability published since %s stays exploitable. %s" % (row["build"], row["name"] or host,
                                " (domain controller)" if row["domain_controller"] else "", row["support_ends"], row["note"]),
                                {"source": row["source"], "build": row["build"], "name": row["name"], "domain": row["domain"]},
                                "Upgrade to a supported Windows release, or isolate the host and buy Extended Security Updates where available."))
    elif v and v.status == "ends-soon":
        out.append(core.Finding(host, None, "windows-support-ends-soon",
                                "Windows support ends soon: %s (%s)" % (row["os"], row["support_ends"]), "low",
                                "Plan the upgrade: after %s this host stops receiving security updates. %s" % (row["support_ends"], row["note"]),
                                {"build": row["build"]}, "Schedule the upgrade before the end-of-support date."))
    if row.get("smb1"):
        out.append(core.Finding(host, 445, "smb1-enabled", "SMBv1 enabled", "medium",
                                "The server accepts SMB1 (NT LM 0.12). SMB1 has no pre-auth integrity, weak signing and is the "
                                "protocol used by EternalBlue / WannaCry-style worms.", {"native_os": row.get("native_os", "")},
                                "Disable SMB1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) and remove the SMB1 feature."))
    if row.get("ms17_010") == "vulnerable":
        out.append(core.Finding(host, 445, "ms17-010", "MS17-010 (EternalBlue) patch missing", "critical",
                                "A PeekNamedPipe transaction on FID 0 returned STATUS_INSUFF_SERVER_RESOURCES, the response of "
                                "an unpatched SMB1 server. Remote code execution as SYSTEM without credentials.",
                                {"test": "PeekNamedPipe FID 0", "status": "0xC0000205"},
                                "Install MS17-010 (KB4012598 and later cumulative updates) and disable SMB1."))
    return out


async def run(args) -> int:
    args.today = date.fromisoformat(args.date) if args.date else date.today()
    explicit = core.parse_ports(args.ports) if args.ports else []
    args.port_set = set(explicit or DEFAULT_PORTS.values()) | ({80, 443} if args.http else set())
    targets = core.build_targets(args, services=("smb", "microsoft-ds", "rdp", "winrm", "winrm-https", "msrpc"),
                                 ports=(445, 3389, 5985, 5986, 135, 139))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("legacywindows", __version__, targets=len(hosts))
    core.info("legacywindows: %d host(s), ports %s" % (len(hosts), ",".join(map(str, sorted(args.port_set)))), args.quiet)
    rows = await core.run_all(hosts, functools.partial(check_host, args=args), args.concurrency, args.rate, not args.quiet, "windows")
    rows = [r for r in rows if r]
    for r in rows:
        report.findings.extend(findings_for(r, args.today))
    if args.only_legacy:
        rows = [r for r in rows if r["status"] in ("end-of-life", "ends-soon") or r.get("smb1")]
    rows.sort(key=lambda r: ({"end-of-life": 0, "ends-soon": 1, "unknown": 2, "supported": 3, "not-windows": 4}.get(r["status"], 5), r["host"]))
    report.results = rows
    core.write_report(report, args, COLUMNS, "status_sev")
    return 0


COLUMNS = [("host", "HOST"), ("name", "NAME"), ("domain", "DOMAIN"), ("os", "OS"), ("build", "BUILD"), ("support_ends", "SUPPORT ENDS"),
           ("status", "STATUS"), ("smb1", "SMB1"), ("ms17_010", "MS17-010"), ("source", "SOURCE")]


def parser():
    p = core.base_parser("legacywindows", "Find end-of-life Windows hosts (2000 … 2012 R2, old Windows 10/11 releases), SMBv1 "
                         "and MS17-010 — without credentials, from the NTLM handshake over SMB, RDP and WinRM.", __version__,
                         epilog="examples:\n  legacywindows 10.0.0.0/24\n  legacywindows --from portprobe.json --only-legacy -o legacy.md\n"
                                "  legacywindows 10.0.0.5 --http          # also ask IIS / Exchange on 80/443")
    g = p.add_argument_group("checks")
    g.add_argument("-p", "--ports", help="limit to these ports (default 445,3389,5985,5986)")
    g.add_argument("--http", action="store_true", help="also query IIS / Exchange NTLM endpoints on 80 and 443")
    g.add_argument("--no-smb1", action="store_true", help="skip the SMB1 probe")
    g.add_argument("--no-ms17", action="store_true", help="skip the MS17-010 test")
    g.add_argument("--no-dc-check", action="store_true", help="do not probe Kerberos (88) to recognise domain controllers")
    g.add_argument("--only-legacy", action="store_true", help="list only end-of-life / ending hosts and SMB1 servers")
    g.add_argument("--soon-days", type=int, default=180, help="'ends soon' window in days (default %(default)s)")
    g.add_argument("--date", help="evaluate support status as of this date (YYYY-MM-DD), default today")
    p.set_defaults(concurrency=32, timeout=5.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
