# LegacyWindows

[![CI](https://github.com/BegdeBekir/LegacyWindows/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/LegacyWindows/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find end-of-life Windows hosts, SMBv1 and MS17-010 without credentials — from the NTLM handshake over SMB, RDP and WinRM.**

Old Windows servers are the most common critical finding of an internal test. LegacyWindows finds them without an account:
every Windows host puts its exact build number (for example `6.1.7601` = Windows 7 / Server 2008 R2 SP1) into the NTLM
challenge it sends *before* authentication. The tool reads that build over SMB, RDP (NLA) or WinRM/HTTP, maps it to the
Windows release and its Microsoft lifecycle dates, and reports what is out of support today or will be soon. Domain
controllers are recognised (Kerberos on 88), so a 10.0.17763 DC is reported as Server 2019, not Windows 10 1809.

Where SMB1 is still enabled it also reads the native OS string and runs the read-only MS17-010 (EternalBlue) test.

Step **4** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `windows-end-of-life` | high / critical | Microsoft no longer ships security updates for this release (critical for 2000 / XP / 2003 era) |
| `windows-support-ends-soon` | low | Support ends within `--soon-days` (default 180) |
| `smb1-enabled` | medium | The server accepts SMB1 (NT LM 0.12) |
| `ms17-010` | critical | PeekNamedPipe on FID 0 answers STATUS_INSUFF_SERVER_RESOURCES: the EternalBlue patch is missing |

## How it works

1. **SMB 445** — SMB2 NEGOTIATE + SESSION_SETUP with an NTLM NEGOTIATE message; the CHALLENGE carries the OS version,
   NetBIOS / DNS names, domain and forest. No credentials are sent.
2. **RDP 3389** — X.224 request for CredSSP, TLS, then a TSRequest with the same NTLM NEGOTIATE (works when NLA is on).
3. **WinRM 5985/5986** (and IIS/Exchange with `--http`) — `Authorization: NTLM` on `/wsman`, challenge from `WWW-Authenticate`.
4. **SMB1** — NEGOTIATE NT LM 0.12 + anonymous SESSION_SETUP_ANDX for the native OS string, then the
   PeekNamedPipe transaction on IPC$ used by every MS17-010 scanner (no exploit traffic).

Builds are mapped with a table covering every release from Windows 2000 (5.0.2195) to Windows 11 25H2 / Server 2025,
with mainstream, extended and ESU end dates. Samba hosts (which report a fixed NTLM version) are labelled *not Windows*.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/LegacyWindows
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/LegacyWindows/releases/latest) and `pip install` it. Without installing: `python -m legacywindows …` from a checkout.

## Usage

```bash
# a subnet
legacywindows 10.0.0.0/24

# only what PortProbe found with SMB / RDP / WinRM, only the old ones, Markdown for the report
legacywindows --from scan.json --only-legacy -o legacy.md

# judge support as of a future date (plan upgrades)
legacywindows 10.0.0.0/24 --date 2027-01-01

# also ask IIS / Exchange on 80 and 443
legacywindows 10.0.0.25 --http
```

Example output (from the [test lab](#tested-against)):

```text
HOST        NAME            DOMAIN     OS                   BUILD  SUPPORT ENDS  STATUS       SMB1  MS17-010        SOURCE
----------  --------------  ---------  -------------------  -----  ------------  -----------  ----  ----------  ------
10.77.0.10  dc01.lab.local  lab.local  Samba (not Windows)                       not-windows  no                smb
10.77.0.20  files01         FILES01    Samba (not Windows)                       not-windows  yes   not vulnerable  smb

SEVERITY  TARGET          FINDING
--------  --------------  -------------
MEDIUM    10.77.0.20:445  SMBv1 enabled
```

### Tool options

| Option | Meaning |
|---|---|
| `-p LIST` | limit to these ports (default 445,3389,5985,5986) |
| `--http` | also query IIS / Exchange NTLM endpoints on 80 and 443 |
| `--only-legacy` | list only end-of-life / ending hosts and SMB1 servers |
| `--soon-days N` | 'ends soon' window (default 180) |
| `--date YYYY-MM-DD` | evaluate support as of this date |
| `--no-smb1 / --no-ms17 / --no-dc-check` | skip the SMB1 probe, the MS17-010 test or the Kerberos DC check |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
portprobe 10.0.0.0/24 -p 445,3389,5985 -o scan.json
legacywindows --from scan.json --only-legacy -o legacy.json -o legacy.md
```

## Safety

No credentials, no exploit. The NTLM exchange stops after the server's CHALLENGE (the same first step every Windows client
performs), and the MS17-010 check is the standard read-only PeekNamedPipe probe that does not send any exploit payload.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. Windows 11 24H2 was identified from build 10.0.26100; the Samba servers were labelled not-Windows and the SMB1 server reported.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | **LegacyWindows** | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |

## License

MIT — see [LICENSE](LICENSE).
