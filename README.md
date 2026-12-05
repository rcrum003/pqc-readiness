# pqc-readiness

A toolkit for the NSA guidance **"Immediate Actions to Push Toward
Post-Quantum" (PP-26-4956, Dec 2026)**. It inventories where cryptography is used,
scores every algorithm against **CNSA 2.0** (target) and **CNSA 1.0** (interim), and
produces the inventory, product list and mitigation plan (POA&M) the guidance asks for.

**One entry point: `./pqc-audit`.** Everything is a subcommand, including the full run
and the SSH fleet collection. `./pqc-audit` on its own (or `-h`) lists the commands;
`./pqc-audit <command> -h` shows that command's options, each with an explained
example. The bash helper in `libexec/` is called for you, so you never run it directly.

## Requirements

- **Where you run it:** macOS or Linux, Python 3.8+ (standard library only), the
  `openssl` CLI, and `ssh` for fleet collection. Use **OpenSSL >= 3.5** (Homebrew's is
  fine) so the TLS scanner can test ML-KEM groups; with older versions (e.g. Ubuntu
  24.04's 3.0) `assess` warns that ML-KEM cannot be tested. `nmap` is optional.
- **On servers you collect from:** `python3` >= 3.8 and `openssl`. Nothing is
  installed; `ssh-keygen` and `gpg` are used when present.

## Quick start

```bash
# 1. Fill in the files in inventory/ (see "Inventory files" below)
# 2. Run everything:
./pqc-audit assess
# 3. Read results/<YYYYMMDD>/report/summary.md and mitigation_plan.csv
```

If every inventory file is still empty, `assess` stops with "nothing to scan".

### What `assess` runs

Steps run in this order. Each one is skipped when its inventory file is missing or
empty. If a step fails, `assess` reports the failure and runs the rest; the report is
always built.

| # | Step | Reads | Guidance step |
|---|---|---|---|
| 1 | `fleet-collect`: on-host inventory over SSH | `hosts.txt` | 1, 3, 4, 5 |
| 2 | `tls-scan`: versions, groups, ciphers, certificate | `tls-targets.txt` | 2 |
| 3 | `ssh-scan`: algorithms each server offers | `ssh-targets.txt` | 1 |
| 4 | `sweep`: find and scan services on subnets | `ranges.txt` | 1, 2 |
| 5 | `sweep --nmap-xml`: services from saved nmap runs | `nmap/*.xml` | 1, 2 |
| 6 | `detect`: weak crypto in captured traffic | `captures/*` | 6 |
| 7 | `report`: inventory, product list, POA&M | `assets.csv` | 1 |

Collection runs before the SSH scan on purpose: the unauthenticated scan opens a
pre-auth connection per host, which strict fail2ban setups may count.

### `assess` options

| Option | Effect |
|---|---|
| `--no-collect` | skip step 1 (don't SSH into servers); scan from outside only |
| `--quick` | test a curated TLS 1.2 cipher list instead of every cipher (much faster) |
| `-p PORTS` | ports swept on `ranges.txt`: `22,443` (default), lists/ranges like `22,443,8443-8445`, `crypto` (42 common encrypted ports) or `all` (needs `--nmap`) |
| `--nmap` | find open ports on `ranges.txt` with nmap first, then connect to each one |
| `--nmap-args="..."` | extra nmap options, e.g. `--nmap-args="-T4 -Pn --max-rate 300"` (the `=` is required) |
| `--inventory DIR` | read another inventory folder (default: `inventory/` in the toolkit) |
| `--out DIR` | write results somewhere else (default: `results/<YYYYMMDD>/`) |

```bash
./pqc-audit assess --quick --no-collect                 # fast outside-only pass
./pqc-audit assess -p crypto --nmap                     # also sweep ranges.txt on 42 encrypted ports
./pqc-audit assess --inventory ~/client-a/inventory --out ~/client-a/results
```

### Inventory files

All are plain text; blank lines and `#` comments are ignored. Each file ships with
commented examples.

| File | One per line | Example |
|---|---|---|
| `hosts.txt` | SSH host to collect on (names from `~/.ssh/config` work) | `web1.example.com` |
| `tls-targets.txt` | TLS endpoint: `host[:port] [sni=name] [starttls=proto]` | `mail.example.com:25 starttls=smtp` |
| `ssh-targets.txt` | SSH endpoint: `host[:port]` | `10.0.0.5:2222` |
| `ranges.txt` | subnet or range to sweep | `10.0.0.0/24`, `10.0.1.5-40` |
| `nmap/*.xml` | saved `nmap -oX` runs, e.g. a root UDP scan | |
| `captures/` | `*.pcap`, `*.pcapng`, Zeek `ssl.log` / `ssh.log` (`.gz` OK) | |
| `assets.csv` | owners and risk flags (columns below) | see `examples/assets.example.csv` |

`assets.csv` columns: `host` (required), `aliases` (`;`-separated other names/IPs),
`owner`, `product`, `criticality` (`high`/`medium`/`low`, default `medium`),
`internet_facing`, `long_term_data`, `widely_depended` (`yes`/`y`/`true`/`1`/`x`),
`notes`. Findings are matched to rows by host name or alias, so add IPs as aliases
for anything found by a sweep.

### Output

`results/<YYYYMMDD>/` holds one JSON file per step (`collect-<host>.json`,
`tls-scan.json`, `ssh-scan.json`, `sweep.json`, `nmap-import.json`, `traffic.json`),
and `report/` holds:

| File | Contents |
|---|---|
| `summary.md` | coverage, counts by status, top mitigation items, products with no PQC-capable version, collection gaps |
| `inventory.csv` | every finding, highest priority first: host, owner and risk flags, protocol, component, use, algorithm, status, detail |
| `products.csv` | software versions and whether each can do PQC (guidance step 5) |
| `mitigation_plan.csv` | POA&M rows (`PQC-0001`...) with action, priority and owner |

## How the commands map to the guidance

| Guidance action | Commands | What is checked |
|---|---|---|
| 1. Inventory crypto use | `fleet-collect`/`collect`, `sweep`, `ssh-scan`, `tls-scan`, `report` | sshd algorithms, host and user keys, nginx/Apache/HAProxy TLS config, IPsec proposals, WireGuard, repository signing keys, certificates, trust store, software versions; services found on subnets |
| 2. Move TLS to 1.3 + approved profiles | `tls-scan`, `sweep` | versions, every TLS 1.3 group incl. `MLKEM1024` / `SecP384r1MLKEM1024` / `X25519MLKEM768`, TLS 1.3 suites, TLS 1.2 ciphers, groups and DHE size, served chain; also through STARTTLS |
| 3. PQC CAs / roots of trust | `collect` (trust store), `certs` | root key types in the CA bundle; flags when no ML-DSA roots exist |
| 4. Certificates, PKI, code signing | `certs`, `collect` | key type/size and signature algorithm per certificate, expiry; apt/rpm repository signing keys |
| 5. Update software/firmware for PQC | `collect` → `products.csv` | OpenSSL (>= 3.5 for ML-KEM), OpenSSH (>= 9.9 for ML-KEM, >= 8.5 for sntrup), nginx (linked OpenSSL), strongSwan (>= 6.0), WireGuard; flags "library default groups" left in place |
| 6. Triage + live detection | `detect`, `report` | negotiated version/cipher/group/certificate from pcap/pcapng or Zeek logs; clients that offer no PQC group; POA&M rows |

## Commands

Every command below is documented in full, with explained examples, by
`./pqc-audit <command> -h`.

```bash
./pqc-audit assess [--no-collect] [--quick] [-p PORTS] [--nmap]   # every step, from inventory/
./pqc-audit fleet-collect [HOST ...] [-f hosts.txt] [-o DIR]       # 'collect' on servers over SSH
./pqc-audit tls-scan HOST[:PORT] [sni=NAME] [starttls=PROTO] ... [-f FILE] [--quick]
./pqc-audit ssh-scan HOST[:PORT] ... [-f FILE] [--host-keys]       # reads offered algorithms; never logs in
./pqc-audit sweep RANGE ... [-p PORTS] [--nmap] | --nmap-xml FILE  # find + scan services on subnets
sudo ./pqc-audit collect [--skip PART] [--root DIR]                # on the machine itself
./pqc-audit certs PATH ... [--hostname NAME]                       # PEM/DER files or folders
./pqc-audit detect FILE ... [--all]                                # pcap/pcapng or Zeek logs
./pqc-audit report RESULT ... [--assets CSV] [--out-dir DIR] [--fail-on STATUS]
```

The scan commands (`tls-scan`, `ssh-scan`, `sweep`, `collect`, `certs`, `detect`)
print a findings table and share these options:

- `-o FILE` writes JSON for `report` to merge (`-o -` for stdout).
- `--show STATUS` sets the table threshold (default `cnsa1`; `cnsa2` shows everything).
- `-q` turns the table off.

`report` writes to `./pqc-report/` unless you pass `--out-dir`. With
`--fail-on STATUS` it exits with code 2 if any finding is at or worse than that
status, for CI or a cron check. `-v` before the command turns on debug logging.

On the command line, `sni=` and `starttls=` attach to the host before them, so
`tls-scan 203.0.113.10 sni=portal.example.com` is one target. STARTTLS protocols:
`smtp`, `imap`, `pop3`, `ftp`, `ldap`, `postgres`, `mysql`, `xmpp` (anything
`openssl s_client -starttls` accepts).

### Subnets and IP ranges

```bash
./pqc-audit sweep 10.0.0.0/24 10.0.1.10-60 -p 22,443,2222,8443-8445 --exclude 10.0.0.1 -o sweep.json
./pqc-audit tls-scan 10.0.0.0/24             # ranges also work here (port 443, or --range-port)
./pqc-audit ssh-scan 10.0.0.0/24             # (port 22, or --range-port)
```

Targets can be CIDR (`10.0.0.0/24`, IPv6 too), a short range (`10.0.0.1-50`) or a
full range (`10.0.0.1-10.0.1.20`). Each host:port gets **one** connection, which
also identifies the service:

| Seen on the connection | Classified as | What happens |
|---|---|---|
| server sends `SSH-...` first | `ssh` | algorithms are read on that same connection (no second login attempt) |
| silent; a probe TLS hello gets a TLS reply | `tls` | the full TLS scan runs |
| SMTP, IMAP, POP3, FTP or MySQL greeting offering STARTTLS | `tls` (STARTTLS) | the TLS scan runs through STARTTLS |
| the same greetings without STARTTLS | `plaintext` | flagged `not-approved`: credentials and data cross the network unencrypted |
| LDAP (389), Postgres (5432), XMPP (5222/5269) | `tls` (STARTTLS) | these protocols wait for the client, so STARTTLS is assumed and tried |
| RDP, IKE/IPsec, OpenVPN, WireGuard, QUIC | `untested` | an `unknown` "not handshake-tested" finding, so it still reaches the inventory and POA&M |
| anything else (plain HTTP, ...) | `other` | listed in the JSON (`raw.discovery`), not scanned |

Guard rails:

- `--max-hosts` (default 1024) refuses accidental /16s.
- `--rate` (default 20 new connections/s; `0` = no limit) keeps sweeps under IPS and
  fail2ban thresholds. Some upstream IPS or cloud firewalls silently drop a source
  that opens many SSH connections at once (for minutes), so lower it for sensitive
  segments.
- Without `--nmap`, more than 20,000 host×port probes are refused.

Findings are listed by IP, so put IPs in the `aliases` column of `assets.csv`. IP
scans send no SNI and therefore see each server's default certificate; list named
sites in `tls-targets.txt` as well.

Only sweep networks you own or are authorized to test.

### More ports, faster: nmap

```bash
./pqc-audit sweep 10.0.0.0/24 --nmap -p crypto                  # 42 common TLS/SSH/STARTTLS/VPN ports
./pqc-audit sweep 10.0.0.0/24 --nmap -p all --nmap-args="-T4"   # every TCP port
sudo nmap -sU -p 500,4500,1194,51820,443 -oX inventory/nmap/udp.xml 10.0.0.0/24
./pqc-audit sweep --nmap-xml inventory/nmap/udp.xml             # import a saved run (TCP and UDP)
```

`--nmap` runs nmap to find open ports, then makes one connection of its own to each
open port to identify and scan it. nmap's service name settles cases one connection
cannot, such as Postgres on a non-standard port.

- **Ports:** `-p crypto` covers HTTPS variants, SSH, mail, LDAP, databases,
  Kubernetes/etcd/Docker, RDP and OpenVPN (the list is `CRYPTO_PORTS` in
  `pqc_audit/discovery.py`). Add your own with `-p crypto,9000`.
- **nmap options:** `--nmap-args` needs the `=` form. pqc-audit sets the targets,
  ports and output itself, so `-p`, `-o*`, `-i*` and `--resume` are rejected there.
  `--exclude` and `--max-hosts` still apply.
- **UDP:** nmap needs root for `-sU`, so run it yourself and import the XML.
  `assess` imports every file in `inventory/nmap/*.xml`.
- **Rate:** `--rate` limits only the follow-up connections. To slow nmap itself, add
  `--max-rate` to `--nmap-args`.

### Fleet collection

```bash
./pqc-audit fleet-collect -f inventory/hosts.txt      # or host names; -o DIR (default results/<YYYYMMDD>)
```

This copies a single-file build of the tool to each host, runs `collect` there,
pulls the JSON back and deletes the temporary directory. How sudo is handled per
host:

| Host's sudo | Result |
|---|---|
| passwordless | full collection |
| needs a password, and you are at a terminal | you are prompted on that host |
| otherwise | unprivileged collection; the gaps are listed in the results |

`collect` reads these parts (skip any with `--skip PART`): `sshd`, `webservers`,
`ipsec`, `wireguard`, `keyrings`, `certificates`. It always records software
versions.

### Live traffic (step 6)

```bash
# On a server or span port: handshakes are in the first packets of each connection
sudo tcpdump -i any -s 0 -w inventory/captures/$(hostname)-$(date +%F).pcap 'tcp' -G 3600 -W 1
./pqc-audit detect inventory/captures/*.pcap
```

For continuous monitoring, feed Zeek's `ssl.log` and `ssh.log` to `detect` on a
schedule. `--all` also keeps CNSA 2.0 observations, to show what is already compliant.
TLS 1.3 encrypts the certificate, so certificate findings from traffic only appear for
TLS 1.2 and older.

## Status values

From best to worst:

| Status | Meaning | Action |
|---|---|---|
| `cnsa2` | CNSA 2.0 (ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512, TLS 1.3) | target state |
| `pq-transitional` | quantum-resistant but below CNSA parameters (e.g. `X25519MLKEM768`, `mlkem768x25519-sha256`, ML-DSA-65) | good against harvest-now-decrypt-later; not CNSA |
| `cnsa1` | CNSA 1.0 (P-384/P-521, RSA >= 3072, DH >= 3072, TLS 1.2 RFC 9151 suites) | acceptable interim; still quantum-vulnerable |
| `unknown` | ranks with `cnsa1`: an unrecognised name, or a service found but not testable (RDP, IPsec, ...) | review by hand |
| `not-approved` | classical, outside CNSA (P-256, X25519, Ed25519, RSA-2048, AES-128, SHA-256), or plaintext | replace |
| `deprecated` | weak or broken (TLS 1.0/1.1, SHA-1, DSA, 3DES, RC4, IKE groups 1/2/5/22-24) | remove now |

## How the plan is prioritised

Each finding's priority in `mitigation_plan.csv` adds up:

- **its status:** `deprecated` highest, then `not-approved`, then `cnsa1`/`unknown`,
  then `pq-transitional`;
- **what the algorithm does:** key establishment ranks highest, because of
  harvest-now-decrypt-later;
- **the `assets.csv` flags:** criticality, internet-facing, long-term data, widely
  depended on.

`cnsa2` findings get no plan row. Hosts with long-term data that are also high
criticality, internet-facing or widely depended on are marked `flagged`, matching
step 1 of the guidance.

## Remediation templates

`remediation/` has drop-in configs for nginx, Apache, sshd and strongSwan, each with
the version caveats and a validate-before-reload procedure. Re-run the scanner after
each change to confirm it (step 6: "verify that changes are having the intended effect").

## What this cannot see (add by hand to assets.csv / the POA&M)

- Wi-Fi (WPA2/WPA3 Enterprise, RADIUS/EAP certificates), ICAM and smart-card
  credentials, HSMs.
- Your own code-signing keys and build pipelines. Run `certs` on exported signing
  certificates.
- Cloud load balancers, CDNs and SaaS. Scan their endpoints with `tls-scan`, then use
  the provider's PQC roadmap.
- Vendor appliances with no shell access. Run `tls-scan`/`ssh-scan` on their
  management interfaces, then ask the vendor about PQC readiness (step 5).
- The inside of RDP, IPsec, OpenVPN, WireGuard and QUIC sessions. `sweep` lists these
  as `unknown`; check them with `collect` on the host or a dedicated tool (e.g.
  `ike-scan`).
- Anything the local OpenSSL cannot test. OpenSSL 4.x has no 3DES/RC4, so those are
  listed as `tls12_untestable` in the raw JSON.

## Development

```bash
python3 -m venv .venv && .venv/bin/pip install pytest pytest-cov ruff
.venv/bin/pytest --cov=pqc_audit      # 381 tests, ~95% coverage; uses a local openssl s_server
.venv/bin/ruff check pqc_audit tests
```

The tests also check the help text: every `pqc-audit` example in `--help` must parse
and have an explanation, and every option must have help text.
