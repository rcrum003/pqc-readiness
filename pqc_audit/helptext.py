"""--help text for every pqc-audit command: what it does, which guidance step it serves,
and examples where every line says what it does. Kept apart from cli.py so the parser
code stays readable."""

STATUS_LEGEND = """status values, best to worst (used by --show and --fail-on):
  cnsa2            CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512, TLS 1.3
  pq-transitional  quantum-resistant but below CNSA, e.g. X25519MLKEM768, mlkem768x25519-sha256
  cnsa1            CNSA 1.0: P-384/P-521, RSA/DH >= 3072. Acceptable for now, quantum-vulnerable
  unknown          (ranks with cnsa1) not recognised, or found but not testable (RDP, IPsec...)
  not-approved     classical outside CNSA, e.g. P-256, X25519, Ed25519, RSA-2048, AES-128, plaintext
  deprecated       weak or broken, e.g. TLS 1.0/1.1, SHA-1, DSA, 3DES, RC4, IKE groups 22-24"""

OUTPUT_NOTE = """Every scan command prints a findings table and, with -o FILE, writes JSON that
'pqc-audit report' (and 'assess') merge into the final inventory and plan."""

MAIN = """start here:
  pqc-audit assess                  # run every step from inventory/, then build the report

examples (one per command; 'pqc-audit <command> -h' has more):
  pqc-audit fleet-collect -f inventory/hosts.txt
                                    # SSH to each server, inventory its crypto config, pull results back
  pqc-audit tls-scan example.com -o tls.json
                                    # test one HTTPS site: TLS versions, ML-KEM groups, ciphers, cert
  pqc-audit ssh-scan host1 host2:2222 -o ssh.json
                                    # list the algorithms two SSH servers offer (no login)
  pqc-audit sweep 10.0.0.0/24 --nmap -p crypto -o sweep.json
                                    # find TLS/SSH/STARTTLS services on a subnet and scan each one
  sudo pqc-audit collect -o collect.json
                                    # on a server: inventory sshd, web, VPN, keys, certs, versions
  pqc-audit certs /etc/ssl/certs -o certs.json
                                    # grade certificate files: key type/size, signature, expiry
  pqc-audit detect capture.pcap ssl.log -o traffic.json
                                    # find weak crypto actually negotiated in captured traffic
  pqc-audit report results/20261204 --assets inventory/assets.csv --out-dir report
                                    # merge JSON results into inventory, product list and POA&M

""" + STATUS_LEGEND + """

options valid on every scan command:
  -o FILE   write JSON results (- for stdout)   --show STATUS  table threshold (default cnsa1)
  -q        no findings table                   -v (before the command)  debug logging"""

ASSESS_DESC = """Run the whole assessment from the inventory/ directory and build the report.

Steps, in order (each is skipped when its inventory file is missing or empty):
  1. fleet-collect  hosts.txt         on-host inventory over SSH         (guidance steps 1, 3, 4, 5)
  2. tls-scan       tls-targets.txt   TLS versions, groups, ciphers, cert (step 2)
  3. ssh-scan       ssh-targets.txt   SSH algorithms offered             (step 1)
  4. sweep          ranges.txt        discover + scan services on subnets (steps 1, 2)
  5. sweep import   nmap/*.xml        services from saved nmap runs      (steps 1, 2)
  6. detect         captures/*        weak crypto in captured traffic    (step 6)
  7. report         assets.csv        inventory, product list, POA&M
A failed step is reported and the remaining steps still run."""

ASSESS = """inventory/ files:
  hosts.txt         one SSH host per line (names from ~/.ssh/config work)
  tls-targets.txt   one TLS endpoint per line: host[:port] [sni=name] [starttls=smtp]
  ssh-targets.txt   one SSH endpoint per line: host[:port]
  ranges.txt        one subnet/range per line: 10.0.0.0/24, 10.0.1.5-40, 10.0.0.1-10.0.1.20
  nmap/*.xml        saved 'nmap -oX' runs, e.g. a root UDP scan for IPsec/WireGuard
  captures/         *.pcap, *.pcapng, Zeek ssl.log / ssh.log (gzip OK)
  assets.csv        host, aliases, owner, product, criticality, internet_facing,
                    long_term_data, widely_depended, notes (sets plan priority)

examples:
  pqc-audit assess
      # everything, with default settings
  pqc-audit assess --quick --no-collect
      # faster: curated TLS 1.2 cipher list, and don't SSH into servers
  pqc-audit assess -p crypto --nmap
      # also sweep ranges.txt on 42 common encrypted ports, using nmap to find open ones
  pqc-audit assess -p all --nmap --nmap-args="-T4 --max-rate 500"
      # sweep every TCP port in ranges.txt; nmap faster but capped at 500 packets/s
  pqc-audit assess --inventory ~/client-a/inventory --out ~/client-a/results
      # use another inventory folder and write results somewhere else
  sudo nmap -sU -p 500,4500,1194,51820,443 -oX inventory/nmap/udp.xml 10.0.0.0/24
      # (separate, needs root) find UDP VPN/QUIC services; the next assess imports them

output: results/<YYYYMMDD>/*.json and results/<YYYYMMDD>/report/
  summary.md           coverage, counts by status, top mitigation items, products with
                       no PQC-capable version, collection gaps
  inventory.csv        every finding: host, component, algorithm, status, owner, priority
  products.csv         software versions and whether they can do PQC (step 5)
  mitigation_plan.csv  POA&M rows (PQC-0001...) with action, priority and owner"""

FLEET_DESC = """Inventory crypto configuration on servers over SSH (guidance steps 1, 3, 4, 5).

Copies a single-file copy of this tool to each host, runs 'collect' there (with sudo
when possible), pulls the JSON back and deletes the temporary files. Nothing is
installed; each server needs only python3 >= 3.8 and openssl.

sudo per host: passwordless sudo -> full collection. sudo needs a password and you are
at a terminal -> you are prompted on that host. Otherwise -> unprivileged collection,
and the gaps are listed in the results."""

FLEET = """examples:
  pqc-audit fleet-collect web1 web2
      # collect from two hosts named as in ~/.ssh/config, into results/<YYYYMMDD>/
  pqc-audit fleet-collect -f inventory/hosts.txt
      # collect from every host listed in the file (blank lines and # comments ignored)
  pqc-audit fleet-collect -f inventory/hosts.txt -o results/rerun
      # same, into another results folder"""

TLS_DESC = """Test TLS endpoints from the outside (guidance step 2: move TLS to 1.3 + PQC).

For each endpoint it tries every protocol version, every key-exchange group the local
OpenSSL knows (incl. MLKEM1024, SecP384r1MLKEM1024, X25519MLKEM768), every TLS 1.3
suite and every TLS 1.2 cipher, DHE sizes, and grades the served certificate chain.
Run it from a machine with OpenSSL >= 3.5, or ML-KEM groups cannot be tested."""

TLS = """examples:
  pqc-audit tls-scan example.com
      # scan https://example.com on port 443
  pqc-audit tls-scan example.com:8443 api.example.com sni=api.example.com -o tls.json
      # a non-standard port, plus an explicit SNI name; save JSON for 'report'
  pqc-audit tls-scan 203.0.113.10 sni=portal.example.com
      # connect by IP but ask for a specific site's certificate
  pqc-audit tls-scan mail.example.com:25 starttls=smtp mail.example.com:993
      # SMTP via STARTTLS and IMAPS (also: imap, pop3, ftp, ldap, postgres, mysql, xmpp)
  pqc-audit tls-scan -f inventory/tls-targets.txt --quick
      # every endpoint in a file, testing a curated TLS 1.2 cipher list (much faster)
  pqc-audit tls-scan 10.0.0.0/24 --range-port 8443
      # every address in a subnet on port 8443 (see 'sweep' for many ports)"""

SSH_DESC = """Read the algorithms SSH servers offer, without logging in (guidance steps 1, 2).

Opens one connection per server, reads its key-exchange offer (KEXINIT) and grades
each key exchange, host key, cipher and MAC. Never authenticates."""

SSH = """examples:
  pqc-audit ssh-scan host1 host2:2222
      # two servers, the second on port 2222
  pqc-audit ssh-scan -f inventory/ssh-targets.txt -o ssh.json
      # every server listed in a file; save JSON for 'report'
  pqc-audit ssh-scan host1 --host-keys
      # also fetch host keys with ssh-keyscan to get RSA key sizes (3 extra connections)
  pqc-audit ssh-scan 10.0.0.0/24 --rate 5
      # every address in a subnet on port 22, at most 5 new connections per second"""

SWEEP_DESC = """Find TLS, SSH and STARTTLS services in subnets or IP ranges, then scan each one
(guidance steps 1 and 2).

Each open port gets one connection that identifies it:
  SSH         server sends "SSH-": its algorithms are read on that same connection
  TLS         a TLS hello gets a TLS answer: the full tls-scan runs
  STARTTLS    SMTP, IMAP, POP3, FTP, MySQL greeting offering STARTTLS, or LDAP (389),
              Postgres (5432), XMPP (5222/5269): tls-scan runs through STARTTLS
  plaintext   a mail/FTP/MySQL service with no STARTTLS: flagged not-approved
  untested    RDP, IPsec, OpenVPN, WireGuard, QUIC: listed for the inventory only
  other       anything else (e.g. plain HTTP): listed in the JSON, not scanned
Only sweep networks you own or are authorized to test."""

SWEEP = """examples:
  pqc-audit sweep 10.0.0.0/24
      # 254 addresses, ports 22 and 443
  pqc-audit sweep 10.0.0.0/24 10.0.1.5-40 -p 22,443,8443-8445 --exclude 10.0.0.1
      # two ranges, five ports, skipping the gateway
  pqc-audit sweep 10.0.0.0/24 -p crypto
      # 42 common encrypted ports (HTTPS variants, SSH, mail, LDAP, databases, VPN, RDP)
  pqc-audit sweep 10.0.0.0/24 --nmap -p crypto
      # same ports, but nmap finds the open ones first: much faster on large ranges
  pqc-audit sweep 10.0.0.0/24 --nmap -p all --nmap-args="-T4"
      # every TCP port (1-65535); only practical with --nmap
  pqc-audit sweep -f inventory/ranges.txt -o sweep.json
      # ranges listed in a file; save JSON for 'report'
  pqc-audit sweep --nmap-xml saved-scan.xml
      # skip discovery: use the open ports from an nmap run you already did
  sudo nmap -sU -p 500,4500,1194,51820,443 -oX udp.xml 10.0.0.0/24
  pqc-audit sweep --nmap-xml udp.xml
      # find UDP IPsec/OpenVPN/WireGuard/QUIC (nmap needs root), then add them to the inventory

notes:
  Findings are listed by IP: put IPs in the 'aliases' column of assets.csv to map owners.
  IP scans send no SNI, so they see each server's default certificate; list named sites
  in tls-targets.txt too. --rate only limits our own connections; slow nmap itself
  with --nmap-args="--max-rate N"."""

COLLECT_DESC = """Inventory crypto configuration on this machine (guidance steps 1, 3, 4, 5).
Run with sudo for full coverage; 'fleet-collect' runs it on remote servers for you.

What it reads (each part can be skipped with --skip):
  sshd          effective sshd config (sshd -T), host keys, users' authorized_keys
  webservers    nginx / Apache / HAProxy TLS protocols, ciphers, groups and cert files
  ipsec         strongSwan / Libreswan IKE and ESP proposals
  wireguard     WireGuard interfaces and whether peers use preshared keys
  keyrings      apt / rpm repository signing keys (software-update trust)
  certificates  system CA bundle (roots of trust), Let's Encrypt certs, default host certs
Always: OpenSSL, OpenSSH, nginx, Apache, HAProxy, strongSwan and OS versions (step 5)."""

COLLECT = """examples:
  sudo pqc-audit collect
      # inventory this machine and print the findings table
  sudo pqc-audit collect -q -o collect.json
      # no table; save JSON for 'report'
  sudo pqc-audit collect --skip keyrings --skip certificates
      # only sshd, web servers and VPN configuration
  sudo pqc-audit collect --root /mnt/image --hostname web1
      # inspect a mounted disk image, recording the findings as host web1"""

CERTS_DESC = """Grade certificate files (guidance step 4: certificates, PKI and code signing).

Reports each certificate's key type and size, signature algorithm and days to expiry,
and whether it is a CA. Accepts PEM (including chains and bundles) and DER. Directories
are searched recursively for .pem .crt .cer .der .cert files; private keys are skipped."""

CERTS = """examples:
  pqc-audit certs /etc/letsencrypt/live/example.com/fullchain.pem
      # one chain: leaf and intermediate
  pqc-audit certs /etc/ssl/certs ./exported-signing-certs -o certs.json
      # every certificate under two folders; save JSON for 'report'
  pqc-audit certs codesign.cer --hostname build-server
      # an exported code-signing certificate, recorded under host build-server"""

DETECT_DESC = """Find weak crypto actually negotiated on the network (guidance step 6: live detection).

Reads packet captures (pcap/pcapng) or Zeek ssl.log / ssh.log (plain or .gz) and reports
the TLS versions, ciphers, groups and certificates, and SSH algorithms, seen in real
handshakes, plus clients that offer no post-quantum group. TLS 1.3 encrypts the
certificate, so certificate findings from traffic only appear for TLS 1.2 and older."""

DETECT = """examples:
  sudo tcpdump -i any -s 0 -w web1.pcap 'tcp port 443 or tcp port 22' -G 3600 -W 1
      # capture an hour of TLS and SSH on a server (handshakes are what matters)
  pqc-audit detect web1.pcap
      # report weak or non-CNSA crypto seen in that capture
  pqc-audit detect /opt/zeek/logs/current/ssl.log /opt/zeek/logs/current/ssh.log -o traffic.json
      # Zeek logs instead of packets; save JSON for 'report'
  pqc-audit detect captures/*.pcap --all
      # also keep CNSA 2.0 observations, to show what is already compliant"""

REPORT_DESC = """Merge result JSON into the deliverables the guidance asks for (step 1 inventory,
product list and a prioritised mitigation plan).

Priority combines the status, what the algorithm is used for (key establishment first:
harvest-now-decrypt-later) and the assets.csv flags: criticality, internet_facing,
long_term_data, widely_depended."""

REPORT = """examples:
  pqc-audit report results/20261204
      # every *.json in that folder -> ./pqc-report/
  pqc-audit report results/20261204 --assets inventory/assets.csv --out-dir results/20261204/report
      # add owners and priorities from assets.csv; choose the output folder
  pqc-audit report tls.json ssh.json --fail-on deprecated
      # exit code 2 if anything deprecated is found (for CI or a cron check)

writes:
  summary.md           coverage, counts by status, top mitigation items, products with
                       no PQC-capable version, collection gaps
  inventory.csv        every finding with owner and priority
  products.csv         software versions and PQC capability
  mitigation_plan.csv  POA&M rows (PQC-0001...) with action, priority and owner"""
