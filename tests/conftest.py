import os
import shutil
import socket
import struct
import subprocess
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

HAVE_OPENSSL = shutil.which("openssl") is not None
needs_openssl = pytest.mark.skipif(not HAVE_OPENSSL, reason="openssl CLI not available")


def make_cert(tmp_path, name: str, newkey: str, digest: str = "-sha384", ca: bool = True) -> str:
    """Create a self-signed cert with `openssl req -newkey <newkey>`; returns PEM path."""
    cert = str(tmp_path / ("%s.pem" % name))
    key = str(tmp_path / ("%s.key" % name))
    cmd = ["openssl", "req", "-x509", "-newkey", newkey, "-keyout", key, "-out", cert,
           "-days", "30", "-nodes", "-subj", "/CN=%s" % name]
    if digest:
        cmd.append(digest)
    if newkey.startswith("ec"):
        cmd[4:5] = ["ec", "-pkeyopt", newkey.split(":", 1)[1]]
    subprocess.run(cmd, check=True, capture_output=True)
    return cert


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def tls_server(tmp_path_factory):
    """Local OpenSSL server: P-384 cert, groups SecP384r1MLKEM1024 + secp384r1 + x25519."""
    if not HAVE_OPENSSL:
        pytest.skip("openssl not available")
    tmp = tmp_path_factory.mktemp("tls")
    cert = make_cert(tmp, "localhost", "ec:ec_paramgen_curve:P-384")
    key = cert.replace(".pem", ".key")
    groups = subprocess.run(["openssl", "list", "-tls-groups"], capture_output=True, text=True).stdout
    wanted = [g for g in ("SecP384r1MLKEM1024", "secp384r1", "x25519") if g in groups]
    proc, port = _start_s_server(cert, key, wanted)
    yield {"port": port, "groups": wanted}
    proc.terminate()
    proc.wait(timeout=5)


def _start_s_server(cert, key, groups, attempts=5):
    """free_port() can race with other sockets; if s_server cannot bind it exits, so retry."""
    for _ in range(attempts):
        port = free_port()
        proc = subprocess.Popen(
            ["openssl", "s_server", "-accept", str(port), "-cert", cert, "-key", key,
             "-groups", ":".join(groups), "-quiet", "-no_tls1", "-no_tls1_1"],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            if proc.poll() is not None:      # bind failed: pick another port
                break
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                return proc, port
            except OSError:
                time.sleep(0.1)
        proc.kill()
        proc.wait(timeout=5)
    pytest.fail("could not start openssl s_server after %d attempts" % attempts)


# --- wire-format builders shared by tests -----------------------------------
def namelist(items) -> bytes:
    data = ",".join(items).encode()
    return struct.pack(">I", len(data)) + data


def kexinit_payload(kex, hostkey, ciphers, macs) -> bytes:
    lists = [kex, hostkey, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []]
    return bytes([20]) + b"\x11" * 16 + b"".join(namelist(item) for item in lists) + b"\x00" + b"\x00" * 4


def ssh_packet(payload: bytes) -> bytes:
    pad = 8 - ((len(payload) + 5) % 8)
    pad = pad + 8 if pad < 4 else pad
    return struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\x00" * pad
