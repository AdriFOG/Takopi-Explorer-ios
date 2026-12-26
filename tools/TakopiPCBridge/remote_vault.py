"""Single-use Takopi reader. No password, restore command, or client paths."""
from __future__ import annotations

import datetime
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import stat
import struct
import tempfile
import threading
import time

MAX_READ = 1024 * 1024 + 32
MAX_CATALOG = 16 * 1024 * 1024
PRIVATE = tuple(map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))


def private(host):
    ip = ipaddress.IPv4Address(host)
    return any(ip in network for network in PRIVATE)


def checked_stat(path):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("No se admiten enlaces ni puntos de reanálisis.")
    return info


def read_part(path, offset, size, expected=None):
    # Path built exclusively from the v1 allowlist. Recheck ancestors and
    # opened object on each read, including Windows junctions and hard links.
    def check():
        for parent in reversed(path.parents):
            if not stat.S_ISDIR(checked_stat(parent).st_mode):
                raise ValueError("Directorio inválido.")
        info = checked_stat(path)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("Archivo no regular o con enlaces.")
        return info

    before = check()
    if expected is None:
        if not 0 < before.st_size <= size:
            raise ValueError("Manifiesto vacío o demasiado grande.")
        size = expected = before.st_size
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as file:
        opened = os.fstat(file.fileno())
        if (not os.path.samestat(before, opened) or not os.path.samestat(check(), opened)
                or opened.st_nlink != 1 or opened.st_size != expected):
            raise ValueError("El respaldo ha cambiado.")
        file.seek(offset)
        data = file.read(size)
        if len(data) != size:
            raise EOFError
        return data


def identity(root):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.num_tickets = 0
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Takopi Remote")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().issuer_name(name).subject_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1))
            .not_valid_after(now + datetime.timedelta(hours=5)).sign(key, hashes.SHA256()))
    password = secrets.token_hex(32).encode()
    if Path(tempfile.gettempdir()).resolve().is_relative_to(root.resolve()):
        raise ValueError("Selecciona un respaldo independiente de la carpeta temporal.")
    with tempfile.TemporaryDirectory() as temp:
        pem = Path(temp) / "session.pem"
        pem.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                          serialization.PrivateFormat.PKCS8,
                                          serialization.BestAvailableEncryption(password))
                        + cert.public_bytes(serialization.Encoding.PEM))
        context.load_cert_chain(pem, password=password)
    return context, cert.fingerprint(hashes.SHA256()).hex()


def exact(conn, count):
    data = bytearray()
    while len(data) < count:
        block = conn.recv(count - len(data))
        if not block:
            raise EOFError
        data.extend(block)
    return bytes(data)


class RemoteSession:
    def __init__(self, root, host, validate_manifest):
        if not private(host):
            raise ValueError("Elige una interfaz IPv4 privada.")
        self.network = ipaddress.ip_network(host + "/24", strict=False)
        if not root.is_absolute() or ".." in root.parts or root.drive.startswith("\\\\"):
            raise ValueError("Elige una carpeta de disco local.")
        self.root = root
        raw = read_part(root / "manifest.json", 0, MAX_CATALOG)
        manifest = json.loads(raw)
        validate_manifest(manifest)
        self.records = manifest["files"]
        if len({item["path"].casefold() for item in self.records}) != len(self.records):
            raise ValueError("Rutas duplicadas en Windows.")
        # Send only known fields and never serve previous versions or thumbnails.
        self.catalog = json.dumps({
            "format": manifest["format"], "version": 1,
            "files": [{k: r[k] for k in ("path", "size", "sha256")} for r in self.records]
        }, separators=(",", ":")).encode()
        if len(self.catalog) > MAX_CATALOG:
            raise ValueError("Manifiesto demasiado grande.")
        self.context, pin = identity(root)
        self.token = secrets.token_bytes(32)
        self.lock = threading.Lock()
        self.closed = False
        self.client = None
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
            if os.name == "nt":
                self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            self.listener.bind((host, 0))
            self.listener.listen(1)
            port = self.listener.getsockname()[1]
            self.qr = f"TKRV1:{host}:{port}:{pin}:{self.token.hex()}"
            self.deadline = time.monotonic() + 120
        except Exception:
            self.listener.close()
            raise

    def close(self):
        with self.lock:
            self.closed = True
            self.listener.close()
            if self.client:
                try:
                    self.client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                self.client.close()
            self.qr = ""
            self.token = b""

    def read(self, index, offset, size):
        if not (0 <= index < len(self.records) and 0 < size <= MAX_READ):
            raise ValueError("Rango inválido.")
        record = self.records[index]
        path = record["path"]
        if path not in ("vault.json", "index.ssv") and not path.startswith("blobs/"):
            raise ValueError("Archivo no autorizado.")
        if offset < 0 or offset + size > record["size"]:
            raise ValueError("Fuera de rango.")
        return read_part(self.root / path, offset, size, record["size"])

    def run(self, notify):
        try:
            self.listener.settimeout(0.5)
            while not self.closed and time.monotonic() < self.deadline:
                try:
                    raw, (peer, _) = self.listener.accept()
                    break
                except socket.timeout:
                    continue
            else:
                return "Sesión cancelada o QR caducado."
            self.listener.close()
            notify(("paired",))
            with raw:
                if ipaddress.ip_address(peer) not in self.network or not private(peer):
                    raise ValueError("Red distinta.")
                with self.context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False) as conn:
                    with self.lock:
                        if self.closed:
                            return "Sesión cancelada."
                        self.client = conn
                    conn.settimeout(8)
                    conn.do_handshake()
                    if (not hmac.compare_digest(exact(conn, 32), self.token)
                            or time.monotonic() >= self.deadline):
                        raise ValueError("QR inválido.")
                    self.qr = ""
                    self.token = b""
                    notify("iPhone conectado · solo lectura · 5 minutos de inactividad.")
                    conn.sendall(struct.pack(">I", len(self.catalog)) + self.catalog)
                    end = time.monotonic() + 4 * 3600
                    while time.monotonic() < end:
                        conn.settimeout(300)
                        first = exact(conn, 1)
                        conn.settimeout(15)
                        request = struct.unpack(">IQI", first + exact(conn, 15))
                        conn.sendall(self.read(*request))
                    return "Sesión finalizada."
        finally:
            self.close()
