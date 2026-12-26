"""Synthetic v1 fixtures and an independent client. Never open a user's backup."""
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import runpy
import socket
import ssl
import struct
import tempfile
import threading
import tracemalloc
import unittest
from unittest.mock import patch, MagicMock
import uuid

import remote_vault as remote
from takopi_pc_bridge import validate_manifest

CHUNK = 1 << 20
PASSWORD = "solo-fixture"
HOST = "127.0.0.1"
HAS_CRYPTO = importlib.util.find_spec("cryptography") is not None


def b64(data):
    return base64.b64encode(data).decode()


def derive(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310001, dklen=32)


def fixture(root, legacy=False, video=None):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt = os.urandom(16)
    cipher = AESGCM(derive(PASSWORD, salt))

    def seal(data):
        nonce = os.urandom(12)
        return nonce + cipher.encrypt(nonce, data, None)

    config = json.dumps(dict(version=1, salt=b64(salt),
                             verifier=b64(seal(b"SolidSecPrivateVault-v1")))).encode()
    folder = str(uuid.uuid4()).upper()
    entries = [dict(id=folder, name="Prueba", kind="folder", originalSize=0, createdAt=0)]
    files = {}
    samples = {"nota.txt": b"Takopi Remote Vault",
               "rangos.bin": b"A" * CHUNK + b"B" * CHUNK + b"fin"}
    if video:
        samples["prueba.mp4"] = video.read_bytes()
        from PIL import Image
        import io
        photo = io.BytesIO()
        Image.new("RGB", (160, 80), "purple").save(photo, "PNG")
        samples["foto.png"] = photo.getvalue()
    for name, plain in samples.items():
        identifier = str(uuid.uuid4()).upper()
        blob = identifier + ".ssvb"
        frames = [seal(plain[i:i + CHUNK]) for i in range(0, len(plain), CHUNK)]
        files["blobs/" + blob] = b"SSVB0001" + struct.pack(">I", CHUNK) + b"".join(
            struct.pack(">I", len(f)) + f for f in frames)
        entry = dict(id=identifier, parentID=folder, name=name, kind="file", blobName=blob,
                     originalSize=len(plain), createdAt=0, contentSHA256=b64(hashlib.sha256(plain).digest()))
        if not legacy:
            entry["blobChunkSHA256"] = [b64(hashlib.sha256(f).digest()) for f in frames]
        entries.append(entry)
    index = seal(json.dumps(entries).encode())
    files.update({"vault.json": config, "vault.backup.json": config,
                  "index.ssv": index, "index.previous.ssv": index})
    records = []
    (root / "blobs").mkdir()
    for path, data in files.items():
        (root / path).write_bytes(data)
        records.append(dict(path=path, size=len(data), sha256=hashlib.sha256(data).hexdigest()))
    (root / "manifest.json").write_text(json.dumps(
        dict(format="takopi-encrypted-vault", version=1, files=records)), encoding="utf-8")
    return files


def snapshot(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).digest()
            for p in root.rglob("*") if p.is_file()}


class Client:
    def __init__(self, qr, pin=None, token=None):
        version, host, port, expected, secret = qr.split(":")
        if version != "TKRV1":
            raise ValueError
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # Verify exact QR DER digest below, before any token.
        self.sock = context.wrap_socket(socket.create_connection((host, int(port)), timeout=3))
        try:
            if hashlib.sha256(self.sock.getpeercert(True)).hexdigest() != (pin or expected):
                raise ValueError("pin")
            self.sock.sendall(bytes.fromhex(token or secret))
            size, = struct.unpack(">I", remote.exact(self.sock, 4))
            self.records = json.loads(remote.exact(self.sock, size))["files"]
        except Exception:
            self.sock.close()
            raise

    def read(self, index, start, count):
        self.sock.sendall(struct.pack(">IQI", index, start, count))
        return remote.exact(self.sock, count)

    def open_index(self, password):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        config = json.loads(self.read(2, 0, self.records[2]["size"]))
        cipher = AESGCM(derive(password, base64.b64decode(config["salt"])))
        self.open = lambda data: cipher.decrypt(data[:12], data[12:], None)
        if self.open(base64.b64decode(config["verifier"])) != b"SolidSecPrivateVault-v1":
            raise ValueError
        return json.loads(self.open(self.read(4, 0, self.records[4]["size"])))[2]

    def frame(self, entry, index):
        length = min(CHUNK, entry["originalSize"] - index * CHUNK)
        block = self.read(1, 12 + index * (CHUNK + 32), length + 32)
        if struct.unpack(">I", block[:4])[0] != length + 28:
            raise ValueError
        if "blobChunkSHA256" in entry:
            if b64(hashlib.sha256(block[4:]).digest()) != entry["blobChunkSHA256"][index]:
                raise ValueError("frame")
        return self.open(block[4:])

    def legacy(self, entry):
        result = b"".join(self.frame(entry, i) for i in range(3))
        if b64(hashlib.sha256(result).digest()) != entry["contentSHA256"]:
            raise ValueError("legacy")
        return result


class Policy(unittest.TestCase):
    def test_lan(self):
        for addr in ["127.0.0.1", "0.0.0.0", "169.254.1.1", "8.8.8.8", "172.32.1.1"]:
            self.assertFalse(remote.private(addr))
        for addr in ["192.168.1.1", "172.31.1.1", "10.0.0.1"]:
            self.assertTrue(remote.private(addr))


@unittest.skipUnless(HAS_CRYPTO, "Install cryptography for TLS tests")
class Sessions(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.files = fixture(self.root)
        # Test loopback only. Production validation is tested above.
        mocked = patch.object(remote, "private", side_effect=lambda host: host == HOST)
        mocked.start()
        self.addCleanup(mocked.stop)

    def start(self):
        session = remote.RemoteSession(self.root, HOST, validate_manifest)
        qr = session.qr
        errors = []

        def run():
            try:
                session.run(lambda _: None)
            except (EOFError, ValueError, OSError) as error:
                errors.append(error)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(session.close)
        return session, qr, thread, errors

    def client(self):
        session, qr, thread, _ = self.start()
        client = Client(qr)
        self.addCleanup(client.sock.close)
        return session, client, thread

    def test_seek_password_disconnect_immutable(self):
        from cryptography.exceptions import InvalidTag
        before = snapshot(self.root)
        session, client, thread = self.client()
        with self.assertRaises(InvalidTag):
            client.open_index("incorrecta")
        entry = client.open_index(PASSWORD)
        for i, expected in [(2, b"fin"), (0, b"A" * CHUNK), (1, b"B" * CHUNK), (2, b"fin")]:
            self.assertEqual(client.frame(entry, i), expected)
        client.sock.close()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertEqual(snapshot(self.root), before)
        self.assertTrue(session.closed)

    def test_pin_token_replay(self):
        for args in [dict(pin="00" * 32), dict(token="00" * 32)]:
            session, qr, thread, errors = self.start()
            with self.assertRaises((EOFError, OSError, ValueError)):
                Client(qr, **args)
            thread.join(2)
            self.assertTrue(errors)
            self.assertTrue(session.closed)
            with self.assertRaises(OSError):
                Client(qr)
        session, qr, thread, _ = self.start()
        client = Client(qr)
        with self.assertRaises(OSError):
            Client(qr)
        session.close()
        thread.join(2)
        self.assertFalse(thread.is_alive())
        with self.assertRaises((EOFError, OSError)):
            client.read(0, 0, 12)
        client.sock.close()

    def test_bad_requests(self):
        for request in [(0, 0, 0), (0, 0, remote.MAX_READ + 1), (1, 2**64 - 1, 1),
                        (3, 0, 1), (5, 0, 1), (9999999, 0, 1)]:
            _, client, thread = self.client()
            with self.assertRaises((EOFError, OSError)):
                client.sock.sendall(struct.pack(">IQI", *request))
                remote.exact(client.sock, 1)
            thread.join(2)
            self.assertFalse(thread.is_alive())

    @unittest.skipIf(os.name == "nt", "Avoid allocating 12 GiB on non-sparse Windows volumes")
    def test_large_sparse_range(self):
        path = self.root / list(self.files)[1]
        total = 12 * 1024**3
        with path.open("r+b") as f:
            f.seek(total - 3)
            f.write(b"end")
        manifest = self.root / "manifest.json"
        info = json.loads(manifest.read_bytes())
        info["files"][1]["size"] = total  # Transport test only, no whole-file digest.
        manifest.write_text(json.dumps(info))
        _, client, _ = self.client()
        tracemalloc.start()
        try:
            self.assertEqual(client.read(1, total - 3, 3), b"end")
            self.assertEqual(len(client.read(1, 0, remote.MAX_READ)), remote.MAX_READ)
            peak = tracemalloc.get_traced_memory()[1]
            self.assertLess(peak, 10 * CHUNK)
            print("Peak Python bytes, client + server:", peak)
        finally:
            tracemalloc.stop()

    def test_corrupt_and_legacy(self):
        for legacy in (False, True):
            if legacy:
                self.root = self.root / "legacy"
                self.root.mkdir()
                self.files = fixture(self.root, True)
            before = snapshot(self.root)
            _, client, _ = self.client()
            entry = client.open_index(PASSWORD)
            if legacy:
                self.assertEqual(client.legacy(entry)[-3:], b"fin")
            self.assertEqual(before, snapshot(self.root))
            path = self.root / list(self.files)[1]
            data = path.read_bytes()
            n = CHUNK + 32
            path.write_bytes(data[:12] + data[12+n:12+2*n] + data[12:12+n] + data[12+2*n:])
            with self.assertRaisesRegex(ValueError, "legacy" if legacy else "frame"):
                client.legacy(entry) if legacy else client.frame(entry, 0)
            client.sock.close()

    def test_invalid_index(self):
        from cryptography.exceptions import InvalidTag
        _, client, _ = self.client()
        path = self.root / "index.ssv"
        data = path.read_bytes()
        path.write_bytes(bytes([data[0] ^ 1]) + data[1:])
        with self.assertRaises(InvalidTag):
            client.open_index(PASSWORD)

    def test_expired(self):
        session = remote.RemoteSession(self.root, HOST, validate_manifest)
        session.deadline = 0
        self.assertIn("caducado", session.run(lambda _: None))
        self.assertTrue(session.closed)

    @unittest.skipUnless(importlib.util.find_spec("qrcode") and importlib.util.find_spec("zxingcpp"),
                         "Install qrcode[pil] and zxing-cpp for headless entry test")
    def test_windows_entry(self):
        # Launch the actual __main__, invoke its button callbacks, render
        # the real QR in RAM, decode the pixels, then use the TLS listener.
        import tkinter as tk
        import zxingcpp
        from tkinter import filedialog, messagebox, ttk, scrolledtext
        from PIL import ImageTk
        app = MagicMock()
        buttons = {}
        images = []
        before = snapshot(self.root)

        def button(*args, **kwargs):
            buttons[kwargs["text"]] = kwargs["command"]
            return MagicMock()

        def loop():
            start = next(fn for text, fn in buttons.items() if "abrir en iPhone" in text)
            start()
            self.assertFalse(images)
            start()
            self.assertTrue(images)
            qr = zxingcpp.read_barcode(images[0]).text
            self.assertNotIn(PASSWORD, qr)
            client = Client(qr)
            try:
                self.assertEqual(client.open_index(PASSWORD)["name"], "rangos.bin")
                buttons["Cerrar Remote Vault"]()
                with self.assertRaises((EOFError, OSError)):
                    client.read(0, 0, 12)
            finally:
                client.sock.close()

        app.mainloop.side_effect = loop
        original_socket = socket.socket

        def local_socket(family=socket.AF_INET, kind=socket.SOCK_STREAM, *args, **kwargs):
            if kind == socket.SOCK_DGRAM:
                probe = MagicMock()
                probe.__enter__.return_value.getsockname.return_value = (HOST, 0)
                return probe
            return original_socket(family, kind, *args, **kwargs)

        with (patch.object(tk, "Tk", return_value=app), patch.object(tk, "StringVar"),
              patch.object(ttk, "Frame"), patch.object(ttk, "Label"),
              patch.object(scrolledtext, "ScrolledText"), patch.object(ttk, "Button", side_effect=button),
              patch.object(filedialog, "askdirectory", return_value=str(self.root)),
              patch.object(messagebox, "askyesno", side_effect=[False, True]),
              patch.object(messagebox, "showerror", side_effect=AssertionError),
              patch.object(ImageTk, "PhotoImage", side_effect=lambda image, **kw: images.append(image)),
              patch.object(socket, "socket", side_effect=local_socket)):
            runpy.run_path(str(Path(__file__).with_name("takopi_pc_bridge.py")), run_name="__main__")
        self.assertEqual(before, snapshot(self.root))

    def test_path_policy(self):
        manifest = self.root / "manifest.json"
        info = json.loads(manifest.read_bytes())
        for path in ["../vault.json", "blobs/../../index.ssv", "C:\\vault.json", "blobs/name:stream"]:
            info["files"][0]["path"] = path
            manifest.write_text(json.dumps(info))
            with self.assertRaises(Exception):
                remote.RemoteSession(self.root, HOST, validate_manifest)

    def test_links(self):
        session, _, _ = self.client()
        path = self.root / list(self.files)[0]
        path.unlink()
        try:
            path.symlink_to(self.root / "vault.json")
        except OSError:
            self.skipTest("Requires symlink permission")
        with self.assertRaises(ValueError):
            session.read(0, 0, 1)
        path.unlink()
        os.link(self.root / "vault.json", path)
        with self.assertRaises(ValueError):
            session.read(0, 0, 1)
        (self.root / "blobs").rename(self.root / "other")
        (self.root / "blobs").symlink_to(self.root / "other", target_is_directory=True)
        with self.assertRaises(ValueError):
            session.read(1, 0, 1)


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--demo"]:
        import subprocess
        # Always create a new directory. No input paths, no overwritten files.
        base = Path(tempfile.mkdtemp(prefix="Takopi-demo-", dir=Path.cwd()))
        with tempfile.TemporaryDirectory() as temp:
            movie = Path(temp) / "pattern.mp4"
            subprocess.run(["ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i",
                            "testsrc2=size=960x540:rate=24", "-t", "24", "-c:v", "libx264",
                            "-pix_fmt", "yuv420p", "-movflags", "+faststart", str(movie)], check=True)
            for name in ("v1", "legacy"):
                root = base / name
                root.mkdir()
                fixture(root, legacy=name == "legacy", video=movie)
        print(base)
    else:
        unittest.main()
