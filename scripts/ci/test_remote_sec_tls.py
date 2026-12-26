"""Synthetic nested .sec client against the stock 0.12.22 TLS reader. No user files."""
import base64
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools" / "TakopiPCBridge"))
import test_remote as bridge

CHUNK = bridge.CHUNK
SEC_PASSWORD = b"synthetic-inner-only"
PLAIN = b"A" * CHUNK + b"B" * CHUNK + b"final"


def derive(password, header):
    return hashlib.pbkdf2_hmac("sha256", password, header[:16], 100001, dklen=32)


def ctr(data, key, header, offset=0):
    counter = int.from_bytes(header[16:32], "big") + offset // 16
    stream = Cipher(algorithms.AES(key), modes.CTR(counter.to_bytes(16, "big"))).encryptor()
    skip = offset % 16
    return stream.update(bytes(skip) + data)[skip:] + stream.finalize()


def synthetic(root, legacy, movie=None):
    files = bridge.fixture(root, legacy)
    salt = base64.b64decode(json.loads(files["vault.json"])["salt"])
    cipher = AESGCM(bridge.derive(bridge.PASSWORD, salt))

    def seal(data):
        nonce = os.urandom(12)
        return nonce + cipher.encrypt(nonce, data, None)

    index = files["index.ssv"]
    entries = json.loads(cipher.decrypt(index[:12], index[12:], None))
    entries[0]["name"] = "Prueba.sec"
    header = os.urandom(32) + bytes(4)
    key = derive(SEC_PASSWORD, header)
    members = [(entries[1], b".key", header),
               (entries[2], b"private.mp4", header + ctr(movie or PLAIN, key, header))]
    if movie:
        import io
        import uuid
        from PIL import Image
        photo = io.BytesIO()
        Image.new("RGB", (300, 150), "purple").save(photo, "PNG")
        folder = str(uuid.uuid4()).upper()
        entries.append(dict(id=folder, parentID=entries[0]["id"], kind="folder",
                            name=base64.urlsafe_b64encode(ctr(b"Fotos", key, header)).decode().rstrip("="),
                            originalSize=0, createdAt=0))
        for name, body in [(b"muestra.png", photo.getvalue()), (b"nota.txt", b"Takopi SEC")]:
            file_id = str(uuid.uuid4()).upper()
            new = dict(id=file_id, parentID=folder, kind="file", blobName=file_id + ".ssvb", createdAt=0)
            entries.append(new)
            members.append((new, name, header + ctr(body, key, header)))
    for entry, name, raw in members:
        entry["name"] = base64.urlsafe_b64encode(ctr(name, key, header)).decode().rstrip("=")
        entry["originalSize"] = len(raw)
        entry["contentSHA256"] = bridge.b64(hashlib.sha256(raw).digest())
        frames = [seal(raw[i:i + CHUNK]) for i in range(0, len(raw), CHUNK)]
        if not legacy:
            entry["blobChunkSHA256"] = [bridge.b64(hashlib.sha256(f).digest()) for f in frames]
        files["blobs/" + entry["blobName"]] = b"SSVB0001" + struct.pack(">I", CHUNK) + b"".join(
            struct.pack(">I", len(frame)) + frame for frame in frames)
    files["index.ssv"] = files["index.previous.ssv"] = seal(json.dumps(entries).encode())
    manifest = json.loads((root / "manifest.json").read_bytes())
    manifest["files"] = [{"path": path} for path in files]
    for item in manifest["files"]:
        data = files[item["path"]]
        item.update(size=len(data), sha256=hashlib.sha256(data).hexdigest())
        (root / item["path"]).write_bytes(data)
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf8")


class NestedTLS(unittest.TestCase):
    def test_v1(self):
        self.roundtrip(False)

    def test_legacy(self):
        self.roundtrip(True)

    def roundtrip(self, legacy):
        with tempfile.TemporaryDirectory() as directory, patch.object(
                bridge.remote, "private", side_effect=lambda host: host == bridge.HOST):
            root = Path(directory).resolve()
            synthetic(root, legacy)
            before = bridge.snapshot(root)
            notices = []
            session = bridge.remote.RemoteSession(root, bridge.HOST, bridge.validate_manifest)
            qr = session.qr

            def run():
                try:
                    session.run(notices.append)
                except (EOFError, OSError):
                    pass

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            try:
                client = bridge.Client(qr)
                try:
                    entry = client.open_index(bridge.PASSWORD)
                    marker = json.loads(client.open(client.read(4, 0, client.records[4]["size"])))[1]
                    block = client.read(0, 12, 68)[4:]
                    header = client.open(block)
                    self.assertEqual(bridge.b64(hashlib.sha256(header).digest()), marker["contentSHA256"])
                    encoded = base64.urlsafe_b64decode(marker["name"] + "==")
                    self.assertNotEqual(ctr(encoded, derive(b"wrong", header), header), b".key")
                    key = derive(SEC_PASSWORD, header)
                    self.assertEqual(ctr(encoded, key, header), b".key")
                    if legacy:
                        # No clear .sec bytes before the whole outer digest matches.
                        scan = [client.frame(entry, i) for i in range(3)]
                        hashes = []
                        for i, outer in enumerate(scan):
                            frame = client.read(1, 16 + i * (CHUNK + 32), len(outer) + 28)
                            self.assertEqual(client.open(frame), outer)
                            hashes.append(bridge.b64(hashlib.sha256(frame).digest()))
                        self.assertEqual(bridge.b64(hashlib.sha256(b"".join(scan)).digest()),
                                         entry["contentSHA256"])
                        with self.assertRaisesRegex(ValueError, "legacy"):
                            client.legacy(dict(entry, contentSHA256="invalid"))
                        entry["blobChunkSHA256"] = hashes
                    else:
                        with self.assertRaisesRegex(ValueError, "frame"):
                            client.frame(dict(entry, blobChunkSHA256=["invalid"]), 0)
                    for start in [len(PLAIN) - 277, CHUNK - 36 - 31, 1, 0]:
                        pos = start + 36
                        index = pos // CHUNK
                        frames = client.frame(entry, index)
                        if pos % CHUNK + 277 > CHUNK:
                            frames += client.frame(entry, index + 1)
                        part = frames[pos % CHUNK:pos % CHUNK + 277]
                        self.assertEqual(ctr(part, key, header, start), PLAIN[start:start + 277])
                finally:
                    client.sock.close()
            finally:
                session.close()
                thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertEqual(before, bridge.snapshot(root))
            for secret in (bridge.PASSWORD, SEC_PASSWORD.decode(), "private.mp4", qr):
                self.assertNotIn(secret, str(notices))


if __name__ == "__main__":
    if sys.argv[1:] == ["--demo"]:
        import subprocess
        movie = subprocess.check_output([
            "ffmpeg", "-loglevel", "error", "-f", "lavfi", "-i", "testsrc2=size=960x540:rate=24",
            "-t", "24", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-movflags",
            "frag_keyframe+empty_moov", "-f", "mp4", "pipe:1"])
        base = Path(tempfile.mkdtemp(prefix="Takopi-sec-demo-", dir=Path.cwd()))
        for name in ("v1", "legacy"):
            root = base / name
            root.mkdir()
            synthetic(root, name == "legacy", movie)
        print(base)
    else:
        unittest.main()
