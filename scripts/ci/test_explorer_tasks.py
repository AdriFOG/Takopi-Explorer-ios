"""Source contracts plus synthetic fixtures. No app, device or user data required."""
from pathlib import Path
from tempfile import TemporaryDirectory
import ctypes as c
import ctypes.util
import struct
import zipfile
import zlib

root = Path(__file__).resolve().parents[2]
def swift(name):
    return (root / "SolidSecViewer" / ("Explorer" + name + ".swift")).read_text()

def header(kind, flags, fields):
    data = struct.pack("<BHH", kind, flags, 7 + len(fields)) + fields
    return struct.pack("<H", zlib.crc32(data) & 0xffff) + data

def rar(members):
    """Minimal stored RAR4 archives for the native tests, using synthetic bytes."""
    out = b"Rar!\x1a\x07\x00" + header(0x73, 0, bytes(6))
    for name, payload, mode in members:
        fields = struct.pack("<IIBIIBBHI", len(payload), len(payload), 3,
                             zlib.crc32(payload), 0x50210000, 20, 0x30, len(name), mode)
        out += header(0x74, 0x8000, fields + name) + payload
    return out + header(0x7b, 0x4000, b"")

def rar5():
    """Single-byte vint fields for a small unencrypted RAR5 fixture."""
    def block(fields):
        header = bytes([len(fields)]) + fields
        return struct.pack("<I", zlib.crc32(header)) + header
    name, data = b"demo.txt", b"takopi"
    fields = bytes([2, 2, len(data), 4, len(data), 32]) + struct.pack("<I", zlib.crc32(data))
    fields += bytes([0, 0, len(name)]) + name
    return (b"Rar!\x1a\x07\x01\x00" + block(bytes([1, 0, 0])) +
            block(fields) + data + block(bytes([5, 4, 0])))

def read_fixture(path):
    """Independent libarchive reader for fixture verification, never writes entries."""
    lib = c.CDLL(ctypes.util.find_library("archive"))
    def api(name, result, *args):
        fn = getattr(lib, "archive_" + name)
        fn.restype, fn.argtypes = result, args
        return fn
    ptr = c.c_void_p
    handle = api("read_new", ptr)()
    try:
        api("read_support_format_all", c.c_int, ptr)(handle)
        assert api("read_open_filename", c.c_int, ptr, c.c_char_p, c.c_size_t)(
            handle, bytes(path), 65536) == 0
        entry = ptr()
        result = []
        while True:
            status = api("read_next_header", c.c_int, ptr, c.POINTER(ptr))(handle, c.byref(entry))
            if status == 1:
                return result
            assert status == 0
            name = api("entry_pathname", c.c_char_p, ptr)(entry)
            buf = c.create_string_buffer(65536)
            size = crc = 0
            while True:
                count = api("read_data", c.c_ssize_t, ptr, ptr, c.c_size_t)(handle, buf, len(buf))
                assert count >= 0
                if not count:
                    break
                size += count
                crc = zlib.crc32(buf.raw[:count], crc)
            result.append((name, size, crc))
    finally:
        api("read_free", c.c_int, ptr)(handle)

def fixtures(tmp):
    file = 0o100644
    valid = [(b"demo/uno.txt", b"takopi", file), (b"dos.txt", b"dos", file)]
    variants = {
        "simple": rar(valid),
        "five": rar5(),
        "escape": rar([(b"../out", b"x", file)]),
        "link": rar([(b"alias", b"uno.txt", 0o120777)]),
        "duplicate": rar([(b"a", b"1", file), (b"A", b"2", file)]),
        "broken": rar(valid)[:24],
    }
    for name, payload in variants.items():
        (tmp / (name + ".rar")).write_bytes(payload)
    if ctypes.util.find_library("archive"):
        assert read_fixture(tmp / "simple.rar") == [(n, len(d), zlib.crc32(d)) for n, d, _ in valid]
        assert read_fixture(tmp / "five.rar") == [(b"demo.txt", 6, zlib.crc32(b"takopi"))]
        print("Synthetic RAR4 and RAR5 contents verified with libarchive")
    with zipfile.ZipFile(tmp / "large.zip", "w", zipfile.ZIP_DEFLATED) as z:
        with z.open("a/b.bin", "w") as stream:
            for _ in range(64):
                stream.write(bytes(1024 * 1024))
    with zipfile.ZipFile(tmp / "large.zip") as z:
        assert z.testzip() is None
        assert z.getinfo("a/b.bin").file_size == 64 * 1024 * 1024
        for cancel in [True, False]:
            stage, final = tmp / "stage", tmp / "published"
            try:
                with z.open("a/b.bin") as stream, stage.open("xb") as dest:
                    while chunk := stream.read(256 * 1024):
                        dest.write(chunk)
                        if cancel and dest.tell() >= 1024 * 1024:
                            break
                if not cancel:
                    stage.rename(final)
            finally:
                stage.unlink(missing_ok=True)
            assert not stage.exists() and final.exists() != cancel
    assert final.stat().st_size == 64 * 1024 * 1024
    print("Synthetic 64 MiB ZIP and staged cancellation model OK")
    return variants

def provider_model(tmp):
    """File-system model only. NSFileCoordinator is exercised by the Xcode tests."""
    for denied in [False, True]:
        folder = tmp / ("mock-provider" if denied else "local")
        folder.mkdir()
        index = folder / "index"
        moved = []
        for n in ("a", "b"):
            source = folder / n
            source.write_text("original")
            index.write_text("".join(moved + [n]))
            try:
                if denied and n == "b":
                    raise PermissionError()
                source.rename(folder / ("trash-" + n))
            except PermissionError:
                index.write_text("".join(moved))
                break
            moved.append(n)
        assert index.read_text() == ("a" if denied else "ab")
        assert (folder / "b").exists() == denied
        (folder / "a").write_text("new")
        (folder / "trash-a").rename(folder / "a (1)")
        assert (folder / "a").read_text() == "new" and (folder / "a (1)").read_text() == "original"
    print("Local and simulated provider partial failure and restore collision models OK")

def contracts():
    q, a, t, v, p = map(swift, ["OperationQueue", "ArchiveManager", "TrashManager", "View", "PackageBrowser"])
    assert "by: 0.2" in q and "min(99" in q and "finished > 40" in q
    assert "if state == .completed { return 100 }" in q and "return nil" in q
    assert "ExplorerTaskCircle" in v and "accessibilityReduceMotion" in v
    assert a.index("SevenZipContainer.open") < a.index("meter.plan(expectedExpandedBytes")
    assert "try archive.entries()" in a and "header.RedirType == 0" in a
    assert "archive.isVolume" in a and "written == expected" in a and "crc == entry.checksum" in a
    assert a.index("try meter.check(commit: true)") < a.index("fm.moveItem(at: ready")
    assert "rarIndex" in p and "SecureField" in p and "Extraer todo al otro panel" in p
    assert "writingItemAt: source, options: .forMoving" in t and "writingItemAt: parent" in t
    assert t.index("try await persist(next") < t.index("try await Self.relocate")
    assert "try await persist(committed" in t and "uniqueDestination" in t
    assert "Retirar acceso" in v and "trash.moveToTrash" in v
    print("Swift integration contracts OK")

if __name__ == "__main__":
    contracts()
    with TemporaryDirectory() as name:
        fixtures(Path(name))
        provider_model(Path(name))
