#!/usr/bin/env python3
"""Static wiring checks. Native crypto/seek vectors are in the Swift selftest."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
client = (ROOT/'SolidSecViewer/TakopiRemoteVault.swift').read_text()
crypto = (ROOT/'SolidSecViewer/PrivateVaultCrypto.swift').read_text()
player = (ROOT/'SolidSecViewer/PrivateVaultVideoPlayer.swift').read_text()
assert 'if entry.isSecCollectionFolder { closeSec(); secPending = entry; return }' in client
assert 'SecureField("Contraseña original .sec", text: $secPassword)' in client
assert 'String(data: decoded, encoding: .utf8) == ".key"' in client
assert 'SecCollectionCrypto.deriveKey(password: password, salt: salt)' in client
assert 'try collection.preview(item, contents: contents)' in client
assert 'offset + Int64(SecCollectionCrypto.headerSize)' in client
assert 'streamOffset: offset' in client
assert 'verifiedRemoteFrameHashes' in crypto and 'Data(hasher.finalize()) == digest' in crypto
assert 'func unlockSec(_ password: String)' in client and 'secPassword = ""' in client
assert 'closePreview()\n        closeSec()' in client
assert 'protocol PrivateVaultVideoRangeReader: AnyObject, Sendable' in player
# Only the transport layer emits requests; no write, export, or local file APIs in the remote .sec code.
sec = client[client.index('func unlockSec(_ folder:'):client.index('@MainActor\nprivate final class RemoteBrowser')]
assert all(x not in sec for x in ('FileManager', 'write(to:', 'sendFrame(', 'keychain', 'UserDefaults'))
print('REMOTE SEC WIRING: OK')
