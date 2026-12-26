#!/usr/bin/env python3
"""Static wiring checks. Native crypto/seek vectors are in the Swift selftest."""
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
client = (ROOT/'SolidSecViewer/TakopiRemoteVault.swift').read_text()
core = (ROOT/'SolidSecViewer/RemoteSec.swift').read_text()
native = (ROOT/'scripts/SelfTest/PrivateVaultSelfTestMain.swift').read_text()
crypto = (ROOT/'SolidSecViewer/PrivateVaultCrypto.swift').read_text()
player = (ROOT/'SolidSecViewer/PrivateVaultVideoPlayer.swift').read_text()
assert 'if entry.isSecCollectionFolder { closeSec(); secPending = entry; return }' in client
assert 'SecureField("Contraseña original .sec", text: $secPassword)' in client
assert 'decoded == Data(".key".utf8)' in core
assert 'member.nestedFolder == nil' in core and 'if let nested = item.nestedFolder' in client
assert 'closeSec()\n            secPending = nested' in client
assert 'RemoteSecCollection.open(' in client and 'RemoteSecCollection.open(' in native
assert 'RemoteSecVideoReader(outer:' in native and 'RemoteSecVideoReader(outer:' in client
assert 'SecCollectionCrypto.deriveKey(password: password, salt: salt)' in core
assert 'try collection.preview(item, contents: contents)' in client
assert 'offset + Int64(SecCollectionCrypto.headerSize)' in core
assert 'streamOffset: offset' in core
assert 'verifiedRemoteFrameHashes' in crypto and 'Data(hasher.finalize()) == digest' in crypto
assert 'func unlockSec(_ password: String)' in client and 'secPassword = ""' in client
assert 'closePreview()\n        closeSec()' in client
assert 'protocol PrivateVaultVideoRangeReader: AnyObject, Sendable' in player
assert 'publisher(for: .nikaidoVaultDidLock)' in client
assert '.onReceive(browser.$catalog)' in client and 'secCollection?.clearKey()' in client
for flag in ('allowsExternalPlayback', 'allowsPictureInPicturePlayback',
             'updatesNowPlayingInfoCenter', 'allowsVideoFrameAnalysis'):
    assert flag + ' = false' in client
assert 'guard !current.expired' in client and 'cancelled: { catalog.wire.expired }' in client
assert 'try autoreleasepool' in crypto and 'let plainStart = frameIndex * encodedChunkSize' in crypto
assert 'guard plaintext.count == Int(take64)' in player
assert 'RemoteSec.swift' in (ROOT/'scripts/ci/run_selftest.sh').read_text()
assert 'RemoteSec.swift in Sources' in (ROOT/'SolidSecViewer.xcodeproj/project.pbxproj').read_text()
# Static tripwire only. Native tests exercise the actual helpers.
for pattern in ('FileManager', 'write(to:', 'sendFrame(', 'keychain', 'UserDefaults',
                'print(', 'NSLog(', 'Logger(', 'UIPasteboard', 'URLSession', 'SecItemAdd'):
    assert pattern not in client and pattern not in core, pattern
assert 'connection.send(' not in core and client.count('connection.send(') == 1
assert 'try send(token)' in client and 'try send(request)' in client
assert 'SecCertificateCopyData(leaf)' in client and '== pin' in client
print('REMOTE SEC WIRING: OK')
