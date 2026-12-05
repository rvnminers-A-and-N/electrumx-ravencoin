'''Special transactions of native masternodes: version 3 with a type in the high 16 bits carries
vExtraPayload (CompactSize length + bytes) after nLockTime, as part of the txid.'''
import struct

import pytest

from electrumx.lib.hash import double_sha256
from electrumx.lib.tx import Deserializer, has_extra_payload


def raw_tx(version, payload=None, segwit=False):
    tin = bytes(32) + struct.pack('<I', 0) + b'\x01\x51' + struct.pack('<I', 0xffffffff)
    tout = struct.pack('<q', 5000) + b'\x01\x51'
    body = b'\x01' + tin + b'\x01' + tout
    locktime = struct.pack('<I', 0)
    tail = (bytes([len(payload)]) + payload) if payload is not None else b''
    v = struct.pack('<i', version)
    stripped = v + body + locktime + tail
    if not segwit:
        return stripped, stripped
    full = v + b'\x00\x01' + body + b'\x01\x01\x00' + locktime + tail   # one witness item: empty
    return full, stripped


@pytest.mark.parametrize('typ', [1, 2, 3, 4])
@pytest.mark.parametrize('segwit', [False, True])
def test_special_tx_payload_read_and_hashed(typ, segwit):
    payload = bytes(range(70))
    version = 3 | (typ << 16)
    full, stripped = raw_tx(version, payload, segwit)
    buf = full + b'\xee' * 5                       # the next transaction of the block
    d = Deserializer(buf)
    tx, h = d.read_tx_and_hash()
    assert d.cursor == len(full)
    assert tx.extra_payload == payload
    assert tx.special_type == typ
    assert h == double_sha256(stripped)            # the payload is part of the txid
    assert tx.serialize() == stripped


@pytest.mark.parametrize('version', [1, 2, 3, 4 | (1 << 16)])
def test_no_payload_otherwise(version):
    assert not has_extra_payload(version)
    full, stripped = raw_tx(version)
    d = Deserializer(full + b'\xee')
    tx, h = d.read_tx_and_hash()
    assert d.cursor == len(full) and tx.extra_payload is None and tx.special_type == 0
    assert h == double_sha256(stripped) and tx.serialize() == stripped


def test_truncated_payload_raises():
    full, _ = raw_tx(3 | (1 << 16), bytes(10))
    with pytest.raises(IndexError):
        Deserializer(full[:-3]).read_tx_and_hash()
