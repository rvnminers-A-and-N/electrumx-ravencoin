'''Special transactions of native masternodes: version 3 with a type (1..4) in the high 16 bits. They serialize as
any transaction (nothing after nLockTime, the usual txid); the payload is in exactly one zero-value output
OP_RETURN <"MNPL" || payload> (doc/native-masternodes.md, "Transaction format").'''
import struct

import pytest

from electrumx.lib.hash import double_sha256
from electrumx.lib.tx import Deserializer, has_extra_payload, mnpl_payload


def push(data):
    if len(data) < 0x4c:
        return bytes([len(data)]) + data
    if len(data) <= 0xff:
        return b'\x4c' + bytes([len(data)]) + data
    return b'\x4d' + struct.pack('<H', len(data)) + data


def out(value, script):
    return struct.pack('<q', value) + bytes([len(script)]) + script if len(script) < 0xfd else \
        struct.pack('<q', value) + b'\xfd' + struct.pack('<H', len(script)) + script


def raw_tx(version, outs, segwit=False):
    tin = bytes(32) + struct.pack('<I', 0) + b'\x01\x51' + struct.pack('<I', 0xffffffff)
    body = b'\x01' + tin + bytes([len(outs)]) + b''.join(outs)
    locktime = struct.pack('<I', 0)
    v = struct.pack('<i', version)
    stripped = v + body + locktime
    if not segwit:
        return stripped, stripped
    return v + b'\x00\x01' + body + b'\x01\x01\x00' + locktime, stripped


def read(raw):
    d = Deserializer(raw + b'\xee' * 5)      # the next transaction of the block
    tx, h = d.read_tx_and_hash()
    assert d.cursor == len(raw)             # nothing is read after nLockTime
    return tx, h


@pytest.mark.parametrize('typ', [1, 2, 3, 4])
@pytest.mark.parametrize('segwit', [False, True])
@pytest.mark.parametrize('size', [70, 200, 400])
def test_payload_in_the_mnpl_output(typ, segwit, size):
    payload = bytes(range(256))[:size] if size <= 256 else bytes(size)
    version = 3 | (typ << 16)
    full, stripped = raw_tx(version, [out(5000, b'\x51'), out(0, b'\x6a' + push(b'MNPL' + payload))], segwit)
    tx, h = read(full)
    assert tx.special_type == typ and tx.extra_payload == payload
    assert h == double_sha256(stripped)     # the usual txid
    assert tx.serialize() == stripped


def test_not_a_payload():
    version = 3 | (1 << 16)
    p = b'MNPL' + b'\x01' * 10
    cases = [
        [out(5000, b'\x51')],                                                    # no MNPL output
        [out(0, b'\x6a' + push(p)), out(0, b'\x6a' + push(p))],  # two
        [out(0, b'\x6a' + push(p)), out(7, b'\x6a' + push(p))],  # a second, not zero-value
        [out(1, b'\x6a' + push(p))],                                             # not zero-value
        [out(0, b'\x6a' + push(p) + b'\x51')],                                   # the push doesn't end the script
        [out(0, b'\x6a' + push(b'MNPX' + b'\x01' * 10))],                        # another magic
        [out(0, b'\x6a' + push(b'MNPL' + bytes(10001)))],                        # payload above 10000 bytes
    ]
    for outs in cases:
        tx, _ = read(raw_tx(version, outs)[0])
        assert tx.special_type == 1 and tx.extra_payload is None
    # an MNPL output in an ordinary transaction means nothing
    tx, _ = read(raw_tx(2, [out(0, b'\x6a' + push(p))])[0])
    assert tx.special_type == 0 and tx.extra_payload is None
    for version in (1, 2, 3, 0x30002, 0x10001):
        assert not has_extra_payload(version)


def test_pushes():
    p = b'\x07' * 300
    assert mnpl_payload(b'\x6a' + push(b'MNPL' + p)) == p                      # OP_PUSHDATA2
    assert mnpl_payload(b'\x6a\x4e' + struct.pack('<I', 304) + b'MNPL' + p) == p
    assert mnpl_payload(b'\x6a\x4c\x05MNPL\x09') == b'\x09'
    assert mnpl_payload(b'\x6a\x05MNPL\x09') == b'\x09'
    assert mnpl_payload(b'\x6a\x06MNPL\x09') is None                           # truncated
    assert mnpl_payload(b'\x51\x05MNPL\x09') is None
