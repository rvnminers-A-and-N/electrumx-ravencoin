'''Devnet coin classes (-devnet): the values of CDevNetParams.'''

import struct

import pytest

from electrumx.lib import coins
from electrumx.lib.hash import hash_to_hex_str

# (class name, merkle root, time, bits, nonce, version, P2PKH first letter, burn-address prefix)
CASES = {
    'RavencoinDevnet': ('07ebe051caac225398eb4586ee1758a718c580900ca8e5244e34984f40054a27',
                        1795996800, 0x1f00ffff, 47941, 0x30000000, 'd', 'dX', 28766),
    'EvrmoreDevnet': ('d11b7be7d8f89ecd5801ebbfafa62a9772a30abbf469eaba5c98b48f7f8f9183',
                      1795996800, 0x1f00ffff, 35546, 0x30000000, 'v', 'vE', 28819),
}
PRESENT = [n for n in CASES if hasattr(coins, n)]


@pytest.mark.parametrize('name', PRESENT)
def test_devnet_lookup_and_genesis(name):
    cls = getattr(coins, name)
    assert coins.Coin.lookup_coin_class(cls.NAME, 'devnet') is cls
    merkle, t, bits, nonce, version, _l, _b, rpc = CASES[name]
    header = (struct.pack('<I', version) + b'\0' * 32 + bytes.fromhex(merkle)[::-1]
              + struct.pack('<III', t, bits, nonce))
    assert cls.static_header_len(0) == 80 and cls.static_header_offset(1000) == 80_000
    assert hash_to_hex_str(cls.header_hash(header)) == cls.GENESIS_HASH
    assert cls.RPC_PORT == rpc


@pytest.mark.parametrize('name', PRESENT)
def test_devnet_addresses(name):
    cls = getattr(coins, name)
    _m, _t, _b, _n, _v, letter, burn_prefix, _r = CASES[name]
    addr = cls.holder_to_address(1, b'\x11' * 20)
    assert addr[0] == letter
    assert cls.pay_to_address_script(addr) == b'\x76\xa9\x14' + b'\x11' * 20 + b'\x88\xac'
    assert len(cls.BURN_ADDRESSES) == 12      # BurnHolderScripts: no vote-token address
    for a in cls.BURN_ADDRESSES:
        assert a.startswith(burn_prefix)
        cls.pay_to_address_script(a)          # checksum and version byte are this chain's
    assert cls.P2AH_VERBYTE == bytes([100])
    assert cls.holder_to_address(3, b'\x22' * 20)[0] == 'h'
    assert cls.BURN_MINT_ADDRESS == cls.BURN_ADDRESSES[-1]
    cls.burn_mint_script()


def test_devnet_class_present():
    assert PRESENT
