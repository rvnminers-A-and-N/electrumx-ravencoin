'''ChainLocks (native masternodes): the coinbase CLSIG decoding, the tracker and blockchain.clsig(.subscribe).'''
import asyncio
import logging
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from electrumx.lib import chainlock as cl
from electrumx.lib.hash import hash_to_hex_str
from electrumx.server.daemon import DaemonError
from electrumx.server.session import ElectrumX


def clsig(height=30, block=b'\xaa' * 32, base=b'\xbb' * 32, signers=(1, 1, 1, 1, 0)):
    bitmap = bytearray((len(signers) + 7) // 8)
    for i, s in enumerate(signers):
        if s:
            bitmap[i // 8] |= 1 << (i % 8)
    return struct.pack('<i', height) + block + base + bytes([len(signers)]) + bytes(bitmap) + b'\x11' * 96


def carrier(data):
    payload = b'clsg' + data
    assert len(payload) < 256
    return bytes([0x6a, 0x4c, len(payload)]) + payload


def test_decode_clsig():
    d = cl.decode_clsig(clsig())
    assert d == {'height': 30, 'block_hash': hash_to_hex_str(b'\xaa' * 32), 'base_hash': hash_to_hex_str(b'\xbb' * 32),
                 'signers': 4, 'set_size': 5}
    with pytest.raises(ValueError):
        cl.decode_clsig(clsig() + b'\x00')         # trailing bytes
    with pytest.raises(ValueError):
        cl.decode_clsig(clsig()[:-1])              # truncated signature
    with pytest.raises(ValueError):
        cl.decode_clsig(clsig()[:50])
    big = struct.pack('<i', 1) + bytes(64) + b'\xfd' + struct.pack('<H', 401) + bytes(51) + bytes(96)
    with pytest.raises(ValueError):
        cl.decode_clsig(big)                       # more than 400 signers (core's limit)


def test_coinbase_clsig_matches_core_rules():
    p2pkh = bytes.fromhex('76a914' + '22' * 20 + '88ac')
    assert cl.coinbase_clsig([p2pkh]) is None
    assert cl.coinbase_clsig([p2pkh, carrier(clsig())])['height'] == 30
    with pytest.raises(ValueError):
        cl.coinbase_clsig([carrier(clsig()), carrier(clsig())])          # two are refused
    with pytest.raises(ValueError):
        cl.coinbase_clsig([carrier(clsig() + b'\x00')])                   # longer
    with pytest.raises(ValueError):
        cl.coinbase_clsig([carrier(clsig()[:-1])])                        # shorter
    with pytest.raises(ValueError):
        cl.coinbase_clsig([carrier(clsig()) + b'\x51'])                   # an opcode after the push
    assert cl.coinbase_clsig([bytes([0x6a, 5]) + b'clsx\x01']) is None    # other OP_RETURN data is ignored
    assert cl.coinbase_clsig([b'\x6a']) is None


def test_node_lock_view():
    assert cl.node_lock({'height': -1, 'chainlocks_enabled': True}) is None
    v = cl.node_lock({'height': 7, 'blockhash': 'ab', 'basehash': 'cd', 'signers': 4, 'setsize': 5,
                      'known_block': True, 'enforced': True})
    assert v == {'height': 7, 'block_hash': 'ab', 'base_hash': 'cd', 'signers': 4, 'set_size': 5, 'enforced': True}


class Chain:
    '''A fake server chain: per height a block hash and a coinbase (its output scripts).'''

    def __init__(self, n):
        self.blocks = {h: (struct.pack("<IB", h, 1) + bytes(27), [b'\x51']) for h in range(n + 1)}
        self.calls = 0

    def tip(self):
        return max(self.blocks)

    def put_lock(self, h, lock_height):
        locked = self.blocks[lock_height][0]
        self.blocks[h] = (self.blocks[h][0], [b'\x51', carrier(clsig(lock_height, locked))])

    def tracker(self, node_result=None, node_error=False):
        db = SimpleNamespace(state=SimpleNamespace(height=self.tip()))

        async def fs_block_hashes(h, n):
            return [self.blocks[h][0]]

        async def tx_hashes_at_blockheight(h):
            return [struct.pack("<IB", h, 2) + bytes(27)]
        db.fs_block_hashes = fs_block_hashes
        db.tx_hashes_at_blockheight = tx_hashes_at_blockheight
        txs = {hash_to_hex_str(struct.pack("<IB", h, 2) + bytes(27)): h for h in range(self.tip() + 10)}

        async def getrawtransaction(tx_hash):
            self.calls += 1
            return tx_hash      # the fake deserializer looks the height up
        daemon = MagicMock()
        daemon.getrawtransaction = getrawtransaction
        if node_error:
            daemon.getbestchainlock = AsyncMock(side_effect=DaemonError({'code': -32601, 'message': 'Method not found'}))
        else:
            daemon.getbestchainlock = AsyncMock(return_value=node_result or {'height': -1})
        chain = self

        class Deser:
            def __init__(self, raw):
                self.h = txs[raw.hex()]

            def read_tx(self):
                return SimpleNamespace(outputs=[SimpleNamespace(pk_script=s) for s in chain.blocks[self.h][1]])
        coin = SimpleNamespace(DESERIALIZER=Deser)
        t = cl.ChainLockTracker(daemon, db, coin, logging.getLogger('test'))
        t._db = db
        return t


def test_tracker_finds_the_newest_coinbase_lock():
    c = Chain(700)
    c.put_lock(690, 680)
    c.put_lock(695, 693)
    t = c.tracker({'height': 698, 'blockhash': 'x', 'basehash': 'y', 'signers': 5, 'setsize': 5, 'enforced': True})
    assert asyncio.run(t.refresh(700))
    r = t.result()
    assert r['node']['height'] == 698 and r['node']['enforced']
    assert r['coinbase']['height'] == 693 and r['coinbase']['carrier_height'] == 695
    assert r['coinbase']['block_hash'] == hash_to_hex_str(c.blocks[693][0])
    assert r['coinbase']['carrier_hash'] == hash_to_hex_str(c.blocks[695][0])
    # newest first: blocks 700..695 read, then stop
    assert c.calls == 6
    # a new block with nothing new: one coinbase read, no change
    c.blocks[701] = (struct.pack("<IB", 701, 9) + bytes(27), [b'\x51'])
    t._db.state.height = 701
    assert not asyncio.run(t.refresh(701))
    assert c.calls == 7
    # a new carrier
    c.put_lock(701, 699)
    t.scanned_height = 700
    assert asyncio.run(t.refresh(701))
    assert t.result()['coinbase']['height'] == 699


def test_tracker_drops_a_lock_reorged_out_and_scans_again():
    c = Chain(700)
    c.put_lock(695, 693)
    t = c.tracker()
    asyncio.run(t.refresh(700))
    assert t.result()['coinbase']['carrier_height'] == 695
    # the carrier and above are replaced by blocks without a lock
    for h in range(695, 701):
        c.blocks[h] = (struct.pack("<IB", h, 7) + bytes(27), [b'\x51'])
    c.put_lock(690, 685)
    assert asyncio.run(t.refresh(700))
    assert t.result()['coinbase']['height'] == 685
    # the scan stops at the depth limit
    c2 = Chain(2000)
    t2 = c2.tracker()
    asyncio.run(t2.refresh(2000))
    assert t2.result()['coinbase'] is None and c2.calls == cl.CBCHAINLOCK_MAX_DEPTH + 1


def test_tracker_on_a_node_without_chainlocks():
    c = Chain(10)
    t = c.tracker(node_error=True)
    assert not asyncio.run(t.refresh(10))
    assert t.supported is False and t.result() == {'node': None, 'coinbase': None} and c.calls == 0
    asyncio.run(t.refresh(10))
    assert t.daemon.getbestchainlock.await_count == 1      # asked once only


def session(protocol):
    s = object.__new__(ElectrumX)
    s.session_mgr = MagicMock()
    s.session_mgr.chainlocks.result = lambda: {'node': None, 'coinbase': {'height': 5}}
    s.bump_cost = lambda c: None
    s.subscribe_clsig = False
    s.set_request_handlers(protocol)
    return s


def test_clsig_methods():
    s = session((1, 15))
    assert asyncio.run(s.request_handlers['blockchain.clsig']())['coinbase']['height'] == 5
    assert not s.subscribe_clsig
    asyncio.run(s.request_handlers['blockchain.clsig.subscribe']())
    assert s.subscribe_clsig
    assert 'blockchain.clsig' not in session((1, 14)).request_handlers


def test_subscribers_are_notified_on_change():
    from electrumx.server.session import SessionManager
    mgr = object.__new__(SessionManager)
    mgr.logger = logging.getLogger('test')
    mgr.db = SimpleNamespace(state=SimpleNamespace(height=9))
    mgr.chainlocks = MagicMock()
    mgr.chainlocks.refresh = AsyncMock(side_effect=[True, False])
    mgr.chainlocks.result = lambda: {'node': {'height': 7}, 'coinbase': None}
    sub, other = MagicMock(subscribe_clsig=True), MagicMock(subscribe_clsig=False)
    sub.send_notification = AsyncMock()
    other.send_notification = AsyncMock()
    mgr.sessions = {sub: (), other: ()}
    asyncio.run(mgr._refresh_chainlocks())
    sub.send_notification.assert_awaited_once_with('blockchain.clsig.subscribe', ({'node': {'height': 7}, 'coinbase': None}, ))
    other.send_notification.assert_not_awaited()
    asyncio.run(mgr._refresh_chainlocks())
    assert sub.send_notification.await_count == 1
