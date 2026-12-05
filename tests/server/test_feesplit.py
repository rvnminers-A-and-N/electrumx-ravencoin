'''fee_split: FND payload decoding against core's fee_split_vectors.json, and the blockchain.feesplit/fund methods.'''
import asyncio
import json
import logging
import os
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from electrumx.lib import feesplit as fs
from electrumx.lib.hash import sha256
from electrumx.server.daemon import DaemonError
from electrumx.server.session import ElectrumX
from aiorpcx import RPCError

VECTORS = json.load(open(os.path.join(os.path.dirname(__file__), '..', 'data', 'fee_split_vectors.json')))


@pytest.mark.parametrize('v', VECTORS['PAYLOAD'], ids=lambda v: v['name'])
def test_payload_vectors(v):
    script = bytes.fromhex(v['script'])
    if v['valid']:
        d = fs.decode_payload(script)
        assert d['op'] in fs.OPS.values()
    else:
        with pytest.raises(fs.PayloadError):
            fs.decode_payload(script)


def test_payload_fields():
    by = {v['name']: bytes.fromhex(v['script']) for v in VECTORS['PAYLOAD']}
    p = fs.decode_payload(by['propose P2PKH'])
    assert p['payee_script'] == '76a914' + '11' * 20 + '88ac' and p['title'] == 'Electrum asset support'
    assert p['amount'] >= fs.COIN
    b = fs.decode_payload(by['ballot no'])
    assert b['choice'] == 'no' and b['proposal'] == bytes(range(32))[::-1].hex()
    assert fs.decode_payload(by['donate fund']) == {'op': 'donate', 'target': 'fund'}
    assert fs.decode_payload(by['veto'])['op'] == 'veto'
    assert fs.decode_payload(bytes.fromhex('6a0548454c4c4f')) is None     # other OP_RETURN data
    assert fs.decode_payload(bytes.fromhex('76a914' + '11' * 20 + '88ac')) is None


def test_to_sats_keeps_shares():
    info = {'active': True, 'shares': {'burn': 50.0, 'pool': 30.0, 'fund': 20.0},
            'pool': {'balance': 1.5, 'release_blocks': 10}, 'fund': {'balance': 0.00000001, 'cap_period': 3},
            'state_hash': 'ab' * 32}
    out = fs.to_sats(info)
    assert out['shares'] == {'burn': 5000, 'pool': 3000, 'fund': 2000}
    assert out['pool'] == {'balance': 150000000, 'release_blocks': 10}
    assert out['fund'] == {'balance': 1, 'cap_period': 3}


def session(daemon, height=100):
    s = object.__new__(ElectrumX)
    s.session_mgr = SimpleNamespace(daemon=daemon)
    s.db = SimpleNamespace(state=SimpleNamespace(height=height))
    s.bump_cost = lambda c: None
    s.logger = logging.getLogger('test')
    s.fund_status_sent = None
    s.set_request_handlers((1, 15))
    return s


INFO = {'active': True, 'height': 100, 'shares': {'burn': 50.0, 'pool': 30.0, 'fund': 20.0},
        'pool': {'balance': 3.0}, 'fund': {'balance': 2.0}, 'state_hash': 'cd' * 32}


def test_methods_and_cache():
    d = MagicMock()
    d.feesplit = AsyncMock(side_effect=lambda m, *p: {
        'getfeesplitinfo': INFO, 'getfeesplitamounts': {'amount': 500.0, 'burn': 250.0, 'pool': 150.0, 'fund': 100.0},
        'listfundproposals': [{'txid': 'ab' * 32, 'amount': 10.0, 'status': 'voting'}],
        'getfundproposal': {'txid': 'ab' * 32, 'amount': 10.0, 'yes': 1.0},
        'getfundinfo': {'balance': 2.0, 'deposit': 10.0, 'max_open': 4}}[m])
    s = session(d)
    h = s.request_handlers
    got = asyncio.run(h['blockchain.feesplit.info']())
    assert got['fund']['balance'] == 2 * fs.COIN and got['shares'] == {'burn': 5000, 'pool': 3000, 'fund': 2000}
    asyncio.run(h['blockchain.feesplit.info']())
    assert d.feesplit.await_count == 1                                  # cached for the block
    a = asyncio.run(h['blockchain.feesplit.amounts'](500 * fs.COIN))
    assert a == {'amount': 500 * fs.COIN, 'burn': 250 * fs.COIN, 'pool': 150 * fs.COIN, 'fund': 100 * fs.COIN}
    assert d.feesplit.await_args_list[-1].args == ('getfeesplitamounts', 500.0)
    assert asyncio.run(h['blockchain.fund.proposals']('voting'))[0]['amount'] == 10 * fs.COIN
    assert asyncio.run(h['blockchain.fund.proposal']('ab' * 32))['yes'] == fs.COIN
    assert asyncio.run(h['blockchain.fund.info']()) == {'balance': 2 * fs.COIN, 'deposit': 10 * fs.COIN, 'max_open': 4}
    with pytest.raises(RPCError):
        asyncio.run(h['blockchain.fund.proposals']('bogus'))
    with pytest.raises(RPCError):
        asyncio.run(h['blockchain.fund.proposal']('zz'))
    with pytest.raises(RPCError):
        asyncio.run(h['blockchain.feesplit.amounts'](-1))
    status = asyncio.run(h['blockchain.fund.subscribe']())
    assert status == sha256(bytes.fromhex('cd' * 32)).hex() and s.fund_status_sent == status
    s.db.state.height = 101                                             # a new block: asked again
    asyncio.run(h['blockchain.feesplit.info']())
    assert d.feesplit.await_args_list[-1].args == ('getfeesplitinfo', )


def test_node_without_fee_split():
    d = MagicMock()
    d.feesplit = AsyncMock(side_effect=DaemonError({'code': -32601, 'message': 'Method not found'}))
    with pytest.raises(RPCError, match='no fee split'):
        asyncio.run(session(d).request_handlers['blockchain.feesplit.info']())


def test_fund_notification_on_change():
    d = MagicMock()
    infos = [dict(INFO), dict(INFO), dict(INFO, state_hash='ef' * 32)]
    d.feesplit = AsyncMock(side_effect=lambda m, *p: infos.pop(0))
    s = session(d)
    s.subscribe_headers = False
    s.asset_subs = s.qualifier_tag_subs = s.h160_tag_subs = s.broadcast_subs = s.frozen_subs = set()
    s.validator_subs = s.qualifier_validator_subs = set()
    s.hashX_subs, s.mempool_statuses = {}, {}
    s.send_notification = AsyncMock()
    first = asyncio.run(s.fund_subscribe())
    s.db.state.height = 101
    asyncio.run(s.notify(set(), True, set(), set(), set(), set(), set(), set(), set()))
    s.send_notification.assert_not_awaited()                           # same state hash
    s.db.state.height = 102
    asyncio.run(s.notify(set(), True, set(), set(), set(), set(), set(), set(), set()))
    s.send_notification.assert_awaited_once_with('blockchain.fund.subscribe', (sha256(bytes.fromhex('ef' * 32)).hex(), ))
    assert s.fund_status_sent != first
