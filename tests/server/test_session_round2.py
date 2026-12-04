'''Round 2 session behaviour: asset notifications only on a changed status, and the coin's
entry of blockchain.scripthash.get_balance by protocol.'''
import asyncio
import logging
from collections import defaultdict, namedtuple
from unittest.mock import AsyncMock, MagicMock

from electrumx.server.session import ElectrumX

UTXO = namedtuple('UTXO', 'name value')


def session(protocol, shortname='EVR'):
    s = object.__new__(ElectrumX)
    s.protocol_tuple = protocol
    s.coin = MagicMock(SHORTNAME=shortname)
    s.logger = logging.getLogger('test')
    s.asset_subs = set()
    s.asset_subs_status = {}
    s.subscribe_headers = False
    s.qualifier_tag_subs = s.h160_tag_subs = s.broadcast_subs = set()
    s.frozen_subs = s.validator_subs = s.qualifier_validator_subs = set()
    s.hashX_subs = {}
    s.mempool_statuses = {}
    s.send_notification = AsyncMock()
    s.bump_cost = MagicMock()
    return s


def run(coro):
    return asyncio.new_event_loop().run_until_complete(coro)


def test_balance_coin_key_by_protocol():
    for proto, short, want in (((1, 13), 'EVR', 'evr'), ((1, 11), 'EVR', 'rvn'), ((1, 10), 'EVR', 'rvn'),
                               ((1, 13), 'RVN', 'rvn'), ((1, 11), 'RVN', 'rvn')):
        s = session(proto, short)
        s.db = MagicMock(all_utxos=AsyncMock(return_value=[UTXO(None, 5), UTXO('ACME', 7)]))
        s.mempool = MagicMock(balance_delta=AsyncMock(side_effect=lambda *a: defaultdict(int)))
        res = run(s.get_balance(b'\0' * 11, True))
        assert set(res) == {want, 'ACME'}, (proto, short, res)
        assert res[want]['confirmed'] == 5
        # Without asset names the reply has no coin key at all (what the wallets ask for).
        assert run(s.get_balance(b'\0' * 11, False)) == {'confirmed': 5, 'unconfirmed': 0}


def test_asset_notified_only_when_status_changes():
    s = session((1, 11))
    statuses = {'ACME': 'aa'}
    s.asset_status = AsyncMock(side_effect=lambda a: statuses[a])
    s.asset_subs.add('ACME')
    s.asset_subs_status['ACME'] = 'aa'
    notify = lambda: run(s.notify(set(), False, {'ACME'}, set(), set(), set(), set(), set(), set()))
    notify()                               # touched, but this client's status is the same
    assert s.send_notification.await_count == 0
    statuses['ACME'] = 'bb'
    notify()
    s.send_notification.assert_awaited_once_with('blockchain.asset.subscribe', ('ACME', 'bb'))
    notify()
    assert s.send_notification.await_count == 1


def test_pruned_coins_in_history_from_1_14():
    from electrumx.lib import assets_v2 as av2
    from electrumx.lib.hash import hash_to_hex_str
    coin = bytes(range(32))
    hist = [(b'\x11' * 32, 5), (b'\x22' * 32, 9)]
    for proto in ((1, 13), (1, 14)):
        s = session(proto, 'RVN')
        s.session_mgr = MagicMock(limited_history=AsyncMock(return_value=(hist, 0)))
        s.mempool = MagicMock(transaction_summaries=AsyncMock(return_value=[]))
        s.db = MagicMock(lookup_pruned_history=AsyncMock(return_value=[(9, coin, 1, 700, b'\1\0\0\0')]),
                         get_asset_for_id=MagicMock(return_value=b'ACME^BOARD'))
        h = run(s.confirmed_and_unconfirmed_history(b'\0' * 11))
        st = run(s.address_status(b'\0' * 11))
        if proto == (1, 13):
            assert [e['tx_hash'] for e in h] == [hash_to_hex_str(x) for x, _ in hist]
            old_status = st
        else:
            assert len(h) == 3 and h[2]['height'] == 9
            assert h[2]['tx_hash'] == hash_to_hex_str(av2.vote_prune_txid(coin, 1, 9))
            assert h[2]['vote_prune'] == {'tx_hash': hash_to_hex_str(coin), 'tx_pos': 1,
                                          'asset': 'ACME^BOARD', 'value': 700}
            assert st != old_status


def client_asset_status(meta):
    '''What a 1.13 wallet computes from a get_meta reply (Electrum's asset_status plus
    ':' + v2.state_hash when present).'''
    import hashlib
    h = ''.join([str(meta['sats_in_circulation']), str(meta['divisions']),
                 str(bool(meta['reissuable'])), str(bool(meta['has_ipfs']))])
    if meta['has_ipfs']:
        h += meta['ipfs']
    if 'state_hash' in meta.get('v2', {}):
        h += ':' + meta['v2']['state_hash']
    return hashlib.sha256(h.encode('ascii')).hexdigest()


def test_asset_status_recomputable_from_get_meta():
    meta = {'sats_in_circulation': 100_000_000_000, 'divisions': 0, 'reissuable': True, 'has_ipfs': False,
            'source': {'tx_hash': '00' * 32, 'tx_pos': 1, 'height': 5}}
    for stored in (b'', b'\x05' + b'\x01' * 20):        # no v2 record; some stored v2 state
        for proto in ((1, 11), (1, 13), (1, 14)):
            s = session(proto, 'RVN')
            s.asset_get_meta = AsyncMock(return_value=dict(meta))
            s.db = MagicMock(lookup_asset_status_v2=AsyncMock(return_value=stored),
                             lookup_asset_v2=AsyncMock(return_value=None),
                             lookup_asset_state=AsyncMock(return_value=None))
            status = run(s.asset_status('ACME'))
            if proto >= (1, 13):
                reply = run(s.asset_get_meta_v2('ACME'))
                assert len(reply['v2']['state_hash']) == 64
                assert client_asset_status(reply) == status
            else:
                assert client_asset_status(meta) == status
    # The status follows the stored state, and only it.
    s = session((1, 13), 'RVN')
    s.asset_get_meta = AsyncMock(return_value=dict(meta))
    s.db = MagicMock(lookup_asset_status_v2=AsyncMock(return_value=b'a'))
    first = run(s.asset_status('ACME'))
    assert run(s.asset_status('ACME')) == first
    s.db.lookup_asset_status_v2 = AsyncMock(return_value=b'b')
    assert run(s.asset_status('ACME')) != first


def test_deployments_from_1_15():
    s = session((1, 15), 'RVN')
    s.session_mgr = MagicMock(bp=MagicMock(DEPLOYMENTS=('assets_v2', 'vote_tokens', 'vault_assets', 'tolls'),
                                           activations={'assets_v2': 432, 'tolls': 576}))
    assert run(s.deployments()) == {'assets_v2': 432, 'vote_tokens': None, 'vault_assets': None, 'tolls': 576}
    h = object.__new__(ElectrumX)
    h.env = MagicMock()
    h.set_request_handlers((1, 15))
    assert 'blockchain.deployments' in h.request_handlers
    h.set_request_handlers((1, 14))
    assert 'blockchain.deployments' not in h.request_handlers
