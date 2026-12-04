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
