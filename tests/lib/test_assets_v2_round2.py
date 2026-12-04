'''Round 2 of the assets_v2 server work: vote token pruning (VT-7) and vault escrow state.

The vault vectors are the reference set of the vault assets spec (tools/vault_assets_vectors.json
of the notes, copied to tests/data/vault_assets_vectors.json).'''
import json
import os

import pytest

from electrumx.lib import assets_v2 as av2

DATA = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'data', 'vault_assets_vectors.json')
GROUPS = {g['group']: g['vectors'] for g in json.load(open(DATA))['groups']}


@pytest.mark.parametrize('v', GROUPS['VFACE'], ids=lambda v: v['id'])
def test_vault_face_value(v):
    i, e = v['input'], v['expect']
    assert av2.vault_face_down(i['units_amount'], i['fund'], i['circulating']) == e['down']
    assert av2.vault_face_up(i['units_amount'], i['fund'], i['circulating']) == e['up']


@pytest.mark.parametrize('v', GROUPS['VSETTLE'], ids=lambda v: v['id'])
def test_vault_settle(v):
    st = dict(v['input']['state'])
    st.setdefault('fixed', 0)
    got = av2.vault_settle(st, v['input']['height'])
    assert {k: got[k] for k in v['expect']} == v['expect']


@pytest.mark.parametrize('v', [x for x in GROUPS['VPAY'] if x['expect'].get('valid', True)],
                         ids=lambda v: v['id'])
def test_vault_payloads_parse(v):
    op = av2.parse_vault(av2.op_return_payload(bytes.fromhex(v['input']['script'])))
    assert op['name'].decode() == v['input']['fields']['name']


def _mint(**kw):
    m = {'op': 1, 'flags': 0x01, 'units': 0, 'amount': 100 * 10 ** 8, 'fund': 50 * 10 ** 8,
         'reserve': 10 * 10 ** 8, 'period': 100, 'rate': 10_000_000, 'fixed': 0,
         'interest_script': b'', 'quorum_min': 5000, 'threshold_min': 5001}
    m.update(kw)
    return m


def test_vault_state_round_trip_and_operations():
    st = av2.new_vault_state(_mint(flags=0xff & 0x3f), 1000)
    assert st['flags'] == 0x1f                     # stored flags only (bit 5 is format)
    assert av2.decode_vault_state(av2.encode_vault_state(st)) == st
    # one period of 1% interest from the reserve, then a melt of a tenth at face value
    st = av2.vault_apply(st, {'op': 3, 'amount': 10 * 10 ** 8, 'payout': 0}, 1100)
    assert st['fund'] == 50 * 10 ** 8 + 5 * 10 ** 7 and st['reserve'] == 10 * 10 ** 8 - 5 * 10 ** 7
    assert st['settled'] == 1 and st['melted'] == 10 * 10 ** 8
    face = av2.vault_face_up(10 * 10 ** 8, st['fund'], av2.vault_circulating(st))
    st = av2.vault_apply(st, {'op': 4, 'amount': 10 * 10 ** 8, 'deposit': face}, 1150)
    assert st['melted'] == 0 and st['last_op'] == 'unmelt'
    st = av2.vault_apply(st, {'op': 6, 'deposit': 7}, 1150)
    st = av2.vault_apply(st, {'op': 7, 'amount': 7}, 1150)
    st = av2.vault_apply(st, {'op': 5, 'amount': 0, 'deposit': 0, 'flags': 0, 'units': 2}, 1150)
    assert st['flags'] == 0 and st['units'] == 2
    st = av2.vault_apply(st, {'op': 8, 'action': 3, 'period': 60, 'rate': 0, 'fixed': 0,
                              'interest_script': b'', 'deposit': 0, 'proposal': bytes(32)}, 1190)
    assert (st['period'], st['start'], st['settled']) == (60, 1190, 0)
    view = av2.vault_view(st, 1300)
    assert view['escrow'] == view['fund'] + view['reserve'] and view['terms']['period'] == 60


def test_vault_settle_stops_at_a_fixed_point():
    st = av2.new_vault_state(_mint(reserve=1), 0)
    s = av2.vault_settle(st, 100 * 50)
    assert s['reserve'] == 0 and s['fund'] == 50 * 10 ** 8 + 1 and s['settled'] == 50


def test_vote_state_round_trip():
    reg = {'end_height': 600, 'snapshot_height': 0, 'source': b'ACME'}
    st = av2.new_vote_state(reg, 500)
    assert st['snapshot'] == 500 and av2.vote_prune_from(st) == 661
    st.update(live=3, rights=2, pruned_coins=1)
    assert av2.decode_vote_state(av2.encode_vote_state(st)) == st
    assert av2.split_names(av2.join_names([b'A^X', b'B^Y'])) == [b'A^X', b'B^Y']


def test_vote_source_matching():
    assert av2.vote_source_matches(b'ACME', b'ACME')
    assert not av2.vote_source_matches(b'ACME', b'ACME/SUB')
    assert av2.vote_source_matches(b'ART#', b'ART#ONE')
    assert not av2.vote_source_matches(b'ART#', b'ART#')
    assert not av2.vote_source_matches(b'', b'ACME')
    assert av2.is_vote_token_name(b'ACME^YES') and not av2.is_vote_token_name(b'^VAULT')
    assert not av2.is_vote_token_name(b'ACME')


def test_vote_pruning_plan_order_and_budget():
    def st(end, live, rights):
        return {'end': end, 'snapshot': 0, 'source': b'X', 'live': live, 'rights': rights,
                'pruned_coins': 0, 'pruned_rights': 0, 'pruned': False, 'pruned_height': 0}
    coins = {b'A^X': [b'a%04d' % i for i in range(700)], b'B^Y': [b'b%04d' % i for i in range(500)],
             b'C^Z': [b'c1']}
    votes = [(b'A^X', st(100, 700, 250)), (b'B^Y', st(100, 500, 0)), (b'C^Z', st(150, 1, 0))]
    of = lambda n, limit: coins[n][:limit]
    assert av2.plan_vote_pruning(160, votes, of) == []          # E + 60: not yet
    plan = av2.plan_vote_pruning(161, votes, of)
    # coins of A first, then its rights rows, then B's coins with what is left (VT-7)
    assert [(n, len(c), r, d) for n, c, r, d in plan] == [(b'A^X', 700, 250, True), (b'B^Y', 50, 0, False)]
    assert plan[0][1][0] == b'a0000'
    votes = [(b'A^X', dict(votes[0][1], pruned=True)), (b'B^Y', dict(votes[1][1], live=450)),
             (b'C^Z', votes[2][1])]
    coins[b'B^Y'] = coins[b'B^Y'][50:]
    plan = av2.plan_vote_pruning(211, votes, of)
    assert [(n, len(c), r, d) for n, c, r, d in plan] == [(b'B^Y', 450, 0, True), (b'C^Z', 1, 0, True)]


def test_vote_coin_keys_sort_as_outpoints():
    a = av2.vote_coin_sort_key(bytes([1]) + bytes(31), 300)
    b = av2.vote_coin_sort_key(bytes([1]) + bytes(31), 2)
    c = av2.vote_coin_sort_key(bytes([2]) + bytes(31), 0)
    assert sorted([c, a, b]) == [b, a, c]
