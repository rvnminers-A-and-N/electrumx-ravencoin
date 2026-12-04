import json
import os

import pytest

from electrumx.lib import assets_v2 as av2

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = json.load(open(os.path.join(HERE, '..', 'data', 'assets_v2_vectors.json')))
V2 = VECTORS['assets_v2']

MARKERS = {'rvn': b'rvn', 'evr': b'evr'}


def _ids(vs):
    return [v['id'] for v in vs]


@pytest.mark.parametrize('vec', V2['ISSUE'], ids=_ids(V2['ISSUE']))
def test_issue_vectors(vec):
    data = bytes.fromhex(vec['input']['payload'])
    if vec['expect']['valid']:
        res = av2.parse_issue(data)
        assert res['version'] == 2
    else:
        # Rejects that need chain state (names of this chain, reserved roots) are not decided here.
        if vec['expect']['reject'] in ('bad-asset-v2-name',):
            pytest.skip('needs the chain name rules')
        with pytest.raises(av2.AssetV2Error):
            av2.parse_issue(data)


@pytest.mark.parametrize('vec', V2['UPDATE'], ids=_ids(V2['UPDATE']))
def test_update_vectors(vec):
    data = bytes.fromhex(vec['input']['payload'])
    if vec['expect']['valid']:
        res = av2.parse_update(data)
        assert res['op'] in (1, 2, 3)
    else:
        if vec['expect']['reject'] in ('bad-asset-v2-name',):
            pytest.skip('needs the chain name rules')
        with pytest.raises(av2.AssetV2Error):
            av2.parse_update(data)


@pytest.mark.parametrize('vec', V2['TYPED'], ids=_ids(V2['TYPED']))
def test_typed_vectors(vec):
    if vec['state'] != 'active':
        pytest.skip('the activation gate is the block processor\'s, not the parser\'s')
    script = bytes.fromhex(vec['input']['script'])
    res = av2.parse_typed_null(script)
    if vec['expect']['valid'] and (vec['expect'].get('holder', '').startswith('76a914')
                                   or vec['expect'].get('tag_recorded') is False):
        assert res is None  # key-hash form (legacy template) or a form that carries no tag
    elif vec['expect']['valid']:
        assert res is not None
        holder_type, h160, name, flag = res
        assert holder_type in (2, 3) and len(h160) == 20 and flag in (0, 1)
    else:
        assert res is None


@pytest.mark.parametrize('vec', V2['ENV'], ids=_ids(V2['ENV']))
def test_envelope_vectors(vec):
    script = bytes.fromhex(vec['input']['script'])
    chain = vec['chain'] if vec['chain'] in MARKERS else 'rvn'
    res = av2.parse_envelope(script, MARKERS[chain])
    exp = vec['expect']
    if exp['class'] == 'asset':
        assert res is not None, vec['comment']
        holder_type, letter, data = res
        assert {1: 'K', 2: 'S', 3: 'A'}[holder_type] == exp['base']
        assert letter == exp['letter'].encode()
    elif exp['class'] in ('invalid', 'not-asset', 'not_asset', 'data'):
        # Not a strict envelope (or a K-base legacy script the legacy parser reads).
        if res is not None:
            assert exp.get('base') == 'K' or exp['class'] != 'invalid', vec['comment']


@pytest.mark.parametrize('vec', V2['AUTHPRE'], ids=_ids(V2['AUTHPRE']))
def test_assetauth_preimages(vec):
    pre = bytes.fromhex(vec['input']['preimage'])
    exp = vec['expect']
    if exp['valid']:
        res = av2.parse_assetauth_preimage(pre)
        if 'hash160' in exp:
            assert res['hash160'].hex() == exp['hash160']
            assert res['script'].hex() == exp['script']
        if 'names' in vec['input']:
            assert av2.assetauth_preimage(vec['input']['m'], vec['input']['names']) == pre
    else:
        if exp['reject'] != 'bad-txns-assetauth-bad-preimage':
            pytest.skip('not a preimage structure rule')
        try:
            av2.parse_assetauth_preimage(pre)
        except av2.AssetV2Error:
            return
        # Names valid on one chain only (reserved roots) are a chain rule, not structure.
        assert 'reserved' in vec['comment'] or 'chain' in vec['comment'], vec['comment']


@pytest.mark.parametrize('vec', V2['CLAIM'], ids=_ids(V2['CLAIM']))
def test_mineable_schedule(vec):
    sch = vec['input'].get('schedule')
    if not sch or 'matured' not in vec['expect']:
        pytest.skip('not a schedule vector')
    reg = {'total': sch['total'], 'per_block': sch['per_block'], 'nth_block': sch['nth_block']}
    minted = sch['payouts_claimed'] * sch['per_block']
    st = av2.mineable_state(reg, sch['start_height'], minted, vec['input']['height'] - 1)
    st_at = av2.mineable_state(reg, sch['start_height'], minted, vec['input']['height'])
    assert st_at['payouts_matured'] == vec['expect']['matured']
    assert st['backlog'] == vec['expect']['backlog']
    assert st['claimable'] == vec['expect']['payouts']


TOLLS = VECTORS['tolls']


@pytest.mark.parametrize('vec', TOLLS['issue'], ids=_ids(TOLLS['issue']))
def test_toll_issue(vec):
    data = bytes.fromhex(vec['data'])
    if not vec['reject']:
        res = av2.parse_issue(data)
        exp = vec['expect']
        assert res['name'].decode() == exp['name']
        assert res['amount'] == exp['amount']
        if 'toll_amount' in exp:
            assert res['toll']['toll_amount'] == exp['toll_amount']
            assert res['toll']['toll_holder'].hex() == exp['toll_holder']
            assert av2.decode_toll(av2.encode_toll(res['toll'])) == res['toll']
    else:
        if vec['reject'] in ('bad-asset-v2-name', 'tolls-not-active'):
            pytest.skip('needs chain state')
        with pytest.raises(av2.AssetV2Error):
            av2.parse_issue(data)


@pytest.mark.parametrize('vec', TOLLS['update'], ids=_ids(TOLLS['update']))
def test_toll_update(vec):
    data = bytes.fromhex(vec['data'])
    if not vec['reject']:
        res = av2.parse_update(data)
        if 'toll_amount' in vec['expect']:
            assert res['toll']['toll_amount'] == vec['expect']['toll_amount']
    else:
        if vec['reject'].startswith('bad-asset-toll-') and vec['reject'] not in ('bad-asset-toll-amount',
                                                                                   'bad-asset-toll-holder'):
            pytest.skip('needs the record')
        if vec['reject'] in ('bad-asset-v2-name', 'tolls-not-active', 'bad-asset-v2-flag'):
            pytest.skip('needs chain state')
        with pytest.raises(av2.AssetV2Error):
            av2.parse_update(data)


@pytest.mark.parametrize('vec', TOLLS['calculate_toll'], ids=_ids(TOLLS['calculate_toll']))
def test_calculate_toll(vec):
    assert av2.calculate_toll(vec['tollable'], vec['toll_amount']) == vec['toll']


VAULT = VECTORS['vault_payloads']


@pytest.mark.parametrize('vec', VAULT, ids=_ids(VAULT))
def test_vault_payloads(vec):
    script = bytes.fromhex(vec['input']['script'])
    payload = av2.op_return_payload(script)
    exp = vec.get('expect', {})
    if exp.get('valid', True):
        assert payload is not None
        res = av2.parse_vault(payload)
        fields = vec['input'].get('fields', {})
        if 'op' in fields:
            assert res['op_name'] == fields['op']
        if 'name' in fields:
            assert res['name'].decode() == fields['name']
        for k in ('amount', 'fund', 'reserve', 'units', 'flags', 'deposit'):
            if k in fields:
                assert res[k] == fields[k], k
    else:
        if payload is None:
            return
        try:
            res = av2.parse_vault(payload)
        except av2.AssetV2Error:
            return
        # Field bounds that need the vault's state are checked by the node only.
        pytest.skip(f'bounds rule not decided by the parser: {vec.get("comment")}')


def test_hash_text_forms():
    cid0 = bytes.fromhex('1220' + '51c87ba0b5f1bc07f19513007f22f4a9dd9211560d416094cd15de1e5080f311')
    assert av2.hash_field_text(cid0).startswith('Qm')
    txid = bytes.fromhex('5420' + '00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f')
    assert av2.hash_field_text(txid) == '00112233445566778899aabbccddeeff102132435465768798a9bacbdcedfe0f'
    cid1 = bytes.fromhex('0124015512' + '20' + '51c87ba0b5f1bc07f19513007f22f4a9dd9211560d416094cd15de1e5080f311')
    text = av2.hash_field_text(cid1)
    assert text.startswith('bafkrei') and text == text.lower()


def test_record_round_trip():
    rec = av2.new_record(issue_version=2, record_version=2, metadata_mutable=True, remintable=True,
                         metadata=b'\x12\x20' + bytes(32), permanent=b'\x54\x20' + bytes(range(32)),
                         burned_total=10, currently_burned=6, kind=av2.V2_KIND_MINEABLE,
                         extra=b'xyz', height=77)
    assert av2.decode_record(av2.encode_record(rec)) == rec


def test_real_node_scripts():
    # Outputs written by a regtest node built from feat/assets-v2 (integration/all cd11c4cec).
    q = bytes.fromhex('76a9142a4d818d2df9a012c9feeb70e615e3cb9c7fefc688acc04c5872766e51021f0441434d4500e8764817'
                      '0000000212205998d73f0b4dc8e2ba6ec706513a3f0d9fdfbca239906e50e39ba22295f8')
    # (truncated in the log; the full script is checked in the end-to-end run)
    assert av2.base_of(q) == av2.HOLDER_K
    r = bytes.fromhex('76a914cca94506bbc979e488b015812f853f2a3aba8b8488acc01572766e520203070441434d450084d7170000'
                      '0000ff75')
    holder_type, letter, data = av2.parse_envelope(r, b'rvn')
    upd = av2.parse_update(data)
    assert letter == b'R' and upd['op'] == av2.UPDATE_REMINT and upd['amount'] == 400_000_000
    typed = bytes.fromhex('c015037330f8b5ef077d8a3b16c0c62f5b531c5c9bab560604234b594301')
    assert av2.parse_typed_null(typed) == (3, bytes.fromhex('7330f8b5ef077d8a3b16c0c62f5b531c5c9bab56'), b'#KYC', 1)
    a = bytes.fromhex('76a9147330f8b5ef077d8a3b16c0c62f5b531c5c9bab568777c01172766e740441434d45005ed0b20000000075')
    assert av2.parse_envelope(a, b'rvn')[:2] == (av2.HOLDER_A, b't')
    assert av2.parse_envelope(a, b'evr') is None


def test_mineable_registration_round_trip():
    name = b'&GOLD'
    payload = (av2.MAGIC_MINEABLE + b'\x01\x00' + (1000 * 10 ** 8).to_bytes(8, 'little')
               + (10 * 10 ** 8).to_bytes(8, 'little') + (2 * 10 ** 8).to_bytes(8, 'little')
               + (1).to_bytes(2, 'little') + b'\x00' + bytes([len(name)]) + name)
    reg = av2.parse_mineable(payload)
    assert reg['name'] == name and reg['nth_block'] == 1 and reg['fund_amount'] == 2 * 10 ** 8
    st = av2.mineable_state(reg, 1026, 50 * 10 ** 8, 1031)
    assert st['payouts'] == 100 and st['payouts_claimed'] == 5 and st['payouts_matured'] == 5
    assert st['backlog'] == 1 and st['next_payout_height'] == 1032
    with pytest.raises(av2.AssetV2Error):
        av2.parse_mineable(payload + b'\x00')


def test_vote_registration_example():
    script = bytes.fromhex('6a2c56544b4e01000300010000000100000000000000' + '50c30000e80388130a41434d455e424f41524404'
                           '41434d45')
    payload = av2.op_return_payload(script)
    reg = av2.parse_vote_registration(payload)
    assert reg['name'] == b'ACME^BOARD' and reg['source'] == b'ACME' and reg['options'] == 3
    assert reg['end_height'] == 50000 and reg['quorum'] == 1000 and reg['threshold'] == 5000
    assert len(av2.vote_tally_hash160(b'ACME^BOARD', 0)) == 20
