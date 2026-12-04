'''Round 4 (protocol 1.15): vault proposals and ballots, phase-1 votes, names.'''

import struct

import pytest

from electrumx.lib import assets_r4 as r4
from electrumx.lib import assets_v2 as av2


def _vault(**kw):
    mint = {'flags': 0, 'units': 0, 'amount': 1000, 'fund': 0, 'reserve': 0, 'period': 0,
            'rate': 0, 'fixed': 0, 'interest_script': b'', 'quorum_min': 1000,
            'threshold_min': 5000}
    st = av2.new_vault_state(mint, 100)
    st.update(kw)
    return st


# ---------------------------------------------------------------- vault state format 2

def test_vault_state_round_trip_format2():
    st = _vault(epoch=3, proposal=b'\x11' * 32, prop_height=120, snap_height=130,
                end_height=400, quorum=2000, threshold=6000, action_hash=b'\x22' * 32,
                yes=10, no=5, abstain=1, executed=True, snap_epoch=3, snap_c=900)
    b = av2.encode_vault_state(st)
    assert b[0] == 2
    assert av2.decode_vault_state(b) == st


def test_vault_state_reads_format1():
    st = _vault()
    b = bytearray(av2.encode_vault_state(st))
    b[0] = 1
    tail = struct.calcsize(av2._VAULT_PROP) + 4
    old = bytes(b[:-tail])
    got = av2.decode_vault_state(old)
    assert got['epoch'] == 0 and got['proposal'] == b'' and got['total'] == 1000


def test_before_circulating_change_snapshots_once():
    st = _vault(epoch=1, proposal=b'\x01' * 32, snap_height=150)
    av2.vault_before_circulating_change(st, 150)        # at S: nothing
    assert st['snap_epoch'] == 0
    av2.vault_before_circulating_change(st, 151)
    assert (st['snap_epoch'], st['snap_c']) == (1, 1000)
    st['total'] = 5000
    av2.vault_before_circulating_change(st, 152)
    assert st['snap_c'] == 1000


# ---------------------------------------------------------------- holders and tallies

def test_change_holder_and_weight():
    st = _vault(epoch=2, proposal=b'\x01' * 32, snap_height=10)
    h = r4.decode_holder(None)
    h = r4.change_holder(st, h, 100, 5)                 # before S: no snapshot
    assert h['snap_epoch'] == 0 and h['balance'] == 100
    h = r4.change_holder(st, h, -40, 11)                # first change above S keeps 100
    assert (h['snap_epoch'], h['snap_balance'], h['balance']) == (2, 100, 60)
    h = r4.change_holder(st, h, 500, 12)
    assert r4.holder_weight(h, 2) == 100
    assert r4.holder_weight(h, 3) == 560
    assert r4.decode_holder(r4.encode_holder(h)) == h


def test_proposal_passed_integers():
    st = _vault(proposal=b'\x01' * 32, quorum=5000, threshold=6000, yes=60, no=40, abstain=0)
    assert r4.proposal_passed(st, 200)                  # cast 100 = 50% of 200
    assert not r4.proposal_passed(st, 201)
    st['threshold'] = 6001
    assert not r4.proposal_passed(st, 200)
    st.update(threshold=0, yes=0, no=0, abstain=5)
    assert not r4.proposal_passed(st, 0)                # yes must be > 0


def test_proposal_binding_rules():
    st = _vault()
    p = {'bits': 1, 'snapshot': 200, 'end': 260, 'quorum': 1000, 'threshold': 5000}
    assert r4.proposal_binding(st, p, 200, True)
    assert not r4.proposal_binding(st, p, 200, False)
    assert not r4.proposal_binding(st, dict(p, snapshot=199), 200, True)
    assert not r4.proposal_binding(st, dict(p, end=259), 200, True)
    assert not r4.proposal_binding(st, dict(p, end=200 + 60 + 525601), 200, True)
    assert not r4.proposal_binding(st, dict(p, quorum=999), 200, True)
    assert not r4.proposal_binding(st, dict(p, bits=3), 200, True)
    st.update(proposal=b'\x01' * 32, end_height=200)
    assert not r4.proposal_binding(st, p, 200, True)    # still open at its end height
    assert r4.proposal_binding(st, dict(p, snapshot=201, end=261), 201, True)


def test_proposal_view_states():
    st = _vault(epoch=1, proposal=bytes(range(32)), prop_height=100, snap_height=110,
                end_height=200, quorum=0, threshold=5000, action_hash=b'\xaa' * 32,
                yes=10, no=0, abstain=0)
    assert r4.proposal_view(st, 10, 168)['state'] == 'waiting'
    assert r4.proposal_view(st, 10, 169)['state'] == 'voting'
    v = r4.proposal_view(st, 10, 200)
    assert v['state'] == 'closed' and v['executable'] and v['passed']
    assert v['txid'] == bytes(range(32))[::-1].hex()
    assert v['voting_starts'] == 170
    assert r4.proposal_view(st, 10, 200 + 525600)['state'] == 'expired'
    st['executed'] = True
    assert r4.proposal_view(st, 10, 300)['state'] == 'executed'
    rec, elig = r4.decode_proposal_record(r4.encode_proposal_record(st, 77))
    assert elig == 77 and all(rec[k] == st[k] for k in r4.PROPOSAL_KEYS)


# ---------------------------------------------------------------- signatures

SIG = bytes.fromhex('3006020101020101') + b'\x01'


def test_signature_shape_and_signed_all():
    assert r4.is_signature_shape(SIG)
    pub = b'\x02' + b'\x11' * 32
    ss = bytes([len(SIG)]) + SIG + bytes([len(pub)]) + pub
    assert r4.signed_all(ss)
    bad = SIG[:-1] + b'\x81'                            # ANYONECANPAY
    assert not r4.signed_all(bytes([len(bad)]) + bad + bytes([len(pub)]) + pub)
    assert not r4.signed_all(bytes([len(pub)]) + pub)   # no signature
    assert not r4.signed_all(b'\x76' + bytes([len(SIG)]) + SIG)   # not push-only
    assert r4.signed_all(b'\x50' + bytes([len(SIG)]) + SIG)       # OP_RESERVED is push-only
    assert r4.signed_all(b'', [SIG])                    # witness


def test_holder_candidates():
    pub = b'\x03' + b'\x22' * 32
    ss = bytes([len(SIG)]) + SIG + bytes([len(pub)]) + pub
    cands = r4.holder_candidates(ss)
    h = r4.hash160(pub)
    assert cands[0] == (av2.HOLDER_K, h, av2.base_script(av2.HOLDER_K, h))
    assert cands[1][0] == av2.HOLDER_S


# ---------------------------------------------------------------- AV payloads

def _proposal(asset=b'ASSET', bits=0x01, snap=10, end=100, q=0, t=5000):
    return b'AV\x01\x01' + bytes([bits]) + struct.pack('<IIHH', snap, end, q, t) + b'\x33' * 32 + asset


def test_av_payloads():
    d = _proposal(b'^VLT')
    p = r4.decode_av_proposal(d)
    assert p['name'] == b'^VLT' and p['snapshot'] == 10 and p['end'] == 100
    script = b'\x6a' + bytes([len(d)]) + d
    assert r4.vote_payload(script) == d
    assert r4.vote_payload(b'\x6a\x4c' + bytes([len(d)]) + d) is None   # not minimal
    b = b'AV\x01\x02' + b'\x44' * 32 + b'\x55' * 8 + struct.pack('<H', 0xffff)
    assert r4.decode_av_ballot(b) == (b'\x44' * 32, b'\x55' * 8, 0xffff)


def test_phase1_proposal_and_choices():
    p = r4.decode_phase1_proposal(_proposal(bits=0x02), 'rvn')     # 3 options, single
    assert p['options'] == 3 and not p['approval']
    assert r4.phase1_choice_json(p, 2) == 2
    assert r4.phase1_choice_json(p, 3) == 'invalid'
    assert r4.phase1_choice_json(p, 0xffff) == 'abstain'
    a = r4.decode_phase1_proposal(_proposal(bits=0x12), 'rvn')     # approval
    assert r4.phase1_choice_json(a, 0b101) == [0, 2]
    assert r4.phase1_choice_json(a, 0) == 'abstain'
    assert r4.phase1_choice_json(a, 0b1000) == 'invalid'
    assert r4.decode_phase1_proposal(_proposal(bits=0x00), 'rvn') is None   # one option
    assert r4.decode_phase1_proposal(_proposal(asset=b'RVN'), 'rvn') is None
    assert r4.decode_phase1_proposal(_proposal(asset=b'EVR'), 'evr') is None
    assert r4.decode_phase1_proposal(_proposal(asset=b'ASSET#'), 'rvn')['asset'] == 'ASSET#'
    assert r4.decode_phase1_proposal(_proposal(asset=b'ASSET!'), 'rvn') is None
    assert r4.decode_phase1_proposal(_proposal(snap=100, end=100), 'rvn') is None


def test_phase1_window_and_view():
    p = r4.decode_phase1_proposal(_proposal(snap=10, end=100), 'rvn')
    assert r4.phase1_window_error(5, p) is None
    assert r4.phase1_first_height(5, p) == 70
    assert r4.phase1_window_error(50, p) == 'ends-before-voting-opens'
    v = r4.phase1_proposal_view(b'\x01' * 32, 5, 'ab', True, p, 69)
    assert v['status'] == 'pending' and v['final_height'] == 160
    assert r4.phase1_proposal_view(b'\x01' * 32, 5, 'ab', True, p, 70)['status'] == 'open'
    assert r4.phase1_proposal_view(b'\x01' * 32, 5, 'ab', True, p, 100)['status'] == 'closed'
    assert r4.phase1_proposal_view(b'\x01' * 32, 5, 'ab', True, p, 160)['status'] == 'final'
    assert r4.phase1_proposal_view(b'\x01' * 32, 50, 'ab', True, p, 160)['error'] == 'ends-before-voting-opens'


def test_owner_tokens_and_votable():
    assert r4.owner_token_of_vote_asset('$RES') == 'RES!'
    assert r4.owner_token_of_vote_asset('ABC#') == 'ABC!'
    assert r4.owner_token_of_vote_asset('#QUAL') is None
    for name in ('ABC', 'ABC/SUB', '$ABC', '#ABC', '#ABC/#SUB', 'ABC#'):
        assert r4.is_votable_asset(name, 'rvn'), name
    for name in ('AB', 'ABC!', '^ABC', 'ABC~X', '.ABC', 'A..BC', 'A' * 31):
        assert not r4.is_votable_asset(name, 'rvn'), name


# ---------------------------------------------------------------- names

def test_parse_name():
    assert r4.parse_name(' alice.rvn ', '.RVN', 'rvn') == 'ALICE.RVN'
    assert r4.parse_name('alice.rvn/mail', '.RVN', 'rvn') == 'ALICE.RVN/MAIL'
    with pytest.raises(r4.NameError_, match='names end in .RVN'):
        r4.parse_name('alice', '.RVN', 'rvn')
    with pytest.raises(r4.NameError_, match='no _ at either end'):
        r4.parse_name('_alice.rvn', '.RVN', 'rvn')
    with pytest.raises(r4.NameError_, match='at most 26 characters'):
        r4.parse_name('A' * 27 + '.RVN', '.RVN', 'rvn')
    with pytest.raises(r4.NameError_, match='look like it; the text looks like ALICE.RVN'):
        r4.parse_name('аlice.rvn', '.RVN', 'rvn')
    assert r4.parse_name('bob.evr', '.EVR', 'evr') == 'BOB.EVR'
    assert r4.is_name_owner_token('ALICE.RVN!', '.RVN', 'rvn')
    assert not r4.is_name_owner_token('ALICE!', '.RVN', 'rvn')


def test_skeleton_and_variants():
    assert r4.skeleton('RNO1') == 'MOI'
    assert r4.skeleton('VV') == 'W'
    v, trunc = r4.confusable_variants('BOB')
    assert not trunc and '8OB' in v and 'B0B' in v and 'BOB' not in v
    v, trunc = r4.confusable_variants('OOOOOOOOOO', 512)
    assert trunc and len(v) == 512
    names, _ = r4.confusable_candidates('BOB.RVN/MAIL', '.RVN')
    assert 'B0B.RVN/MAIL' in names and 'BOB.RVN/MA1L' in names


def test_records():
    to_addr = lambda k, h: f'{k}:{h.hex()}'
    rec_bytes = (b'NMR\x01' + b'\x01\x15\x00' + b'\x07' * 20 + b'\x02\x07BTC:abc'
                 + b'\x03\x20' + b'\x09' * 32 + b'\x09\x00')
    rec, err = r4.decode_record(rec_bytes, to_addr)
    assert err is None
    assert rec == {'address': '0:' + '07' * 20, 'xaddr': {'BTC': 'abc'}, 'txid': '09' * 32,
                   'unknown_entry_types': [9]}
    assert r4.decode_record(b'NMR\x02', to_addr) == (None, 'record version 2 not known')
    assert r4.decode_record(b'NMR\x01\x01', to_addr) == (None, 'entry cut short')
    assert r4.decode_record(b'NMR\x01\x01\x05\x00', to_addr) == (None, 'entry longer than the record')
    two = b'NMR\x01' + (b'\x01\x15\x00' + b'\x07' * 20) * 2
    assert r4.decode_record(two, to_addr) == (None, 'two address entries')
    script = b'\x6a' + bytes([len(rec_bytes)]) + rec_bytes
    assert r4.record_payload(script) == rec_bytes
    st = r4.record_from_tx(1, rec_bytes, 1, False, True, False, to_addr)
    assert st[0] == r4.RS_NOT_SELF and 'another address' in st[1]
    assert r4.record_from_tx(2, rec_bytes, 1, False, True, True, to_addr)[0] == r4.RS_AMBIGUOUS
    assert r4.record_from_tx(1, rec_bytes, 2, False, True, True, to_addr)[0] == r4.RS_AMBIGUOUS
    assert r4.record_from_tx(1, rec_bytes, 1, False, False, False, to_addr)[1].startswith('the owner token was created')
    assert r4.record_from_tx(1, rec_bytes, 1, False, True, True, to_addr)[0] == r4.RS_VALID
    assert r4.record_from_tx(0, None, 1, False, True, True, to_addr)[0] == r4.RS_NONE


def test_name_state_round_trip():
    b = r4.encode_name_state(b'\x01' * 32, 3, 77, 1, b'\x02' * 20, r4.RS_BAD, 'bad address entry', b'NMR')
    d = r4.decode_name_state(b)
    assert (d['idx'], d['height'], d['holder_type'], d['status'], d['detail'], d['payload']) == \
        (3, 77, 1, r4.RS_BAD, 'bad address entry', b'NMR')


# ---------------------------------------------------------------- payload version 2 (asset-voting.md section 10)

def _vectors():
    import json
    import os
    with open(os.path.join(os.path.dirname(__file__), '..', 'data', 'asset_vote_vectors.json')) as f:
        return json.load(f)


def test_phase1_payload_vectors():
    '''The node's payload rows (src/test/data/asset_vote_vectors.json of feat/qt-voting-v2), versions 1 and 2.'''
    checked = 0
    for row in _vectors()['payloads']:
        d = r4.vote_payload(bytes.fromhex(row['script']))
        p = r4.decode_phase1_proposal(d, 'rvn') if d else None
        b = r4.decode_phase1_ballot(d) if d else None
        if row['proposal']:
            exp = row['proposal']
            assert p is not None, row['name']
            assert p['version'] == exp.get('version', 1), row['name']
            assert (p['options'], p['snapshot'], p['end'], p['quorum'], p['threshold'], p['asset']) == \
                (exp['options'], exp['snapshot_height'], exp['end_height'], exp['quorum'], exp['threshold'],
                 exp['asset_name']), row['name']
            assert p['doc_hash'].hex() == exp['document_hash'], row['name']
        else:
            assert p is None, row['name']
        if row['ballot']:
            exp = row['ballot']
            assert b == (bytes.fromhex(exp['proposal'])[::-1], bytes.fromhex(exp['snapshot_tag']), exp['choice'],
                         exp.get('version', 1)), row['name']
        else:
            assert b is None, row['name']
        checked += 1
    assert checked >= 29


def test_phase1_version_2_view_and_holders():
    v2 = b'AV\x02\x01' + _proposal()[4:]
    p = r4.decode_phase1_proposal(v2, 'rvn')
    assert p['version'] == 2
    assert r4.phase1_proposal_view(b'\x01' * 32, 5, 'ab', False, p, 70)['version'] == 2
    assert r4.phase1_proposal_view(b'\x01' * 32, 5, 'ab', False,
                                   r4.decode_phase1_proposal(_proposal(), 'rvn'), 70)['version'] == 1
    assert r4.decode_phase1_proposal(b'AV\x03\x01' + _proposal()[4:], 'rvn') is None
    # A P2AH spend: one push of the preimage; version 2 adds the token-controlled candidate
    pre = b'\x51' + b'\x05ABCD!'
    ss = bytes([len(pre)]) + pre
    h = r4.hash160(pre)
    assert [c[0] for c in r4.av_holder_candidates(ss, 1)] == [av2.HOLDER_K, av2.HOLDER_S]
    c = r4.av_holder_candidates(ss, 2)
    assert c[-1] == (av2.HOLDER_A, h, av2.base_script(av2.HOLDER_A, h))
    assert av2.base_script(av2.HOLDER_A, h) == b'\x76\xa9\x14' + h + b'\x87\x77'
