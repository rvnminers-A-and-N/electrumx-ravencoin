# Copyright (c) 2026, the Ravencoin and Evrmore developers
#
# All rights reserved.
#
# The MIT License (MIT)
#
# Permission is hereby granted, free of charge, to any person obtaining
# a copy of this software and associated documentation files (the
# "Software"), to deal in the Software without restriction, including
# without limitation the rights to use, copy, modify, merge, publish,
# distribute, sublicense, and/or sell copies of the Software, and to
# permit persons to whom the Software is furnished to do so, subject to
# the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
# LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
# OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
# WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

'''Round 4 (protocol 1.15): binding vault proposals and ballots, phase-1 asset votes, names.

Pure functions of bytes, the same on Ravencoin and Evrmore. The rules are the node's:
  - vault votes: vault-assets spec section 9 (VaultProcessTx steps 3 and 4, VaultToJSON);
  - phase-1 votes: doc/asset-voting.md on feat/asset-voting (sections 1 to 3);
  - names: names-spec.md (ParseName, Skeleton, records C-1 to C-5).
'''

import hashlib
import re
import struct

from electrumx.lib import assets_v2 as av2

VAULT_VOTE_DELAY = 60
VAULT_MAX_VOTE_WINDOW = 525_600
VAULT_EXECUTE_EXPIRY = 525_600
VAULT_MAX_BP = 10_000
OWNER_AMOUNT = 100_000_000
CHOICE_ABSTAIN = 0xffff

AV_MAGIC = b'AV'
VOTE_MATURITY = 60
MAX_VOTE_SPAN = 525_600
AV_PROPOSAL_HEADER = 49
AV_MAX_PAYLOAD = 80
AV_BALLOT_SIZE = 46


def hash160(b: bytes) -> bytes:
    return hashlib.new('ripemd160', hashlib.sha256(b).digest()).digest()


# ------------------------------------------------------------------------------- payloads

def vote_payload(script: bytes):
    '''The data of OP_RETURN + one minimal push of an AV payload (4 to 80 bytes), else None
    (GetVotePayload; the vault code's SingleReturnPush with fMinimal is the same test).'''
    data = av2.op_return_payload(script)
    if data is None or len(data) < 4 or len(data) > AV_MAX_PAYLOAD or data[:2] != AV_MAGIC:
        return None
    return data


def decode_av_proposal(d: bytes):
    '''DecodeAVProposal (vault code): the raw fields, no validity check.'''
    if len(d) < 50 or len(d) > 80 or d[:2] != AV_MAGIC or d[2] != 1 or d[3] != 1:
        return None
    snap, end, quorum, threshold = struct.unpack('<IIHH', d[5:17])
    return {'bits': d[4], 'snapshot': snap, 'end': end, 'quorum': quorum,
            'threshold': threshold, 'doc_hash': d[17:49], 'name': d[49:]}


def decode_av_ballot(d: bytes):
    '''DecodeAVBallot: (proposal txid internal, 8-byte snapshot tag, choice) or None.'''
    if len(d) != AV_BALLOT_SIZE or d[:2] != AV_MAGIC or d[2] != 1 or d[3] != 2:
        return None
    return d[4:36], d[36:44], struct.unpack('<H', d[44:46])[0]


# ------------------------------------------------------------------------------- signatures

def script_pushes(script_sig: bytes):
    '''The pushes of a push-only scriptSig (opcodes up to OP_16), or None.'''
    out, pos = [], 0
    n = len(script_sig)
    while pos < n:
        op = script_sig[pos]
        if op == 0:
            out.append(b'')
            pos += 1
        elif op <= 0x4e:
            if op <= 75:
                ln, start = op, pos + 1
            elif op == 0x4c:
                if pos + 2 > n:
                    return None
                ln, start = script_sig[pos + 1], pos + 2
            elif op == 0x4d:
                if pos + 3 > n:
                    return None
                ln, start = struct.unpack('<H', script_sig[pos + 1:pos + 3])[0], pos + 3
            else:
                if pos + 5 > n:
                    return None
                ln, start = struct.unpack('<I', script_sig[pos + 1:pos + 5])[0], pos + 5
            if start + ln > n:
                return None
            out.append(script_sig[start:start + ln])
            pos = start + ln
        elif op <= 0x60:
            # OP_1NEGATE, OP_RESERVED, OP_1 .. OP_16: IsPushOnly accepts them; GetOp gives no data
            out.append(b'')
            pos += 1
        else:
            return None
    return out


def is_signature_shape(sig: bytes) -> bool:
    '''BIP66 DER shape plus one hash type byte (IsSignatureShape / LooksLikeSignature).'''
    if len(sig) < 9 or len(sig) > 73:
        return False
    if sig[0] != 0x30 or sig[1] != len(sig) - 3:
        return False
    len_r = sig[3]
    if 5 + len_r >= len(sig):
        return False
    len_s = sig[5 + len_r]
    if len_r + len_s + 7 != len(sig):
        return False
    if sig[2] != 0x02 or len_r == 0 or sig[4] & 0x80:
        return False
    if len_r > 1 and sig[4] == 0 and not sig[5] & 0x80:
        return False
    if sig[len_r + 4] != 0x02 or len_s == 0 or sig[len_r + 6] & 0x80:
        return False
    if len_s > 1 and sig[len_r + 6] == 0 and not sig[len_r + 7] & 0x80:
        return False
    return True


def signed_all(script_sig: bytes, witness=()) -> bool:
    '''Asset voting section 3: push-only, at least one signature, every signature ALL only.'''
    pushes = script_pushes(script_sig)
    if pushes is None:
        return False
    pushes = pushes + [bytes(w) for w in (witness or ())]
    n = 0
    for item in pushes:
        if not is_signature_shape(item):
            continue
        if item[-1] != 0x01:
            return False
        n += 1
    return n > 0


def assetauth_spend_hash(script_sig: bytes):
    '''The hash160 of the preimage a token-controlled (P2AH) input pushes, or None. A P2AH
    scriptSig is one push of the preimage m || n || names (P-2).'''
    pushes = script_pushes(script_sig)
    if not pushes or len(pushes) != 1:
        return None
    try:
        av2.parse_assetauth_preimage(pushes[0])
    except av2.AssetV2Error:
        return None
    return hash160(pushes[0])


def holder_candidates(script_sig: bytes):
    '''Scripts that a push-only scriptSig can spend with a holder: the P2PKH script of its
    last push (a public key) and the P2SH script of its last push (a redeem script). The
    caller keeps the one whose hashX is the spent coin's.'''
    pushes = script_pushes(script_sig)
    if not pushes or not pushes[-1]:
        return []
    h = hash160(pushes[-1])
    return [(av2.HOLDER_K, h, av2.base_script(av2.HOLDER_K, h)),
            (av2.HOLDER_S, h, av2.base_script(av2.HOLDER_S, h))]


# ------------------------------------------------------------------------------- vault holders

def encode_holder(h: dict) -> bytes:
    return struct.pack('<qIqIH', h['balance'], h['snap_epoch'], h['snap_balance'],
                       h['ballot_epoch'], h['choice'])


def decode_holder(b) -> dict:
    if not b:
        return {'balance': 0, 'snap_epoch': 0, 'snap_balance': 0, 'ballot_epoch': 0, 'choice': 0}
    bal, se, sb, be, ch = struct.unpack('<qIqIH', b)
    return {'balance': bal, 'snap_epoch': se, 'snap_balance': sb, 'ballot_epoch': be, 'choice': ch}


def holder_is_empty(h: dict) -> bool:
    return not (h['balance'] or h['snap_epoch'] or h['snap_balance'] or h['ballot_epoch'] or h['choice'])


def holder_weight(h: dict, epoch: int) -> int:
    return h['snap_balance'] if h['snap_epoch'] == epoch else h['balance']


def change_holder(st: dict, h: dict, delta: int, height: int) -> dict:
    '''ChangeHolder (VV-4): the first change above S in an epoch keeps the balance before it.'''
    h = dict(h)
    if st['proposal'] and height > st['snap_height'] and h['snap_epoch'] != st['epoch']:
        h['snap_epoch'] = st['epoch']
        h['snap_balance'] = h['balance']
    h['balance'] += delta
    return h


def snapshot_circulating(st: dict) -> int:
    if st['snap_epoch'] == st['epoch'] and st['epoch'] != 0:
        return st['snap_c']
    return av2.vault_circulating(st)


def eligible_supply(st: dict, burn_weights: int) -> int:
    '''VV-6: C after block S minus the snapshot weights of the burn addresses.'''
    return max(snapshot_circulating(st) - burn_weights, 0)


def proposal_passed(st: dict, eligible: int) -> bool:
    '''CVaultState::ProposalPassed (VV-7), exact integers.'''
    cast = st['yes'] + st['no'] + st['abstain']
    if not st['proposal'] or cast <= 0 or st['yes'] <= st['no'] or st['yes'] <= 0:
        return False
    if cast * VAULT_MAX_BP < max(eligible, 0) * st['quorum']:
        return False
    if st['yes'] * VAULT_MAX_BP < (st['yes'] + st['no']) * st['threshold']:
        return False
    return True


def has_open_proposal(st: dict, height: int) -> bool:
    return bool(st['proposal']) and height <= st['end_height']


def proposal_binding(st: dict, p: dict, height: int, official: bool) -> bool:
    '''VV-1 as VaultProcessTx step 3 (the vault exists and the name is a vault name).'''
    v = p['snapshot'] + VAULT_VOTE_DELAY
    return (official and p['bits'] == 0x01 and p['snapshot'] >= height and p['end'] >= v
            and p['end'] - v <= VAULT_MAX_VOTE_WINDOW and p['end'] < 0x80000000
            and st['quorum_min'] <= p['quorum'] <= VAULT_MAX_BP
            and st['threshold_min'] <= p['threshold'] <= VAULT_MAX_BP
            and not has_open_proposal(st, height))


PROPOSAL_KEYS = ('epoch', 'proposal', 'prop_height', 'snap_height', 'end_height', 'quorum',
                 'threshold', 'action_hash', 'yes', 'no', 'abstain', 'executed')


def encode_proposal_record(st: dict, eligible: int) -> bytes:
    '''A binding proposal frozen when the next one starts (list_proposals).'''
    return (st['proposal'] + st['action_hash']
            + struct.pack('<IIIIHHqqqBq', st['epoch'], st['prop_height'], st['snap_height'],
                          st['end_height'], st['quorum'], st['threshold'], st['yes'], st['no'],
                          st['abstain'], int(st['executed']), eligible))


def decode_proposal_record(b: bytes):
    st = {'proposal': b[:32], 'action_hash': b[32:64]}
    (st['epoch'], st['prop_height'], st['snap_height'], st['end_height'], st['quorum'],
     st['threshold'], st['yes'], st['no'], st['abstain'], executed,
     eligible) = struct.unpack('<IIIIHHqqqBq', b[64:])
    st['executed'] = bool(executed)
    return st, eligible


def proposal_view(st: dict, eligible: int, tip: int) -> dict:
    '''The proposal object of VaultToJSON, amounts as integers.'''
    nxt = tip + 1
    passed = proposal_passed(st, eligible)
    if nxt < st['snap_height'] + VAULT_VOTE_DELAY:
        state = 'waiting'
    elif nxt <= st['end_height']:
        state = 'voting'
    elif st['executed']:
        state = 'executed'
    elif nxt > st['end_height'] + VAULT_EXECUTE_EXPIRY:
        state = 'expired'
    else:
        state = 'closed'
    return {
        'txid': st['proposal'][::-1].hex(), 'epoch': st['epoch'], 'height': st['prop_height'],
        'snapshot_height': st['snap_height'],
        'voting_starts': st['snap_height'] + VAULT_VOTE_DELAY, 'end_height': st['end_height'],
        'quorum': st['quorum'], 'threshold': st['threshold'],
        'action_hash': st['action_hash'].hex(),           # HexStr: payload byte order
        'yes': st['yes'], 'no': st['no'], 'abstain': st['abstain'], 'eligible': eligible,
        'passed': passed, 'executed': st['executed'],
        'executable': (not st['executed'] and passed and nxt > st['end_height']
                       and nxt <= st['end_height'] + VAULT_EXECUTE_EXPIRY),
        'state': state,
    }


def vault_choice_name(choice: int):
    return {0: 'yes', 1: 'no', CHOICE_ABSTAIN: 'abstain'}.get(choice)


# ------------------------------------------------------------------------------- asset names

_ROOT_CHARS = re.compile(r'^[A-Z0-9._]{3,}$')
_SUB_CHARS = re.compile(r'^[A-Z0-9._]+$')
_DOUBLE_PUNCT = re.compile(r'^.*[._]{2,}.*$')
_LEAD_PUNCT = re.compile(r'^[._].*$')
_TRAIL_PUNCT = re.compile(r'^.*[._]$')
_UNIQUE_IND = re.compile(r'^[^^~#!]+#[^~#!/]+$')
_MSG_IND = re.compile(r'^[^^~#!]+~[^~#!/]+$')
_OWNER_IND = re.compile(r'^[^^~#!]+!$')
_VOTE_IND = re.compile(r'^[^^~#!]+\^[^~#!/]+$')
_QUAL_IND = re.compile(r'^#[A-Z0-9._]{3,}$')
_SUBQUAL_IND = re.compile(r'^#[A-Z0-9._]+/#[A-Z0-9._]+$')
_RESTR_IND = re.compile(r'^\$[A-Z0-9._]{3,}$')
_QUAL_CHARS = re.compile(r'#[A-Z0-9._]{3,}$')
_SUBQUAL_CHARS = re.compile(r'#[A-Z0-9._]+$')
_QUAL_LEAD_PUNCT = re.compile(r'^[#$][._].*$')
MAX_NAME_LENGTH = 31

RESERVED = {
    'rvn': {'RVN', 'RAVEN', 'RAVENCOIN', '#RVN', '#RAVEN', '#RAVENCOIN'},
    'evr': {p + n for p in ('', '#') for n in (
        'EVR', 'EVER', 'EVRMORE', 'EVERMORE', 'EVRMORECOIN', 'EVERMORECOIN', 'EVRS', 'EVERS',
        'EVRMORES', 'EVERMORES', 'EVRMORECOINS', 'EVERMORECOINS', 'RVN', 'RAVEN', 'RAVENCOIN',
        'RVNS', 'RAVENS', 'RAVENCOINS')},
}


def _root_ok(name, chain):
    return (bool(_ROOT_CHARS.match(name)) and not _DOUBLE_PUNCT.match(name)
            and not _LEAD_PUNCT.match(name) and not _TRAIL_PUNCT.match(name)
            and name not in RESERVED[chain])


def _sub_ok(name):
    return (bool(_SUB_CHARS.match(name)) and not _DOUBLE_PUNCT.match(name)
            and not _LEAD_PUNCT.match(name) and not _TRAIL_PUNCT.match(name))


def _before_tag_ok(name, chain):
    parts = name.split('/')
    return _root_ok(parts[0], chain) and all(_sub_ok(p) for p in parts[1:])


def _qual_ok(name, chain):
    return (bool(_QUAL_CHARS.match(name)) and not _DOUBLE_PUNCT.match(name)
            and not _QUAL_LEAD_PUNCT.match(name) and not _TRAIL_PUNCT.match(name)
            and name not in RESERVED[chain])


def _subqual_ok(name):
    return (bool(_SUBQUAL_CHARS.match(name)) and not _DOUBLE_PUNCT.match(name)
            and not _QUAL_LEAD_PUNCT.match(name) and not _TRAIL_PUNCT.match(name))


def asset_type(name: str, chain: str):
    '''IsAssetNameValid's type, for the kinds votes and names care about: 'root', 'sub',
    'restricted', 'qualifier', 'sub_qualifier', 'other' (valid, another kind) or None.'''
    if len(name) > 40:
        return None
    if _UNIQUE_IND.match(name) or _MSG_IND.match(name) or _OWNER_IND.match(name) \
            or _VOTE_IND.match(name) or name[:1] == '^':
        return 'other'
    if _QUAL_IND.match(name) or _SUBQUAL_IND.match(name):
        if len(name) > MAX_NAME_LENGTH:
            return None
        parts = name.split('/')
        if not _qual_ok(parts[0], chain) or not all(_subqual_ok(p) for p in parts[1:]):
            return None
        return 'sub_qualifier' if len(parts) > 1 else 'qualifier'
    if _RESTR_IND.match(name):
        if len(name) > MAX_NAME_LENGTH or not _root_ok(name[1:], chain):
            return None
        return 'restricted'
    if len(name) > MAX_NAME_LENGTH - 1:
        return None
    if '/' not in name and len(name) < 3:
        return None
    if not _before_tag_ok(name, chain):
        return None
    return 'sub' if '/' in name else 'root'


def is_votable_asset(name: str, chain: str) -> bool:
    if name.endswith('#'):
        return asset_type(name[:-1], chain) in ('root', 'sub')
    return asset_type(name, chain) in ('root', 'sub', 'restricted', 'qualifier', 'sub_qualifier')


def owner_token_of_vote_asset(name: str):
    '''IsOfficial: the owner token of a vote's asset, or None (qualifiers have none).'''
    if name.endswith('#'):
        name = name[:-1]
    if name[:1] == '#':
        return None
    if name[:1] == '$':
        name = name[1:]
    return name + '!'


# ------------------------------------------------------------------------------- phase-1 votes

AV_VERSIONS = (1, 2)      # 2: token-controlled (P2AH) holders, in blocks with assets_v2 (asset-voting.md 10)


def av_holder_candidates(script_sig: bytes, version: int):
    '''holder_candidates plus, for a version 2 vote, the token-controlled script of the last push (a P2AH
    preimage). The caller keeps the one whose hashX is the spent coin's, and a token-controlled one only
    for a coin made with assets_v2; such an input needs no signature (asset-voting.md 10, rule 4).'''
    out = holder_candidates(script_sig)
    if version >= 2 and out:
        h = out[0][1]
        out.append((av2.HOLDER_A, h, av2.base_script(av2.HOLDER_A, h)))
    return out


def decode_phase1_proposal(payload: bytes, chain: str):
    '''DecodeProposal with Proposal::IsValid; None when invalid. 'version' is the payload version (1 or 2);
    a version 2 proposal counts only in a block with assets_v2, which the caller checks.'''
    if len(payload) < 4 or payload[:2] != AV_MAGIC or payload[2] not in AV_VERSIONS or payload[3] != 1:
        return None
    if len(payload) <= AV_PROPOSAL_HEADER or len(payload) > AV_MAX_PAYLOAD or payload[4] & 0xc0:
        return None
    snap, end, quorum, threshold = struct.unpack('<IIHH', payload[5:17])
    p = {'version': payload[2], 'options': (payload[4] & 0x0f) + 1, 'approval': bool(payload[4] & 0x10),
         'signed': bool(payload[4] & 0x20), 'snapshot': snap, 'end': end, 'quorum': quorum,
         'threshold': threshold, 'doc_hash': payload[17:49]}
    try:
        p['asset'] = payload[AV_PROPOSAL_HEADER:].decode('ascii')
    except UnicodeDecodeError:
        return None
    if not 2 <= p['options'] <= 16:
        return None
    if snap < 1 or snap > 0x7fffffff or end > 0x7fffffff or end <= snap:
        return None
    if quorum > 10000 or threshold > 10000:
        return None
    if not is_votable_asset(p['asset'], chain) or AV_PROPOSAL_HEADER + len(p['asset']) > AV_MAX_PAYLOAD:
        return None
    return p


def decode_phase1_ballot(payload: bytes):
    '''(proposal txid internal, snapshot tag, choice, version); a ballot counts only for a proposal of its version.'''
    if len(payload) != AV_BALLOT_SIZE or payload[:2] != AV_MAGIC or payload[2] not in AV_VERSIONS or payload[3] != 2:
        return None
    return payload[4:36], payload[36:44], struct.unpack('<H', payload[44:46])[0], payload[2]


def encode_phase1_proposal(p: dict, payload: bytes, height: int, official: bool) -> bytes:
    return struct.pack('<IB', height, int(official)) + payload


def phase1_first_height(height: int, p: dict) -> int:
    return max(height, p['snapshot']) + VOTE_MATURITY


def phase1_window_error(height: int, p: dict):
    first = phase1_first_height(height, p)
    if p['snapshot'] - height > MAX_VOTE_SPAN or height - p['snapshot'] > MAX_VOTE_SPAN:
        return 'snapshot-too-far-from-proposal'
    if p['end'] < first:
        return 'ends-before-voting-opens'
    if p['end'] - first > MAX_VOTE_SPAN:
        return 'voting-too-long'
    return None


def phase1_choice_valid(p: dict, choice: int) -> bool:
    abstain = (choice == 0) if p['approval'] else (choice == CHOICE_ABSTAIN)
    if abstain:
        return True
    if p['approval']:
        return (choice >> p['options']) == 0
    return choice < p['options']


def phase1_choice_json(p: dict, choice: int):
    '''ChoiceToJSON.'''
    if (choice == 0) if p['approval'] else (choice == CHOICE_ABSTAIN):
        return 'abstain'
    if not phase1_choice_valid(p, choice):
        return 'invalid'
    if not p['approval']:
        return choice
    return [i for i in range(p['options']) if (choice >> i) & 1]


def phase1_proposal_view(txid: bytes, height: int, block_hash: str, official: bool, p: dict, tip: int) -> dict:
    '''RecordToJSON of getvoteproposal.'''
    err = phase1_window_error(height, p)
    first = phase1_first_height(height, p)
    if err:
        status = 'invalid'
    elif tip < first:
        status = 'pending'
    elif tip < p['end']:
        status = 'open'
    elif tip < p['end'] + VOTE_MATURITY:
        status = 'closed'
    else:
        status = 'final'
    out = {'proposal': txid[::-1].hex(), 'height': height, 'block_hash': block_hash,
           'official': official, 'version': p.get('version', 1), 'asset_name': p['asset'], 'options': p['options'],
           'method': 'approval' if p['approval'] else 'single',
           'ballots': 'signed' if p['signed'] else 'chain',
           'snapshot_height': p['snapshot'], 'end_height': p['end'], 'quorum': p['quorum'],
           'threshold': p['threshold'], 'document_hash': p['doc_hash'].hex(),
           'first_height': first, 'final_height': p['end'] + VOTE_MATURITY, 'status': status}
    if err:
        out['error'] = err
    return out


def encode_phase1_ballot(choice: int, tag: bytes, holders) -> bytes:
    '''holders: [(holder type, hash160)].'''
    return struct.pack('<H', choice) + tag + bytes([len(holders)]) + b''.join(
        bytes([t]) + h for t, h in holders)


def decode_phase1_ballot_record(b: bytes):
    choice = struct.unpack('<H', b[:2])[0]
    tag = b[2:10]
    n = b[10]
    holders = [(b[11 + 21 * i], b[12 + 21 * i:32 + 21 * i]) for i in range(n)]
    return choice, tag, holders


# ------------------------------------------------------------------------------- names

RECORD_MAGIC = b'NMR'
RECORD_VERSION = 1
MAX_RECORD_BYTES = 80
MAX_NAME_ROOT_LENGTH = 30
MAX_CONFUSABLE_LOOKUPS = 512
RECENT_MOVE_BLOCKS = 60

_LOOKALIKE = {
    0x0410: 'A', 0x0412: 'B', 0x0415: 'E', 0x041A: 'K', 0x041C: 'M', 0x041D: 'H', 0x041E: 'O',
    0x0420: 'P', 0x0421: 'C', 0x0422: 'T', 0x0423: 'Y', 0x0425: 'X', 0x0405: 'S', 0x0406: 'I',
    0x0408: 'J', 0x04AE: 'Y', 0x04C0: 'I', 0x0417: '3',
    0x0430: 'A', 0x0432: 'B', 0x0435: 'E', 0x043A: 'K', 0x043C: 'M', 0x043D: 'H', 0x043E: 'O',
    0x0440: 'P', 0x0441: 'C', 0x0442: 'T', 0x0443: 'Y', 0x0445: 'X', 0x0455: 'S', 0x0456: 'I',
    0x0458: 'J', 0x04CF: 'L', 0x0501: 'D', 0x051B: 'Q', 0x051D: 'W',
    0x0391: 'A', 0x0392: 'B', 0x0395: 'E', 0x0396: 'Z', 0x0397: 'H', 0x0399: 'I', 0x039A: 'K',
    0x039C: 'M', 0x039D: 'N', 0x039F: 'O', 0x03A1: 'P', 0x03A4: 'T', 0x03A5: 'Y', 0x03A7: 'X',
    0x03B1: 'A', 0x03B9: 'I', 0x03BA: 'K', 0x03BD: 'V', 0x03BF: 'O', 0x03C1: 'P', 0x03C4: 'T',
    0x03C5: 'U', 0x03C7: 'X',
    0x0131: 'I', 0x0130: 'I', 0x01C0: 'L', 0x0261: 'G', 0x1E9E: 'B', 0x00DF: 'B',
    0x2160: 'I', 0x2164: 'V', 0x2169: 'X', 0x216C: 'L', 0x216D: 'C', 0x216E: 'D', 0x216F: 'M',
    0x2170: 'I', 0x2174: 'V', 0x2179: 'X', 0x217C: 'L', 0x217D: 'C', 0x217E: 'D', 0x217F: 'M',
    0x2024: '.', 0xFF0E: '.', 0x3002: '.', 0x2215: '/', 0x2044: '/', 0xFF0F: '/',
    0x2010: '_', 0x2011: '_', 0x2013: '_', 0xFF3F: '_',
}


def _trim(s: str) -> str:
    return s.strip(' \t\r\n')


def _upper_ascii(s: str) -> str:
    return ''.join(chr(ord(c) - 32) if 'a' <= c <= 'z' else c for c in s)


def is_label_text(s: str) -> bool:
    if not s or not re.fullmatch(r'[A-Z0-9_]+', s):
        return False
    return s[0] != '_' and s[-1] != '_' and '__' not in s


def ascii_lookalike(text: str):
    '''AsciiLookalike: (text, number of foreign characters), text '' when none or unmapped.'''
    out, foreign = [], 0
    for c in text:
        cp = ord(c)
        if cp < 0x80:
            out.append(c)
            continue
        foreign += 1
        if 0xFF01 <= cp <= 0xFF5E:
            out.append(chr(cp - 0xFF01 + 0x21))
            continue
        m = _LOOKALIKE.get(cp)
        if m is None:
            return '', foreign
        out.append(m)
    if not foreign:
        return '', 0
    return _upper_ascii(''.join(out)), foreign


class NameError_(Exception):
    pass


def parse_name(text: str, suffix: str, chain: str) -> str:
    '''ParseName: the canonical name, or NameError_ with the node's text.'''
    t = _trim(text)
    if any(ord(c) >= 0x80 for c in t):
        look, foreign = ascii_lookalike(t)
        if look:
            raise NameError_(f'Not a name: {foreign} character(s) are not A-Z, 0-9 or _ although '
                             f'they look like it; the text looks like {look}')
        raise NameError_('Not a name: only A-Z, 0-9, _ and one suffix are allowed')
    t = _upper_ascii(t)
    root = t.split('/')[0]
    if not (len(root) > len(suffix) and root.endswith(suffix)):
        raise NameError_(f'Not a name: names end in {suffix} (like ALICE{suffix})')
    label = root[:-len(suffix)]
    if not is_label_text(label):
        raise NameError_(f'Not a name: the part before {suffix} is A-Z, 0-9 and _ only (no dot, '
                         'no _ at either end, no __)')
    max_label = MAX_NAME_ROOT_LENGTH - len(suffix)
    if len(label) > max_label:
        raise NameError_(f'Not a name: at most {max_label} characters before {suffix}')
    if asset_type(root, chain) != 'root':
        raise NameError_(f'Not a name: {root} is not a valid root asset name')
    if len(t) > len(root):
        for part in t[len(root) + 1:].split('/'):
            if not is_label_text(part):
                raise NameError_('Not a name: each part after / is A-Z, 0-9 and _ only (no dot, '
                                 'no _ at either end, no __)')
        if asset_type(t, chain) != 'sub':
            raise NameError_(f'Not a name: {t} is not a valid sub-asset name')
    return t


def is_name_owner_token(asset: str, suffix: str, chain: str) -> bool:
    if len(asset) < 2 or not asset.endswith('!'):
        return False
    base = asset[:-1]
    try:
        return parse_name(base, suffix, chain) == base
    except NameError_:
        return False


def skeleton(text: str) -> str:
    t = _upper_ascii(text)
    out, i = [], 0
    m = {'0': 'O', '1': 'I', 'L': 'I', '5': 'S', '2': 'Z', '8': 'B', '6': 'G'}
    while i < len(t):
        if t[i:i + 2] == 'RN':
            out.append('M')
            i += 2
            continue
        if t[i:i + 2] == 'VV':
            out.append('W')
            i += 2
            continue
        out.append(m.get(t[i], t[i]))
        i += 1
    return ''.join(out)


_EXPANSIONS = {'O': ('O', '0'), 'I': ('I', '1', 'L'), 'S': ('S', '5'), 'Z': ('Z', '2'),
               'B': ('B', '8'), 'G': ('G', '6'), 'M': ('M', 'RN'), 'W': ('W', 'VV')}


def confusable_variants(label: str, nmax: int = MAX_CONFUSABLE_LOOKUPS):
    '''ConfusableVariants: (labels with the same skeleton, in the node's order, truncated).'''
    self_ = _upper_ascii(label)
    skel = skeleton(self_)
    out = []
    truncated = False

    def expand(pos, cur):
        nonlocal truncated
        if truncated:
            return
        if pos == len(skel):
            if cur != self_ and is_label_text(cur):
                if len(out) >= nmax:
                    truncated = True
                    return
                out.append(cur)
            return
        for e in _EXPANSIONS.get(skel[pos], (skel[pos],)):
            expand(pos + 1, cur + e)
            if truncated:
                return

    expand(0, '')
    return out, truncated


def confusable_candidates(canonical: str, suffix: str):
    '''FindConfusableNames before the existence check: (names to look up, truncated).'''
    root = canonical.split('/')[0]
    label = root[:-len(suffix)]
    tail = canonical[len(root):]
    names, trunc = [], False
    variants, t = confusable_variants(label)
    trunc |= t
    max_label = MAX_NAME_ROOT_LENGTH - len(suffix)
    names += [v + suffix + tail for v in variants if len(v) <= max_label]
    if '/' in canonical:
        parent, last = canonical.rsplit('/', 1)
        variants, t = confusable_variants(last)
        trunc |= t
        names += [parent + '/' + v for v in variants]
    return names, trunc


def record_payload(script: bytes):
    '''IsRecordScript: OP_RETURN and one push (any push opcode) starting with NMR.'''
    if len(script) < 2 or script[0] != av2.OP_RETURN:
        return None
    try:
        data, nxt, _minimal = av2._push_data(script, 1)
    except av2.AssetV2Error:
        return None
    if nxt != len(script) or len(data) < 3 or data[:3] != RECORD_MAGIC:
        return None
    return data


def decode_record(data: bytes, holder_to_address):
    '''DecodeRecord: (record dict, None) or (None, error text). holder_to_address(kind, h160)
    with kind 0 key hash, 1 script hash, 2 token-controlled.'''
    if len(data) < 4 or data[:3] != RECORD_MAGIC:
        return None, 'no record magic'
    if data[3] != RECORD_VERSION:
        return None, f'record version {data[3]} not known'
    if len(data) > MAX_RECORD_BYTES:
        return None, 'record too long'
    rec = {}
    xaddr = {}
    unknown = []
    seen = set()
    i = 4
    while i < len(data):
        if i + 2 > len(data):
            return None, 'entry cut short'
        typ, ln = data[i], data[i + 1]
        i += 2
        if i + ln > len(data):
            return None, 'entry longer than the record'
        v = data[i:i + ln]
        i += ln
        if typ == 1:
            if typ in seen:
                return None, 'two address entries'
            if ln != 21 or v[0] > 2:
                return None, 'bad address entry'
            rec['address'] = holder_to_address(v[0], v[1:])
        elif typ == 2:
            try:
                s = v.decode('latin-1')
            except Exception:
                return None, 'bad other-chain entry'
            colon = s.find(':')
            if colon < 0 or not _is_chain_code(s[:colon]) or not _is_foreign_address(s[colon + 1:]):
                return None, 'bad other-chain entry'
            if s[:colon] in xaddr:
                return None, 'two entries for chain ' + s[:colon]
            xaddr[s[:colon]] = s[colon + 1:]
        elif typ == 3:
            if typ in seen:
                return None, 'two hash entries'
            if ln == 34 and v[0] == 0x12 and v[1] == 0x20:
                rec['ipfs_hash'] = _b58(v)
            elif ln == 32:
                rec['txid'] = v.hex()
            else:
                return None, 'bad hash entry'
        else:
            unknown.append(typ)
        seen.add(typ)
    if xaddr:
        rec['xaddr'] = dict(sorted(xaddr.items()))
    if unknown:
        rec['unknown_entry_types'] = unknown
    # The node prints address, xaddr, hash, unknown in that order.
    order = ['address', 'xaddr', 'ipfs_hash', 'txid', 'unknown_entry_types']
    return {k: rec[k] for k in order if k in rec}, None


def _is_chain_code(s: str) -> bool:
    return 2 <= len(s) <= 10 and bool(re.fullmatch(r'[A-Z0-9]+', s))


def _is_foreign_address(s: str) -> bool:
    return bool(s) and all(0x21 <= ord(c) <= 0x7e for c in s)


_B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def _b58(b: bytes) -> str:
    n = int.from_bytes(b, 'big')
    out = ''
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return '1' * (len(b) - len(b.lstrip(b'\0'))) + out


RS_NONE, RS_VALID, RS_NOT_SELF, RS_AMBIGUOUS, RS_BAD, RS_UNVERIFIABLE = range(6)
RECORD_STATUS = {RS_NONE: 'none', RS_VALID: 'valid', RS_NOT_SELF: 'ignored_not_set_by_holder',
                 RS_AMBIGUOUS: 'ignored_ambiguous', RS_BAD: 'ignored_bad_format',
                 RS_UNVERIFIABLE: 'unverifiable'}


def record_from_tx(n_records: int, payload, n_name_owners: int, is_coinbase: bool,
                   spent_owner: bool, from_same: bool, holder_to_address):
    '''RecordFromTransaction: (status, detail, record or None).'''
    if n_records == 0:
        return RS_NONE, '', None
    if n_records > 1:
        return RS_AMBIGUOUS, 'more than one record in the transaction', None
    if n_name_owners > 1:
        return RS_AMBIGUOUS, 'the transaction moves the owner tokens of more than one name', None
    if is_coinbase:
        return RS_NOT_SELF, 'coinbase', None
    if not spent_owner:
        return RS_NOT_SELF, 'the owner token was created in this transaction, not moved', None
    if not from_same:
        return (RS_NOT_SELF, 'the owner token came from another address; a record counts only '
                'when the holder sends the owner token to the same address', None)
    rec, err = decode_record(payload, holder_to_address)
    if err:
        return RS_BAD, err, None
    return RS_VALID, '', rec


def encode_name_state(outpoint_hash: bytes, idx: int, height: int, holder_type: int,
                      h160: bytes, status: int, detail: str, payload: bytes) -> bytes:
    d = detail.encode()
    return (outpoint_hash + struct.pack('<IIB', idx, height, holder_type) + h160
            + bytes([status]) + struct.pack('<H', len(d)) + d + payload)


def decode_name_state(b: bytes) -> dict:
    idx, height, ht = struct.unpack('<IIB', b[32:41])
    h160 = b[41:61]
    status = b[61]
    ln = struct.unpack('<H', b[62:64])[0]
    return {'tx_hash': b[:32], 'idx': idx, 'height': height, 'holder_type': ht, 'h160': h160,
            'status': status, 'detail': b[64:64 + ln].decode(), 'payload': b[64 + ln:]}
