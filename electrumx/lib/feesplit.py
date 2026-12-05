'''fee_split (docs/proposals/fee-split.md): asset fees split between burn, a future-miner pool and a governed
community fund. The server serves the node's state; the fund payloads are decoded here (FF-1, FF-2) so a
transaction's "FND" output can be shown and checked.

Payload: OP_RETURN, one minimal push of  "FND" 01 op fields  (at most 255 bytes); its output value is the deposit.
  1 PROPOSE amount i64, payee str (P2PKH or P2SH script), document_hash 32, title str (1..64 bytes 0x20..0x7e)
  2 BALLOT  proposal txid 32, choice u8 (0 yes, 1 no, 2 abstain)
  3 EXECUTE proposal txid 32, amount i64
  4 VETO    proposal txid 32 (coinbase only)
  5 DONATE  target u8 (0 pool, 1 fund)
'''

import struct
from decimal import Decimal

from electrumx.lib.hash import hash_to_hex_str

MAGIC = b'FND'
VERSION = 1
COIN = 100_000_000
MAX_MONEY = 21_000_000_000 * COIN
OPS = {1: 'propose', 2: 'ballot', 3: 'execute', 4: 'veto', 5: 'donate'}
CHOICES = {0: 'yes', 1: 'no', 2: 'abstain'}
TARGETS = {0: 'pool', 1: 'fund'}
STATUSES = ('voting', 'rejected', 'objection', 'vetoed', 'payable', 'executed', 'expired', 'open')


class PayloadError(ValueError):
    pass


def payload_data(script):
    '''The pushed data if script is OP_RETURN + one minimal push starting with the magic, else None.
    PayloadError if it starts like a payload but the push is not minimal or something follows it.'''
    script = bytes(script)
    if len(script) < 2 or script[0] != 0x6a:
        return None
    op = script[1]
    if 0 < op < 0x4c:
        n, i = op, 2
    elif op == 0x4c and len(script) >= 3:
        n, i = script[2], 3
    else:
        return None
    data = script[i:i + n]
    if data[:3] != MAGIC:
        return None
    if len(data) != n or i + n != len(script):
        raise PayloadError('the payload push does not end the script')
    if (op == 0x4c) != (n > 75):
        raise PayloadError('not a minimal push')
    return data


def _amount(b, i):
    if len(b) < i + 8:
        raise PayloadError('truncated')
    v, = struct.unpack_from('<q', b, i)
    if not COIN <= v <= MAX_MONEY:
        raise PayloadError('amount out of range')
    return v, i + 8


def _hash(b, i):
    if len(b) < i + 32:
        raise PayloadError('truncated')
    return hash_to_hex_str(b[i:i + 32]), i + 32


def _u8(b, i, allowed):
    if len(b) < i + 1:
        raise PayloadError('truncated')
    if b[i] not in allowed:
        raise PayloadError('value out of range')
    return b[i], i + 1


def _str(b, i):
    if len(b) < i + 1 or len(b) < i + 1 + b[i]:
        raise PayloadError('truncated')
    n = b[i]
    return b[i + 1:i + 1 + n], i + 1 + n


def is_payee_script(s):
    return (len(s) == 25 and s[:3] == b'\x76\xa9\x14' and s[23:] == b'\x88\xac') or \
           (len(s) == 23 and s[:2] == b'\xa9\x14' and s[22:] == b'\x87')


def decode_payload(script):
    '''The decoded payload of an output script, None if it is no payload; PayloadError if it is a bad one.'''
    b = payload_data(script)
    if b is None:
        return None
    if len(b) < 5:
        raise PayloadError('truncated')
    if b[3] != VERSION:
        raise PayloadError('unknown version')
    op = b[4]
    if op not in OPS:
        raise PayloadError('unknown operation')
    out, i = {'op': OPS[op]}, 5
    if op == 1:
        out['amount'], i = _amount(b, i)
        payee, i = _str(b, i)
        if not is_payee_script(payee):
            raise PayloadError('payee is not a P2PKH or P2SH script')
        out['payee_script'] = payee.hex()
        out['document_hash'], i = _hash(b, i)
        title, i = _str(b, i)
        if not 1 <= len(title) <= 64 or any(c < 0x20 or c > 0x7e for c in title):
            raise PayloadError('bad title')
        out['title'] = title.decode('ascii')
    elif op in (2, 3, 4):
        out['proposal'], i = _hash(b, i)
        if op == 2:
            c, i = _u8(b, i, CHOICES)
            out['choice'] = CHOICES[c]
        elif op == 3:
            out['amount'], i = _amount(b, i)
    else:
        t, i = _u8(b, i, TARGETS)
        out['target'] = TARGETS[t]
    if i != len(b):
        raise PayloadError('bytes after the last field')
    return out


# Amount fields of the node's fee-split results (coins as JSON numbers), served as integer base units.
AMOUNT_KEYS = {'balance', 'next_payout', 'paid', 'returned', 'cap_base', 'cap', 'spent', 'available', 'fees',
               'burned', 'to_pool', 'to_fund', 'deposits', 'donations_pool', 'donations_fund', 'amount', 'burn',
               'pool', 'fund', 'deposit', 'yes', 'no', 'abstain', 'cast', 'quorum'}


def to_sats(obj):
    '''Copy of a node result with the amount fields as integer base units.'''
    if isinstance(obj, list):
        return [to_sats(x) for x in obj]
    if not isinstance(obj, dict):
        return obj
    out = {}
    for k, v in obj.items():
        if k == 'shares':                       # the node gives percent (50.0); served as basis points (5000)
            out[k] = {n: int((Decimal(str(x)) * 100).to_integral_value()) for n, x in v.items()} \
                if isinstance(v, dict) else v
        elif k in AMOUNT_KEYS and isinstance(v, (int, float, Decimal)) and not isinstance(v, bool):
            out[k] = int((Decimal(str(v)) * COIN).to_integral_value())
        else:
            out[k] = to_sats(v)
    return out
