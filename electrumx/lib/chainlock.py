'''ChainLocks of native masternodes (core feat/native-masternodes).

Two sources:
- the node's best ChainLock (RPC getbestchainlock). It comes over P2P and is the newest, but a wallet
  can only take the server's word for it (it cannot check the BLS signature without the signing set);
- the ChainLock a miner put in a coinbase: one OP_RETURN output holding "clsg" and the serialized CLSIG
  (int32 height, locked block hash, base block hash, CompactSize signer count, signer bitmap, 96-byte BLS
  signature). Consensus checks it when present (it decodes exactly, at most one per coinbase, it locks an
  ancestor at most 576 blocks below, it verifies against that period's signing set), so a wallet that
  checks the coinbase's merkle proof against its own headers has proof backed by work.
'''

import struct

from electrumx.lib.hash import hash_to_hex_str

CBCHAINLOCK_MAGIC = b'clsg'
CBCHAINLOCK_MAX_DEPTH = 576
BLS_SIGNATURE_SIZE = 96
MAX_SIGNERS = 400
OP_RETURN = 0x6a


def _read_compact_size(b, i):
    n = b[i]
    if n < 253:
        return n, i + 1
    if n == 253:
        return struct.unpack_from('<H', b, i + 1)[0], i + 3
    if n == 254:
        return struct.unpack_from('<I', b, i + 1)[0], i + 5
    return struct.unpack_from('<Q', b, i + 1)[0], i + 9


def decode_clsig(data):
    '''Decode a serialized CLSIG; raises ValueError unless it decodes exactly (as core requires).'''
    data = bytes(data)
    try:
        height, = struct.unpack_from('<i', data, 0)
        block_hash = data[4:36]
        base_hash = data[36:68]
        if len(base_hash) != 32:
            raise ValueError('short CLSIG')
        n, i = _read_compact_size(data, 68)
    except (struct.error, IndexError):
        raise ValueError('short CLSIG') from None
    if n > MAX_SIGNERS:
        raise ValueError('CLSIG signer bitmap too large')
    nbytes = (n + 7) // 8
    bitmap = data[i:i + nbytes]
    sig = data[i + nbytes:]
    if len(bitmap) != nbytes or len(sig) != BLS_SIGNATURE_SIZE:
        raise ValueError('CLSIG does not decode exactly')
    signers = sum(1 for k in range(n) if bitmap[k // 8] >> (k % 8) & 1)
    return {
        'height': height,
        'block_hash': hash_to_hex_str(block_hash),
        'base_hash': hash_to_hex_str(base_hash),
        'signers': signers,
        'set_size': n,
    }


def _single_push(script):
    '''The data of an OP_RETURN script holding exactly one push, else None.'''
    script = bytes(script)
    if len(script) < 2 or script[0] != OP_RETURN:
        return None
    op, i = script[1], 2
    if 0 < op < 0x4c:
        n = op
    elif op == 0x4c and len(script) >= 3:
        n, i = script[2], 3
    elif op == 0x4d and len(script) >= 4:
        n, i = struct.unpack_from('<H', script, 2)[0], 4
    elif op == 0x4e and len(script) >= 6:
        n, i = struct.unpack_from('<I', script, 2)[0], 6
    else:
        return None
    data = script[i:i + n]
    if len(data) != n:
        return None
    return data, i + n == len(script)


def coinbase_clsig(pk_scripts):
    '''The ChainLock carried by a coinbase with these output scripts, None when it carries none.
    Raises ValueError for a carrier core refuses (two of them, trailing bytes, a bad CLSIG).'''
    found = None
    for script in pk_scripts:
        push = _single_push(script)
        if push is None:
            continue
        data, exact = push
        if len(data) < 4 or data[:4] != CBCHAINLOCK_MAGIC:
            continue
        if found is not None:
            raise ValueError('more than one coinbase ChainLock')
        if not exact:
            raise ValueError('bytes after the coinbase ChainLock')
        found = decode_clsig(data[4:])
    return found


def node_lock(res):
    '''The protocol view of getbestchainlock's result; None when the node has no lock.'''
    if not isinstance(res, dict) or res.get('height', -1) is None or res.get('height', -1) < 0:
        return None
    return {
        'height': res['height'],
        'block_hash': res.get('blockhash'),
        'base_hash': res.get('basehash'),
        'signers': res.get('signers'),
        'set_size': res.get('setsize'),
        'enforced': bool(res.get('enforced')),
    }


class ChainLockTracker:
    '''Keeps the node's best lock and the newest coinbase lock of the server's chain.

    The coinbase lock is found by reading the coinbase of each new block (one getrawtransaction per block);
    after a start or a reorg below the carrier, the last CBCHAINLOCK_MAX_DEPTH + 1 blocks are read again.'''

    def __init__(self, daemon, db, coin, logger):
        self.daemon = daemon
        self.db = db
        self.coin = coin
        self.logger = logger
        self.supported = None          # None: not asked yet; False: the node has no getbestchainlock
        self.node = None
        self.coinbase = None           # {'height', 'block_hash', ..., 'carrier_height', 'carrier_hash', 'tx_hash'}
        self.scanned_height = -1
        self.scanned_hash = None

    def result(self):
        '''The blockchain.clsig result.'''
        return {'node': self.node, 'coinbase': self.coinbase}

    async def _block_hash(self, height):
        hashes = await self.db.fs_block_hashes(height, 1)
        return hash_to_hex_str(hashes[0])

    async def _coinbase_at(self, height):
        tx_hashes = await self.db.tx_hashes_at_blockheight(height)
        tx_hash = hash_to_hex_str(tx_hashes[0])
        raw = await self.daemon.getrawtransaction(tx_hash)
        tx = self.coin.DESERIALIZER(bytes.fromhex(raw)).read_tx()
        try:
            lock = coinbase_clsig(o.pk_script for o in tx.outputs)
        except ValueError as e:
            self.logger.warning(f'coinbase ChainLock at height {height:,d} refused: {e}')
            lock = None
        return lock, tx_hash

    async def refresh(self, height):
        '''Read the node's lock and any new coinbase lock up to height. Returns True if the result changed.'''
        from electrumx.server.daemon import DaemonError
        before = self.result()
        if self.supported is not False:
            try:
                self.node = node_lock(await self.daemon.getbestchainlock())
                self.supported = True
            except DaemonError as e:
                if self.supported is None:
                    self.logger.info(f'the node serves no ChainLocks ({e})')
                self.supported = False
                self.node = None
        if not self.supported:
            return False
        height = min(height, self.db.state.height)
        # a reorg below what we read: start again from the depth limit
        if self.scanned_height > height or (self.scanned_height >= 0 and self.scanned_hash
                                            != await self._block_hash(self.scanned_height)):
            self.scanned_height = -1
        if self.coinbase and (self.coinbase['carrier_height'] > height or self.coinbase['carrier_hash']
                              != await self._block_hash(self.coinbase['carrier_height'])):
            self.coinbase = None
            self.scanned_height = -1
        first = max(self.scanned_height + 1, height - CBCHAINLOCK_MAX_DEPTH, 1)
        # newest first: the first carrier found is the newest lock
        for h in range(height, first - 1, -1):
            if self.coinbase and h <= self.coinbase['carrier_height']:
                break
            lock, tx_hash = await self._coinbase_at(h)
            if lock is not None:
                lock.update(carrier_height=h, carrier_hash=await self._block_hash(h), tx_hash=tx_hash)
                if not self.coinbase or lock['height'] > self.coinbase['height']:
                    self.coinbase = lock
                break
        if height >= 0:
            self.scanned_height = height
            self.scanned_hash = await self._block_hash(height)
        return self.result() != before
