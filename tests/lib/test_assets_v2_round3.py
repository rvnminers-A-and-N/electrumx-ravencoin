'''Round 3: pruned vote coins in the holder history; the pre-assets_v2 holder alias.'''
import hashlib

from electrumx.lib import assets_v2 as av2


def test_assetauth_shape():
    h = bytes(range(20))
    assert av2.is_assetauth_shape(b'\x76\xa9\x14' + h + b'\x87\x77')
    assert not av2.is_assetauth_shape(b'\x76\xa9\x14' + h + b'\x88\xac')
    assert not av2.is_assetauth_shape(b'\xa9\x14' + h + b'\x87')
    assert not av2.is_assetauth_shape(b'\x76\xa9\x14' + h + b'\x87\x77\x00')


def test_vote_prune_txid():
    tx = bytes(range(32))
    t = av2.vote_prune_txid(tx, 1, 600)
    want = hashlib.sha256(hashlib.sha256(
        b'electrumx vote token pruning' + tx + b'\x01\0\0\0' + (600).to_bytes(4, 'little')).digest()).digest()
    assert t == want and len(t) == 32
    assert t != tx
    assert av2.vote_prune_txid(tx, 2, 600) != t
    assert av2.vote_prune_txid(tx, 1, 601) != t


def test_merge_pruned_history_after_block_txs():
    hist = [(b'a', 10), (b'b', 12), (b'c', 12), (b'd', 20)]
    pruned = [(12, b'x', 0, 5, b'\0' * 4), (12, b'y', 1, 5, b'\0' * 4), (15, b'z', 0, 1, b'\0' * 4),
              (30, b'w', 0, 1, b'\0' * 4)]
    got = av2.merge_pruned_history(hist, pruned)
    order = [(k, it[0] if k == 'tx' else it[1]) for k, it in got]
    assert order == [('tx', b'a'), ('tx', b'b'), ('tx', b'c'), ('prune', b'x'), ('prune', b'y'),
                     ('prune', b'z'), ('tx', b'd'), ('prune', b'w')]
    heights = [it[1] if k == 'tx' else it[0] for k, it in got]
    assert heights == sorted(heights)
    assert av2.merge_pruned_history(hist, []) == [('tx', h) for h in hist]
