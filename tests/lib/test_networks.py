'''Every network of Ravencoin: the coin class equals core's chain parameters (CMainParams,
CTestNetParams, CRegTestParams, CDevNetParams of integration/all with the devnet deployment commits).'''

import pytest

from electrumx.lib import coins

NAME = 'Ravencoin'
# (net, class, genesis, P2PKH, P2SH, P2AH, WIF, xpub, xprv, RPC port, burn-mint address, global burn address)
NETWORKS = [
    ('mainnet', 'Ravencoin', '0000006b444bc2f2ffe627be9d9e7e7a0730000870ef6eb6da46c8eae389df90', 60, 122, 40, 128, '0488b21e', '0488ade4', 8766, 'RXBurnMintXXXXXXXXXXXXXXXXXXYqLr8T', 'RXBurnXXXXXXXXXXXXXXXXXXXXXXWUo9FV'),
    ('testnet', 'RavencoinTestnet', '000000ecfc5e6324a079542221d00e10362bdc894d56500c414060eea8a3ad5a', 111, 196, 43, 239, '043587cf', '04358394', 18766, 'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY', 'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP'),
    ('regtest', 'RavencoinRegtest', '0b2c703dc93bb63a36c4e33b85be4855ddbca2ac951a7a0a29b8de0408200a3c', 111, 196, 43, 239, '043587cf', '04358394', 18443, 'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY', 'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP'),
    ('devnet', 'RavencoinDevnet', '0000ce592b3f3c7fd11e100890a824d62a78fff03e667b1b1c6ad78b28497f76', 90, 125, 100, 226, '04080135', '0407fcf9', 28766, 'dXBurnMintXXXXXXXXXXXXXXXXXXYr4cTP', 'dXBurnXXXXXXXXXXXXXXXXXXXXXXYZqDpo'),
]
# (net, a genesis hash the class once had by mistake: a DB that stored it still opens)
LEGACY = []


@pytest.mark.parametrize('row', NETWORKS, ids=[r[0] for r in NETWORKS])
def test_network_constants(row):
    net, cname, genesis, p2pkh, p2sh, p2ah, wif, xpub, xprv, rpc, burn_mint, global_burn = row
    cls = coins.Coin.lookup_coin_class(NAME, net)
    assert cls.__name__ == cname
    assert cls.GENESIS_HASH == genesis
    assert (cls.P2PKH_VERBYTE[0], cls.P2SH_VERBYTES[0][0], cls.P2AH_VERBYTE[0], cls.WIF_BYTE[0]) == (p2pkh, p2sh, p2ah, wif)
    assert (cls.XPUB_VERBYTES.hex(), cls.XPRV_VERBYTES.hex(), cls.RPC_PORT) == (xpub, xprv, rpc)
    assert cls.BURN_MINT_ADDRESS == burn_mint and cls.BURN_ADDRESSES[-1] == burn_mint
    assert cls.BURN_ADDRESSES[-2] == global_burn and len(cls.BURN_ADDRESSES) == 12
    for a in cls.BURN_ADDRESSES:
        cls.pay_to_address_script(a)              # this network's version byte and checksum
    cls.burn_mint_script()
    assert cls.holder_to_address(3, bytes(20))   # token-controlled addresses encode


def test_networks_distinct():
    assert len({r[2] for r in NETWORKS}) == 4
    assert len({r[3] for r in NETWORKS}) >= 3


@pytest.mark.parametrize('net,old', LEGACY)
def test_legacy_genesis(net, old):
    cls = coins.Coin.lookup_coin_class(NAME, net)
    assert old in cls.LEGACY_GENESIS_HASHES and old != cls.GENESIS_HASH
