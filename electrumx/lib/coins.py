# Copyright (c) 2016-2017, Neil Booth
# Copyright (c) 2017, the ElectrumX authors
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

'''Module providing coin abstraction.

Anything coin-specific should go in this file and be subclassed where
necessary for appropriate handling.
'''

import re
from collections import namedtuple
from decimal import Decimal
from hashlib import sha256

from electrumx.lib import util
from electrumx.lib.hash import Base58, double_sha256, hash_to_hex_str
from electrumx.lib.hash import HASHX_LEN
from electrumx.lib.script import ScriptPubKey
import electrumx.lib.tx as lib_tx
from electrumx.server import daemon
from electrumx.server.session import ElectrumX

import x16r_hash
import x16rv2_hash
import kawpow

Block = namedtuple("Block", "raw header transactions")


class CoinError(Exception):
    '''Exception raised for coin-related errors.'''


class Coin:
    '''Base class of coin hierarchy.'''

    SHORTNAME = "BSV"
    NET = "mainnet"
    REORG_LIMIT = 200
    # Not sure if these are coin-specific
    RPC_URL_REGEX = re.compile('.+@(\\[[0-9a-fA-F:]+\\]|[^:]+)(:[0-9]+)?')
    VALUE_PER_COIN = 100000000
    SESSIONCLS = ElectrumX
    BASIC_HEADER_SIZE = 80
    DEFAULT_MAX_SEND = 1000000
    DESERIALIZER = lib_tx.Deserializer
    MEMPOOL_HISTOGRAM_REFRESH_SECS = 500
    P2PKH_VERBYTE = bytes.fromhex("00")
    P2SH_VERBYTES = [bytes.fromhex("05")]
    # Token-controlled addresses (P2AH, assets_v2 section 7); None where the coin has none.
    P2AH_VERBYTE = None
    # The asset marker after OP_RVN_ASSET / OP_EVR_ASSET, and the K script of the chain's
    # burn-mint address (assets_v2 section 10); None where the coin has none.
    ASSET_MARKER = b'rvn'
    BURN_MINT_ADDRESS = None
    BURN_ADDRESSES = ()
    RPC_PORT = 8332
    GENESIS_HASH = ('000000000019d6689c085ae165831e93'
                    '4ff763ae46a2a6c172b3f1b60a8ce26f')
    GENESIS_ACTIVATION = 100_000_000
    # Peer discovery
    PEER_DEFAULT_PORTS = {'t': '50001', 's': '50002'}
    # Genesis hashes a class once had by mistake: a DB that stored one still opens (db.py).
    LEGACY_GENESIS_HASHES = ()
    WIF_BYTE = bytes.fromhex('80')
    PEERS = []

    ESTIMATEFEE_MODES = (None, 'CONSERVATIVE', 'ECONOMICAL')

    def __new__(cls):
        assert cls.KAWPOW_ACTIVATION_TIME > 0

    @classmethod
    def bucket_estimatefee_block_target(cls, n: int) -> int:
        # values based on https://github.com/bitcoin/bitcoin/blob/af05bd9e1e362c3148e3b434b7fac96a9a5155a1/src/policy/fees.h#L131  # noqa
        if n <= 1:
            return 1
        if n <= 12:
            return n
        if n == 25:  # so common that we make an exception for it
            return n
        if n <= 48:
            return n // 2 * 2
        if n <= 1008:
            return n // 24 * 24
        return 1008

    @classmethod
    def prefetch_limit(cls, height):
        return 100

    @classmethod
    def static_header_offset(cls, height):
        '''Given a header height return its offset in the headers file.

        If header sizes change at some point, this is the only code
        that needs updating.'''
        return height * cls.BASIC_HEADER_SIZE

    @classmethod
    def static_header_len(cls, height):
        '''Given a header height return its length.'''
        return (cls.static_header_offset(height + 1)
                - cls.static_header_offset(height))

    @classmethod
    def lookup_coin_class(cls, name, net):
        '''Return a coin class given name and network.

        Raise an exception if unrecognised.'''
        req_attrs = ['CHAIN_SIZE', 'CHAIN_SIZE_HEIGHT', 'AVG_BLOCK_SIZE']
        for coin in util.subclasses(Coin):
            if (coin.NAME.lower() == name.lower() and
                    coin.NET.lower() == net.lower()):
                coin_req_attrs = req_attrs.copy()
                missing = [attr for attr in coin_req_attrs
                           if not hasattr(coin, attr)]
                if missing:
                    raise CoinError('coin {} missing {} attributes'
                                    .format(name, missing))
                return coin
        raise CoinError('unknown coin {} and network {} combination'
                        .format(name, net))

    @classmethod
    def sanitize_url(cls, url):
        # Remove surrounding ws and trailing /s
        url = url.strip().rstrip('/')
        match = cls.RPC_URL_REGEX.match(url)
        if not match:
            raise CoinError('invalid daemon URL: "{}"'.format(url))
        if match.groups()[1] is None:
            url += ':{:d}'.format(cls.RPC_PORT)
        if not url.startswith('http://') and not url.startswith('https://'):
            url = 'http://' + url
        return url + '/'

    @classmethod
    def hashX_from_script(cls, script):
        '''Returns a hashX from a script.'''
        return sha256(script).digest()[:HASHX_LEN]

    @classmethod
    def address_to_hashX(cls, address):
        '''Return a hashX given a coin address.'''
        return cls.hashX_from_script(cls.pay_to_address_script(address))

    @classmethod
    def hash160_to_P2PKH_script(cls, hash160):
        return ScriptPubKey.P2PKH_script(hash160)

    @classmethod
    def hash160_to_P2PKH_hashX(cls, hash160):
        return cls.hashX_from_script(cls.hash160_to_P2PKH_script(hash160))

    @classmethod
    def pay_to_address_script(cls, address):
        '''Return a pubkey script that pays to a pubkey hash.

        Pass the address (either P2PKH or P2SH) in base58 form.
        '''
        raw = Base58.decode_check(address)

        # Require version byte(s) plus hash160.
        verbyte = -1
        verlen = len(raw) - 20
        if verlen > 0:
            verbyte, hash160 = raw[:verlen], raw[verlen:]

        if verbyte == cls.P2PKH_VERBYTE:
            return cls.hash160_to_P2PKH_script(hash160)
        if verbyte in cls.P2SH_VERBYTES:
            return ScriptPubKey.P2SH_script(hash160)
        if cls.P2AH_VERBYTE is not None and verbyte == cls.P2AH_VERBYTE:
            return ScriptPubKey.P2AH_script(hash160)

        raise CoinError('invalid address: {}'.format(address))

    @classmethod
    def address_to_holder(cls, address):
        '''(holder type 1/2/3, hash160) of a K, S or A address (assets_v2 section 3).'''
        script = cls.pay_to_address_script(address)
        from electrumx.lib.assets_v2 import holder_of_script
        return holder_of_script(script)

    @classmethod
    def holder_to_address(cls, holder_type, hash160):
        '''Base58 address of a holder, or None for a type this coin has no address for.'''
        verbyte = {1: cls.P2PKH_VERBYTE, 2: cls.P2SH_VERBYTES[0], 3: cls.P2AH_VERBYTE}.get(holder_type)
        if verbyte is None:
            return None
        return Base58.encode_check(verbyte + hash160)

    @classmethod
    def burn_mint_script(cls):
        if not cls.BURN_MINT_ADDRESS:
            return None
        return cls.pay_to_address_script(cls.BURN_MINT_ADDRESS)

    @classmethod
    def header_hash(cls, header):
        '''Given a header return hash'''
        return double_sha256(header)

    @classmethod
    def header_prevhash(cls, header):
        '''Given a header return previous hash'''
        return header[4:36]

    @classmethod
    def block_header(cls, block, height):
        '''Returns the block header given a block and its height.'''
        return block[:cls.static_header_len(height)]

    @classmethod
    def block(cls, raw_block, height):
        '''Return a Block namedtuple given a raw block and its height.'''
        header = cls.block_header(raw_block, height)
        txs = cls.DESERIALIZER(raw_block, start=len(header)).read_tx_block()
        return Block(raw_block, header, txs)

    @classmethod
    def decimal_value(cls, value):
        '''Return the number of standard coin units as a Decimal given a
        quantity of smallest units.

        For example 1 BSV is returned for 100 million satoshis.
        '''
        return Decimal(value) / cls.VALUE_PER_COIN


class Ravencoin(Coin):
    NAME = "Ravencoin"
    SHORTNAME = "RVN"
    NET = "mainnet"
    XPUB_VERBYTES = bytes.fromhex("0488B21E")
    XPRV_VERBYTES = bytes.fromhex("0488ADE4")
    P2PKH_VERBYTE = bytes.fromhex("3C")
    P2SH_VERBYTES = [bytes.fromhex("7A")]
    P2AH_VERBYTE = bytes([40])
    BURN_MINT_ADDRESS = 'RXBurnMintXXXXXXXXXXXXXXXXXXYqLr8T'
    # Burn addresses (the vault spec's eligible supply leaves their snapshot weights out, VV-6).
    BURN_ADDRESSES = (
        'RXissueAssetXXXXXXXXXXXXXXXXXhhZGt',
        'RXReissueAssetXXXXXXXXXXXXXXVEFAWu',
        'RXissueSubAssetXXXXXXXXXXXXXWcwhwL',
        'RXissueUniqueAssetXXXXXXXXXXWEAe58',
        'RXissueMsgChanneLAssetXXXXXXSjHvAY',
        'RXissueQuaLifierXXXXXXXXXXXXUgEDbC',
        'RXissueSubQuaLifierXXXXXXXXXVTzvv5',
        'RXissueRestrictedXXXXXXXXXXXXzJZ1q',
        'RXaddTagBurnXXXXXXXXXXXXXXXXZQm5ya',
        'RXissueMineabLeAssetXXXXXXXXaxx3ut',
        'RXBurnXXXXXXXXXXXXXXXXXXXXXXWUo9FV',
        'RXBurnMintXXXXXXXXXXXXXXXXXXYqLr8T',
    )
    GENESIS_HASH = ('0000006b444bc2f2ffe627be9d9e7e7a'
                    '0730000870ef6eb6da46c8eae389df90')
    DEFAULT_MAX_SEND = 10_000_000
    X16RV2_ACTIVATION_TIME = 1569945600   # algo switch to x16rv2 at this timestamp
    KAWPOW_ACTIVATION_TIME = 1588788000  # kawpow algo activation time
    KAWPOW_ACTIVATION_HEIGHT = 1219736
    KAWPOW_HEADER_SIZE = 120
    
    CHAIN_SIZE = 29_655_304_862
    CHAIN_SIZE_HEIGHT = 2_873_312
    AVG_BLOCK_SIZE = 12_681
    
    RPC_PORT = 8766
    REORG_LIMIT = 60
    PEERS = [
        'rvn4lyfe.com t s',
        '162.19.153.65 t s',
        'electrum-rvn.moontree.com s',
        'aq7vuqykup2voklcrpqljf6jnjkzrouowsjfrmybdou5kdhrpr6sjjid.onion t s',
    ]

    @classmethod
    def static_header_offset(cls, height):
        '''Given a header height return its offset in the headers file.'''
        if cls.KAWPOW_ACTIVATION_HEIGHT < 0 or height < cls.KAWPOW_ACTIVATION_HEIGHT:
            return height * cls.BASIC_HEADER_SIZE
        else:  # RVN block header size increased with kawpow fork
            return (cls.KAWPOW_ACTIVATION_HEIGHT * cls.BASIC_HEADER_SIZE) + ((height - cls.KAWPOW_ACTIVATION_HEIGHT) * cls.KAWPOW_HEADER_SIZE)

    @classmethod
    def header_hash(cls, header):
        '''Given a header return the hash.'''
        timestamp = util.unpack_le_uint32_from(header, 68)[0]
        if timestamp >= cls.KAWPOW_ACTIVATION_TIME:
            nNonce64 = util.unpack_le_uint64_from(header, 80)[0]  # uint64_t
            mix_hash = header[119:87:-1]  # uint256
            header_hash = double_sha256(header[:80])[::-1]
            return kawpow.light_verify(header_hash, mix_hash, nNonce64)[::-1]
        elif timestamp >= cls.X16RV2_ACTIVATION_TIME:
            return x16rv2_hash.getPoWHash(header)
        else:
            return x16r_hash.getPoWHash(header)

class RavencoinTestnet(Ravencoin):
    NET = "testnet"
    XPUB_VERBYTES = bytes.fromhex("043587CF")
    XPRV_VERBYTES = bytes.fromhex("04358394")
    P2PKH_VERBYTE = bytes.fromhex("6F")
    P2SH_VERBYTES = [bytes.fromhex("C4")]
    P2AH_VERBYTE = bytes([43])
    BURN_MINT_ADDRESS = 'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY'
    # Burn addresses (the vault spec's eligible supply leaves their snapshot weights out, VV-6).
    BURN_ADDRESSES = (
        'n1issueAssetXXXXXXXXXXXXXXXXWdnemQ',
        'n1ReissueAssetXXXXXXXXXXXXXXWG9NLd',
        'n1issueSubAssetXXXXXXXXXXXXXbNiH6v',
        'n1issueUniqueAssetXXXXXXXXXXS4695i',
        'n1issueMsgChanneLAssetXXXXXXT2PBdD',
        'n1issueQuaLifierXXXXXXXXXXXXUysLTj',
        'n1issueSubQuaLifierXXXXXXXXXYffPLh',
        'n1issueRestrictedXXXXXXXXXXXXZVT9V',
        'n1addTagBurnXXXXXXXXXXXXXXXXX5oLMH',
        'n1issueMineabLeAssetXXXXXXXXYecPzM',
        'n1BurnXXXXXXXXXXXXXXXXXXXXXXU1qejP',
        'n1BurnMintXXXXXXXXXXXXXXXXXXbVTQiY',
    )
    WIF_BYTE = bytes.fromhex("EF")
    GENESIS_HASH = ('000000ecfc5e6324a079542221d00e10'
                    '362bdc894d56500c414060eea8a3ad5a')
    X16RV2_ACTIVATION_TIME = 1567533600
    KAWPOW_ACTIVATION_HEIGHT = 231544
    KAWPOW_ACTIVATION_TIME = 1585159200
    
    CHAIN_SIZE = 567_294_883
    CHAIN_SIZE_HEIGHT = 1_048_377
    AVG_BLOCK_SIZE = 400

    RPC_PORT = 18766
    PEERS = [
        "rvn4lyfe.com t50011 s50012",
    ]


class RavencoinRegtest(RavencoinTestnet):
    '''Local regression-test chain (loopback only; never peers).'''
    NET = "regtest"
    GENESIS_HASH = ('0b2c703dc93bb63a36c4e33b85be4855'
                    'ddbca2ac951a7a0a29b8de0408200a3c')
    X16RV2_ACTIVATION_TIME = 1569931200
    KAWPOW_ACTIVATION_TIME = 3582830167
    KAWPOW_ACTIVATION_HEIGHT = -1
    CHAIN_SIZE = 0
    CHAIN_SIZE_HEIGHT = 0
    AVG_BLOCK_SIZE = 400
    RPC_PORT = 18443
    PEERS = []
    REORG_LIMIT = 1000

    @classmethod
    def static_header_offset(cls, height):
        return height * cls.BASIC_HEADER_SIZE


class RavencoinDevnet(RavencoinTestnet):
    '''Development chain (-devnet): SHA256d from genesis, 80-byte headers, every deployment
    always active. Values from CDevNetParams (integration/all devnet: genesis
    of feat/devnet, P2AH prefix and the newer burn addresses).'''
    NET = "devnet"
    XPUB_VERBYTES = bytes.fromhex("04080135")      # "rdub"
    XPRV_VERBYTES = bytes.fromhex("0407FCF9")      # "rdrv"
    P2PKH_VERBYTE = bytes([90])                    # 'd'
    P2SH_VERBYTES = [bytes([125])]                 # 's'
    WIF_BYTE = bytes([226])
    P2AH_VERBYTE = bytes([100])                    # 'h'
    BURN_MINT_ADDRESS = 'dXBurnMintXXXXXXXXXXXXXXXXXXYr4cTP'
    BURN_ADDRESSES = (
        'dXissueAssetXXXXXXXXXXXXXXXXY55Vyw',
        'dXReissueAssetXXXXXXXXXXXXXXUoKEfb',
        'dXissueSubAssetXXXXXXXXXXXXXYtnvNP',
        'dXissueUniqueAssetXXXXXXXXXXXEVxp7',
        'dXissueMsgChanneLAssetXXXXXXUcoatt',
        'dXissueQuaLifierXXXXXXXXXXXXYKfER3',
        'dXissueSubQuaLifierXXXXXXXXXUHS367',
        'dXissueRestrictedXXXXXXXXXXXYHBbyP',
        'dXaddTagBurnXXXXXXXXXXXXXXXXZGC8ga',
        'dXissueMineabLeAssetXXXXXXXXYKnNSP',
        'dXBurnXXXXXXXXXXXXXXXXXXXXXXYZqDpo',
        'dXBurnMintXXXXXXXXXXXXXXXXXXYr4cTP',
    )
    GENESIS_HASH = ('0000ce592b3f3c7fd11e100890a824d6'
                    '2a78fff03e667b1b1c6ad78b28497f76')
    X16RV2_ACTIVATION_TIME = 0xffffffff
    KAWPOW_ACTIVATION_TIME = 0xffffffff
    KAWPOW_ACTIVATION_HEIGHT = -1
    CHAIN_SIZE = 0
    CHAIN_SIZE_HEIGHT = 0
    AVG_BLOCK_SIZE = 400
    RPC_PORT = 28766
    PEER_DEFAULT_PORTS = {'t': '50021', 's': '50022'}
    PEERS = []
    REORG_LIMIT = 1000

    @classmethod
    def static_header_offset(cls, height):
        return height * cls.BASIC_HEADER_SIZE

    @classmethod
    def header_hash(cls, header):
        return double_sha256(header)
