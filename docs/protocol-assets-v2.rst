==========================================
Asset methods of protocol 1.13, 1.14, 1.15
==========================================

This page documents the methods and changes added for version 2 assets. A client gets
them only after :func:`server.version` negotiated the protocol version named with each
method. Clients of an older protocol version see no change. The methods, fields and
errors are the same on electrumx-ravencoin and electrumx-evrmore, apart from the
compatibility methods in the last section.

Conventions:

* Amounts are integers in the smallest unit. Results that are passed through from the
  node (the phase-1 vote tally) keep the node's decimal amounts.
* Transaction ids and hashes are hexadecimal in display order.
* Errors are JSON-RPC errors with code 1 (bad request, "not found") or code 2 (the node
  refused a pass-through call). The message is the node's text where the node has one.
* Heights and states are relative to the server's tip.

Version 1.13
============

blockchain.asset.get_meta (changed)
-----------------------------------

The reply has an extra object ``v2`` with the version 2 fields of the asset, named as in
the node's ``getassetdata``: ``version``, ``issue_version``, ``metadata_mutable``,
``remintable``, ``burned_total``, ``currently_burned``, ``reminted_total``,
``circulating``, the metadata and permanent hashes, the toll terms, and the objects
``mineable``, ``vote`` and ``vault`` for assets of those kinds. ``v2.state_hash`` is a
hash of the asset's version 2 state.

The status that :func:`blockchain.asset.subscribe` reports from 1.13 on is
``sha256(legacy status || ':' || state_hash)``, so a client can compute it from this
reply. It changes when the version 2 record, the vote state or the vault state changes.

blockchain.asset.mineable.get_info
----------------------------------

  .. function:: blockchain.asset.mineable.get_info(name)

The ``mineable`` object of a mineable asset ``&NAME`` (total, amount per block, interval,
units, fund amount), or :const:`null`.

blockchain.asset.vote.get_info
------------------------------

  .. function:: blockchain.asset.vote.get_info(name)

The ``vote`` object of a vote token ``BASE^PART`` (source asset, options, ratio, snapshot
and end heights, pruning height), or :const:`null`.

blockchain.asset.vault.get_info
-------------------------------

  .. function:: blockchain.asset.vault.get_info(name)

The escrow state of a vault asset ``^NAME``, settled to the tip as the node's
``getvaultinfo``: flags, units, total, melted and circulating amounts, fund, reserve,
escrow, face value, the terms, and ``proposal``. Returns :const:`null` if the vault does
not exist. Up to 1.14 ``proposal`` is the node's ``getvaultvote`` object; from 1.15 it
comes from the index (see below).

blockchain.assetauth.address
----------------------------

  .. function:: blockchain.assetauth.address(nrequired, owner_assets)

The token-controlled address of *nrequired* of the listed owner or unique tokens, as the
node's ``createassetauthaddress``. Nothing is looked up.

blockchain.tag.address.list and blockchain.tag.address.check
--------------------------------------------------------------

  .. function:: blockchain.tag.address.list(address, include_mempool=true)
  .. function:: blockchain.tag.address.check(address, asset)

The qualifier tags and restricted-asset freezes of a holder, and whether a holder has one
tag, by address. They cover key-hash, script-hash and token-controlled holders.

blockchain.scripthash.get_balance (changed)
-------------------------------------------

With assets, the key of the coin itself is ``evr`` on Evrmore for 1.13 and later, and
``rvn`` for older clients and on Ravencoin.

Version 1.14
============

blockchain.scripthash.get_history (changed)
-------------------------------------------

When vote coins of a holder are pruned (the chain removes them at the vote token's
pruning height without a transaction), the history gets one entry per pruned coin, after
the transactions of that block. The entry has ``height``, a pseudo transaction id
``tx_hash`` = ``sha256d("electrumx vote token pruning" || txid || index || height)``, and
a field ``vote_prune`` naming the pruned coin (``tx_hash``, ``tx_pos``, ``asset``,
``value``). There is no transaction to fetch for it. The status of the scripthash changes,
subscribers are notified, and a reorganisation removes the entries.

Version 1.15
============

Binding vault proposals
-----------------------

The server indexes the binding proposals and ballots of every vault, by the node's
rules, and undoes them on reorganisations.

:func:`blockchain.asset.vault.get_info`: ``proposal`` is :const:`null` or

::

  {"txid", "epoch", "height", "snapshot_height", "voting_starts", "end_height", "quorum",
   "threshold", "action_hash", "yes", "no", "abstain", "eligible", "passed", "executed",
   "executable", "state"}

with the meanings of the node's ``getvaultinfo``. ``state`` is one of waiting, voting,
closed, executed, expired. ``executable`` means "in the next block".

  .. function:: blockchain.asset.vault.list_proposals(name)

Every binding proposal the vault has had, oldest first: the objects above plus
``"current"``. The current proposal's numbers are live. An earlier proposal's tally is
frozen where it stood when the next proposal started. Returns ``[]`` for a vault without
proposals and :const:`null` if the vault does not exist.

  .. function:: blockchain.asset.vault.get_holder(name, scripthash)

``{"balance", "weight", "snapshot_epoch", "snapshot_balance", "ballot_epoch", "choice"}``
of one holder. ``weight`` is what a ballot of this holder would count now. ``choice`` is
"yes", "no" or "abstain" when the holder voted in the vault's current epoch, else
:const:`null`. A scripthash the vault never saw gives zeros.

Phase-1 asset votes
-------------------

The server indexes proposal and ballot outputs in blocks, by the node's rules.

  .. function:: blockchain.asset.voting.list_proposals(asset_name="", from_height=0, to_height=tip)

The proposals in chain order, as :func:`blockchain.asset.voting.get_proposal` objects.
With *asset_name*, only the proposals of that name; ``NAME#`` means the proposal for all
uniques of NAME.

  .. function:: blockchain.asset.voting.get_proposal(txid)

The node's ``getvoteproposal`` object:

::

  {"proposal", "height", "block_hash", "official", "asset_name", "options", "method",
   "ballots", "snapshot_height", "end_height", "quorum", "threshold", "document_hash",
   "first_height", "final_height", "status", ["error"]}

``status`` is one of invalid, pending, open, closed, final. Error: "No such proposal".

  .. function:: blockchain.asset.voting.get_ballots(txid)

The ballot transactions of a proposal in chain order:

::

  [{"txid", "height", "choice", "snapshot_tag", "holders": ["address", ...], "status"}]

``status`` is empty for a countable ballot, else the first of "outside-window",
"wrong-snapshot", "bad-choice", "not-signed". A countable ballot can still be replaced by
the same holder's later ballot; the tally decides.

  .. function:: blockchain.asset.voting.get_tally(txid, ballots=[])

The node's ``auditvote(txid, ballots)`` result, unchanged. The node needs
``-assetindex``. Node errors come back with code 2.

Fee split and the community fund
--------------------------------

fee_split (deployment bit 19) splits asset fees between burn, a future-miner pool and a community fund.
Methods of protocol 1.15 and later. Results come from the node, cached per block. Amounts are integer base units
and ``shares`` are basis points. A server whose node has no fee split answers with an error.

  .. function:: blockchain.feesplit.info()

The node's ``getfeesplitinfo``: ``active``, ``height``, ``shares``, ``pool``, ``fund``, ``totals``,
``electorate`` and ``state_hash``.

  .. function:: blockchain.feesplit.amounts(amount)

How a fee of ``amount`` is split: ``{amount, burn, pool, fund}``.

  .. function:: blockchain.fund.info()

The node's ``getfundinfo``: balance, cap, spent, available, open and max_open proposals, deposit, windows,
quorum, threshold and veto in basis points.

  .. function:: blockchain.fund.proposals(status=null)

The node's ``listfundproposals``, newest first. ``status`` is one of voting, rejected, objection, vetoed,
payable, executed, expired or open.

  .. function:: blockchain.fund.proposal(txid)

The node's ``getfundproposal``.

  .. function:: blockchain.fund.subscribe()

SHA256 of ``state_hash`` (hex). A notification ``blockchain.fund.subscribe`` follows a block that changes it.

ChainLocks
----------

Native masternodes sign ChainLocks: a block that more than 60% of the period's signing set signed, two below
their tip. Methods of protocol 1.15 and later; a server whose node has no ChainLocks answers with nulls.

  .. function:: blockchain.clsig()

``{"node": lock or null, "coinbase": lock or null}``.

``node`` is the node's best ChainLock (``getbestchainlock``): ``height``, ``block_hash``, ``base_hash`` (the
block that chose the signing set), ``signers``, ``set_size`` and ``enforced``. It is the newest lock, but a
client can only take the server's word for it.

``coinbase`` is the newest ChainLock a miner put into a coinbase of the server's chain (an OP_RETURN output
holding ``clsg`` and the serialized CLSIG, checked by consensus): ``height``, ``block_hash``, ``base_hash``,
``signers``, ``set_size``, and the carrier ``carrier_height``, ``carrier_hash`` and ``tx_hash`` (the coinbase).
A client fetches the coinbase with ``blockchain.transaction.get`` and its proof with
``blockchain.transaction.get_merkle(tx_hash, carrier_height)``, checks both against its own headers, decodes
the output and compares ``block_hash`` with its header at ``height``: that lock is backed by work.

  .. function:: blockchain.clsig.subscribe()

As ``blockchain.clsig``, and a notification ``blockchain.clsig.subscribe`` with the new result whenever it
changes. The server polls its node every ``CLSIG_POLL`` seconds (default 2, 0 turns it off).

Names
-----

  .. function:: blockchain.name.resolve(name)

The node's ``resolvename`` object without wallet fields:

::

  {"name", "owner_token", "address", "source", "holder", "owner_outpoint", "owner_height",
   "confirmations", "pending_move", "record_status", ["record_detail"], ["record"],
   "reissuable", ["ipfs_hash"], "confusable_with", ["confusables_truncated"], "warnings"}

``pending_move`` comes from the server's mempool. ``confusable_with`` lists registered
names that look alike. Errors: "Not a name: ..." and "Name not registered: NAME".

  .. function:: blockchain.name.get_record(name)

The node's ``getnamerecord`` object:
``{"name", "record_status", ["record_detail"], ["record_txid"], ["record"], "holder"}``.

A wallet must resolve a name again right before it signs. There is no name subscription.

Post-quantum outputs and HTLCs
------------------------------

No new methods. A post-quantum output is hashed by its 34-byte program (``OP_2 <32
bytes>``), also in its asset form, so the ``blockchain.scripthash`` methods work for
post-quantum addresses. P2SH hash time-locked contracts are ordinary P2SH outputs.

Notifications
-------------

Binding proposals and ballots change the vault record, so ``v2.state_hash`` and the asset
status change and :func:`blockchain.asset.subscribe` notifies ``^NAME``. Holder entries
alone do not notify. Names and phase-1 votes have no subscription.

Compatibility methods (electrumx-evrmore only)
==============================================

electrumx-evrmore answers two methods of the server line before 1.11, for every protocol
version, because released electrum-evrmore wallets (protocol 1.10) still call them. They
exist for compatibility only; new clients use :func:`blockchain.scripthash.listunspent`
and :func:`blockchain.scripthash.get_balance` with assets. electrumx-ravencoin does not
have them.

  .. function:: blockchain.scripthash.listassets(scripthash)

The asset coins of a scripthash: ``[{"tx_hash", "tx_pos", "height", "name", "value"}]``.

  .. function:: blockchain.scripthash.get_asset_balance(scripthash)

``{"confirmed": {name: amount}, "unconfirmed": {name: amount}}``.
