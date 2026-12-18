# Elektron Net - EIP-2 (DOA-PQ) Implementation Impact Report

- **Version:** 0.2 (draft)
- **Date:** 17 December 2026
- **Audience:** Core developers, wallet maintainers, explorer, pool and service operators, AI research and engineering agents
- **Reference implementation:** [`elektron-net`](https://github.com/kutlusoy/elektron-net) (ground truth for the code facts cited here; this report does not change it)
- **See also:** [`eip-0002.md`](../eip-0002.md), [`eip-0002-doa-pq-research-paper.md`](eip-0002-doa-pq-research-paper.md), [`eip-0002-shrincs-plus-research-note.md`](eip-0002-shrincs-plus-research-note.md)
- **Discussion:** [Elektron Net Google Group](https://groups.google.com/g/elektronnet)
- **Status:** Informational analysis by source reading. The findings of Sections 4 and 5 were produced without executing code. Since then the consensus rules, the Core and Qt wallet (W2) and the mobile integration were implemented and tested on the `DOAPQ` branches of `elektron-net` and `elektron-net-mobile`, see Section 7.1. Pools, explorer and Electrum fork are unchanged.

---

## 1. Purpose and scope

EIP-2 specifies a post-quantum signature scheme and a new address family (`be1z...`, witness version 2, 40-byte program). The research paper describes the consensus and wallet design. This report answers a different question: which Elektron Net repositories are affected, what exactly has to change in each, and what must be done before any activation.

This is preparation for the EIP only. No repository other than this one is modified. Every finding below is a requirement or an observation for a later, separately reviewed implementation.

The report follows the language of the paper: MUST, SHOULD and MAY have their usual meaning, "PQ address" means a witness version 2 address with an exactly 40-byte program, and the paper's gates G0 to G3 are referenced where they apply.

## 2. Method, baselines and limits

Method: source reading of the default branch of each repository, using text search for address decoding, script type handling, signing paths and version constants, followed by reading of the matching code. No build, no test run and no network traffic against a node.

| Repository | Commit read | Date |
|---|---|---|
| `elektron-net` | `b41fabc` (branch `4.0.7`, which only adds hardening to `596278b`, the baseline of the paper) | 2026-11-27 |
| `elektron-net-mobile` | `6e62f05` (branch `4.0.7`, README change only against `main`) | 2026-11-23 |
| `elektron-net-mempool` | `6dc5fc3` | 2026-11-19 |
| `elektron-net-electrs` | `dd3a0de` | 2026-11-19 |
| `elektron-net-electrum` | `f42d9d8` | 2026-07-21 |
| `elektron-net-photonpool` | `79cc17c` (branch `4.0.7`) | 2026-11-23 |
| `elektron-net-pool` | `9ba8377` (branch `4.0.7`) | 2026-11-23 |
| `elektron-net-ppool` | `d220bcc` | 2026-09-07 |

Limits:
- Search-based review can miss call sites. Every "no impact" statement means "no relevant code found", not "proven unaffected".
- File and line references name the commit above and drift with later commits.
- The paper asks that its code facts be reproduced independently (AI-1, AI-6). The same applies here: all findings of Section 4 and 5 MUST be reproduced before they are used as an acceptance basis.
- The repositories `elektron-net-seeder`, `elektron-net-stack`, `elektron-net-startos`, `elektron-net-pool-startos`, `elektron-net-ppool-startos`, `elektron-net-pool-ui` and `elektron-net-ppool-ui` were checked only for address or script handling and found nothing relevant (see Section 5.8).

## 3. Summary

ML-DSA-44 is the initial primary and SLH-DSA-SHA2-128s is the precommitted standby, subject to G0-G3 approval. Both are stateless. The initial activation is expected no earlier than height 1,000,000; this is a planning assumption, not a consensus constant. All full nodes, including Android/ARM64 mobile full nodes, retain mandatory pruning at 197,280 blocks. No additional permanent UTXO bytes, index or per-output consensus metadata are introduced relative to the existing 40-byte DOA-PQ program. The existing classical address families remain supported. Recovery of keys and discovery of live outputs are distinct from safe spendability: at least one bound, secure and authorized path must remain available.

Core must enforce the ordered two-leaf commitment and three-item witness, with height-selected authorization. Wallets derive both keys; explorers and pools account for 3,772-byte primary and 7,926-byte standby serialized witnesses. Update activation/reorg/cache tests, fee estimates and witness parsing. Initial activation and subsequent switch have distinct compatibility requirements. Future unbound suites require authorized rotation and a separate EIP.


| Repository | Affected | Required work | Priority |
|---|---|---|---|
| `elektron-net` (node, Core wallet) | Yes, most | Consensus branch, activation, policy, pre-activation payment guard, PQ tooling decision | Guard now, consensus after G1 |
| `elektron-net-mobile` | Yes | PQ signer and recovery inside the app, strict address checks, UI changes | Guard now, rest after prototype |
| `elektron-net-mempool` | Yes | New address and script type, nonstandard logic, witness display | After prototype |
| `elektron-net-electrs` | Probably not | Regression test with a PQ output | After prototype |
| `elektron-net-photonpool` | Yes, small | Reject version 2 payout scripts before activation | Now |
| `elektron-net-pool`, `elektron-net-ppool` | Yes, small | Same rule in the address validator | Now |
| `elektron-net-electrum` | Only if PQ support is wanted | Strict address decoding, otherwise none | Optional |
| other repositories | No | Version bumps and documentation only | - |

Transition: the upgrade is designed so that nothing changes before activation and non-upgraded software keeps working on the same chain (Section 12). Miners are not disturbed at the Stratum level; the open risks are pool backends and propagation (Section 12.4).

Main conclusion: the first work is not the PQ scheme itself but a set of small guards. Several components accept `be1z...` addresses today and would pay to them before activation, where the output has no PQ authorization rule.

## 4. Cross-cutting findings

**F1. Version 2 addresses are accepted and paid to today.**
The paper requires wallets not to pay to a PQ address before activation is confirmed (Section 4.3, rule 3) and to treat only exactly 40-byte version 2 programs as PQ addresses (rule 2). Found:
- Node: `src/key_io.cpp:20,185-199` decodes any version up to 16 with a program of 2 to 40 bytes into `WitnessUnknown`. `src/addresstype.cpp:162` makes every `WitnessUnknown` a valid destination. `src/policy/policy.cpp` (`IsStandard`) treats such outputs as standard. `src/wallet/rpc/spend.cpp:526` only checks `IsValidDestination`. No check against witness version 2 was found in the send RPCs.
- Mobile: `wallet/Bech32.kt` decodes any version up to 16 with 2 to 40 bytes. `wallet/AddressCheck.kt` (`classify`) returns `Native` for every decodable address with the right prefix.
- Pools: `elektron-net-pool` validates payout addresses with `bitcoinjs.address.toOutputScript` (`src/models/validators/bitcoin-address.validator.ts`), which in the pinned library line (`bitcoinjs-lib` `^6.1.7`) is expected to accept future witness versions with programs of 2 to 40 bytes (to be reproduced). `elektron-net-photonpool` converts any Bech32 address into a script in `src/addr.rs` (`script_for_address`) without a version or length check.
- Electrum fork: `electrum/bitcoin.py` (`address_to_script`, around line 443) accepts witness versions 0 to 16 for any program.
Consequence: before activation a user or a pool can send funds to a `be1z...` address. Per Section 15 of the paper, before activation such an output lacks PQ authorization.

**F2. Spending a PQ output is blocked by current policy.**
`src/policy/policy.cpp` (`AreInputsStandard`, around line 235) rejects inputs with an unknown witness program as `bad-txns-nonstandard-inputs`. Without patch P3 of the paper, PQ spends are neither relayed nor accepted into the mempool. `elektron-net-mempool` mirrors this in `backend/src/api/common.ts` (around line 259): an input whose previous output type is `unknown` is flagged nonstandard.

**F3. The Core wallet has no PQ support and does not see PQ outputs.**
`src/outputtype.h` knows only legacy, P2SH-segwit, Bech32 and Bech32m. PQ outputs are not "mine" for the Core wallet. They would not appear in `listunspent` or in the balance. The paper's consensus prototype assigns PQ key handling, recovery and signing to an external wallet or tool (Sections 5 and 14). The owner direction of December 2026 is to prepare the Core wallet as a PQ wallet as well, because there are no third-party wallet vendors yet and not every user will install the mobile wallet (paper Section 14.3, EIP-2 class W2). What is missing is the guard of F1 and the work of Section 5.1.1.

**F4. The dust threshold assumes a cheap spend.**
`src/policy/policy.cpp` (`GetDustThreshold`) computes the spend cost of any witness program as a P2WPKH spend (107 witness bytes with the segwit discount). A PQ spend carries about 3.8 KB primary / 7.9 KB standby of witness data. The threshold therefore understates the cost of spending small PQ outputs. Whether to change it is a policy question for the prototype (Section 6).

**F5. Explorers classify unknown scripts as unknown.**
`elektron-net-mempool` maps every script type that Core reports as `witness_unknown` to `unknown` (`backend/src/api/bitcoin/bitcoin-api.ts:366-384`, `backend/src/api/transaction-utils.ts:531-546`), and the frontend recognizes only the `q...` (version 0) and `p...` (version 1) suffixes (`frontend/src/app/shared/address-utils.ts:84-122`). A `be1z...` address has 74 characters and falls through to `unknown`.

**F6. Address length and display.**
A PQ address has 74 characters on mainnet (`be` + `1` + 1 version character + 64 data characters + 6 checksum characters) and 75 on the test networks (`tbe` and `rbe` are one character longer), compared with 42 for P2WPKH and 62 for P2TR. This affects QR codes, address grouping and emphasis in the mobile app, input fields, and any fixed-width layouts or regular expressions.

**F7. The mobile app signs through the Core wallet.**
`elektron-net-mobile` creates descriptor wallets in the bundled node and signs with `walletprocesspsbt` and `signrawtransactionwithkey` (`wallet/SendEngine.kt`, `wallet/PsbtTools.kt`, `wallet/SweepEngine.kt`, `wallet/FeeBumper.kt`). The seed material is in the app (`wallet/Bip39.kt`, `wallet/Bip32.kt`, `wallet/Descriptors.kt`). PQ signing needs a signer in the app itself, because the Core wallet cannot sign PQ.

**F8. electrs is type-agnostic.**
`elektron-net-electrs` indexes by `ScriptHash::new(&script_pubkey)` (`src/index.rs`, `src/mempool.rs`) and reads snapshot scripts with the standard compressed script format, where non-template scripts are stored as raw length-prefixed bytes (`src/snapshot.rs`). A 42-byte PQ script fits that path. This is expected to work unchanged but is not verified.

## 5. Per-repository requirements

### 5.1 `elektron-net` (node and Core wallet)

Out of scope of this EIP preparation: any code change. The requirements are listed so that the later implementation plan is complete.

Consensus and policy (paper patches P0 to P3):
- Verifier branch for witness version 2 with a 40-byte program in `src/script/interpreter.cpp` (`VerifyWitnessProgram`), new script verification flag and `GetBlockScriptFlags` in `src/validation.cpp`, activation height in `src/consensus/params.h` and `src/kernel/chainparams.cpp`, vendored verifier in `src/crypto/`.
- Policy: allow relay of valid PQ spends (`AreInputsStandard`), mempool and cache integration, reorg behavior at the activation boundary.
- The paper states that block header, pruning, MuHash, snapshots and attestation stay unchanged because the full script is serialized into MuHash (`src/kernel/coinstats.cpp`). This MUST be confirmed independently, including a snapshot bootstrap and a spend of an older PQ output with block bodies pruned.

Wallet and RPC (not in the paper's patch list, required by F1 and F3):
- Guard: the send RPCs (`sendtoaddress`, `sendmany`, `send`, `walletcreatefundedpsbt`, `sendall`) MUST refuse destinations of witness version 2 with a 40-byte program until activation is confirmed, and MUST NOT treat version 2 programs of other lengths as PQ addresses.
- Owner direction: the Core wallet becomes a PQ wallet in a track separate from the consensus patches (Section 5.1.1). The external tool stays permitted.
- Recovery export: the paper prefers the existing `dumptxoutset` with a verified parser. Whether the optional `exportpqprograms` RPC is needed is open.
- `getaddressinfo`, `validateaddress` and `decodescript` SHOULD report the PQ address type once defined, so that services can detect it.
- Documentation: `doc-elektron/BITCOIN_CORE_DIFF.md` and the whitepaper need entries once code exists.

Tests: legacy and PQ mixed inputs, boundary and reorg tests at the activation height, old and new node comparison, snapshot and pruning tests with checkpoint bodies absent.

#### 5.1.1 Core wallet integration

Follows paper Section 14.3 (stages CW-0 to CW-4). Code facts at `b41fabc`, to be reproduced:

| Stage | Where in the code |
|---|---|
| CW-0 guard | send RPCs in `src/wallet/rpc/spend.cpp` (destination check at line 526 is `IsValidDestination` only); `WitnessUnknown` is a valid destination (`src/addresstype.cpp:162`) |
| CW-1 PQ module | new code next to the wallet key handling in `src/wallet/`; the signer and key generation must share the pinned vendored source with the consensus verifier in `src/crypto/` |
| CW-2 receive and recover | `src/outputtype.h` (new output type), `ParseOutputType`, `getnewaddress` in `src/wallet/rpc/addresses.cpp`, default type `m_default_address_type` in `src/wallet/wallet.h:773` stays Bech32, ownership detection in the wallet script-pubkey managers (`src/wallet/scriptpubkeyman.h`), recovery by extending `CWallet::ScanUTXOSet()` (`src/wallet/wallet.cpp:2021`, already used for the pruned-node recovery) |
| CW-3 spend | input weight in `CalculateMaximumSignedInputSize` and `MaxInputWeight` (`src/wallet/spend.cpp:70-106`), coin selection (`src/wallet/coinselection.cpp`), signing path, fee estimation |
| CW-4 surface | RPC results, `src/wallet/migrate.cpp` (wallet migration), `src/wallet/interfaces.cpp`, Qt GUI, `doc-elektron/BITCOIN_CORE_DIFF.md` |

Finding on the root (paper Section 14.3, open point 1), resolved: the PQ seed comes only from the BIP32 master key (hardened `m/2'/0'`, Master Root Isolation of EIP-2). A wallet with only an account-level extended key or a single private key has no root, reports that PQ derivation is unavailable and accepts an explicit seed; several different master keys in one wallet are refused as ambiguous. Still open: how PSBT handles PQ inputs without breaking the mobile wallet's PSBT flows.

### 5.2 `elektron-net-mobile`

Facts: the wallet is the node's descriptor wallet (`wallet/WalletBootstrap.kt`, `createwallet`, `importdescriptors`), new addresses come from `getnewaddress` with `address_type` `bech32` (`wallet/ReceiveWallet.kt`), and the node runs pruned.

Required:
- Strict address handling (F1): `Bech32.decode` and `AddressCheck.classify` MUST distinguish PQ addresses (exactly 40-byte version 2 programs) from unknown witness versions. Until activation is confirmed the app MUST refuse to send to a PQ address, `PaymentUri` and the address book MUST apply the same rule, and the app MUST NOT offer `be1z...` as a receive type.
- PQ module: root and KDF, locator and tag, commitment, address derivation, signing and the transaction builder as described in Section 14 of the paper, running in-process because the node must never receive seed, root or recognition key.
- Transaction building without PSBT: the paper says not to assume PSBT support for unknown witness signing, so the app needs an internal transaction and prevout bundle, fee display and a mixed-input test.
- Recovery: after a seed-only restore the app reads a complete export of the current UTXO set from its own node, filters by tag and verifies the commitment. Memory and time on phones are unmeasured. `wallet/CoinRefresh.kt` and the existing `rescanutxoset` flow are not sufficient, because they only see scripts the Core wallet knows.
- Exposure states EXPOSED, UNKNOWN and CONCEALED (Section 5 of the paper) need local storage. After a seed-only restore all recovered keys are UNKNOWN.
- UI: 74-character (mainnet) and 75-character (test networks) addresses (`AddressFormat`, QR density, scanning), a visible "PQ address" label, a warning about the 3.8 KB primary / 7.9 KB standby witness and its fee, the threat level display, and updates to the backup texts.
- Crypto library: the app needs both ML-DSA-44 and SLH-DSA-SHA2-128s implementations with official known-answer tests. Section 11 lists the candidates found and the open checks. The app currently has no cryptography library dependency besides the Android framework (`app/build.gradle.kts`), `minSdk` is 28 and the ABIs are `arm64-v8a` and `x86_64`.
- Build and release: a new node version (EIP-2 activation) changes the release tag `v<node version>-m<wallet version>`.

### 5.3 `elektron-net-mempool`

Facts: see F2, F5 and F6.

Required:
- Frontend: extend `AddressType` and `detectAddressType` (`frontend/src/app/shared/address-utils.ts`) with a PQ type (prefix `be1z`, `tbe1z` on the test networks, `rbe1z` on regtest; `z` plus 70 characters of the Bech32 alphabet after the prefix). The address page, search and link rendering MUST handle it. Show the PQ address type and the PQ witness (two items, public key and signature) in a collapsible block, because a PQ witness is far larger than anything the layout expects.
- Backend: map scripts of the form `OP_2 PUSH40` to a PQ type in `translateScriptPubKeyType` (both copies) instead of `unknown`, because Core reports them as `witness_unknown`.
- Nonstandard and audit logic (`backend/src/api/common.ts`): outputs of unknown witness versions are already treated as standard where they are valid witness programs, but spends of unknown prevouts are flagged nonstandard. After the policy change of F2 the explorer MUST stop flagging valid PQ spends, otherwise block audit and the transaction feature flags would be wrong. The flagging MUST stay in place before activation.
- Size and fee displays: a PQ payment is about 8.5k weight units, so charts, fee tables and "virtual size" tooltips need review.
- Address-to-script conversion uses `validateaddress` of the node, so no change is expected there once the node knows the type.
- Tests: fixtures with a PQ address, a PQ output and a PQ spend in `backend/src/__tests__`.

### 5.4 `elektron-net-electrs`

Expected: no change. Required: a regression test on regtest (or a recorded fixture) with a PQ output and spend, covering `scripthash` history, mempool entries and the snapshot parser (`src/snapshot.rs`, raw script path). The project documentation `doc/elektron.md` needs a note once PQ is active.

### 5.5 Pools: `elektron-net-photonpool`, `elektron-net-pool`, `elektron-net-ppool`

- `elektron-net-photonpool`: `src/addr.rs` `script_for_address` MUST reject witness version 2 programs of length 40 until activation is confirmed, and SHOULD reject unknown versions in general. Coinbase payouts to a PQ address before activation would be unprotected.
- `elektron-net-pool`: `BitcoinAddressValidator` MUST apply the same rule. Whether payouts and miner-supplied addresses go through this validator everywhere was not checked.
- `elektron-net-ppool`: no address validation of this kind was found in the searched code. The coinbase and payout path was not read in detail and needs a check.
- After activation: payouts to PQ addresses are a policy decision for each pool. A coinbase output is spent later like any output, so the 3.8 KB primary / 7.9 KB standby spend cost lands on the miner.

### 5.6 `elektron-net-electrum`

The fork's `address_to_script` (used to build payments) accepts witness versions 0 to 16 with any program, while its typed output classification raises "not implemented" for versions above 1 (`electrum/bitcoin.py`). It is not a PQ wallet. If it stays supported it MUST NOT pay to PQ addresses before activation. Full PQ support would be a separate project because Electrum's key and signing model does not provide the primitives.

### 5.7 Release and packaging repositories

`elektron-net-startos` (node version), `elektron-net-photonpool` (`NODE`), `elektron-net-pool` (`package.json`) and `elektron-net-mobile` (release tag) follow the node version. No script-type logic was found there.

### 5.8 No impact found

`elektron-net-seeder`, `elektron-net-stack`, `elektron-net-pool-startos`, `elektron-net-ppool-startos`, `elektron-net-pool-ui`, `elektron-net-ppool-ui`. The UI repositories display addresses supplied by their backends. They SHOULD be checked once the backends accept PQ addresses.

## 6. Open decisions for the owner

1. **PQ tooling.** The Core wallet integration is the owner direction (paper Section 14.3). Open: whether an external tool is built in addition, and whether the mobile app and the Core wallet share one module or implement the same test vectors separately.
2. **Dust and relay policy** for PQ outputs (F4): keep the P2WPKH-based threshold, raise it for PQ programs, or add a PQ-specific rule.
3. **Guard design.** Where the pre-activation refusal is configured: a hard-coded height, a chain parameter, or a node-reported flag that wallets and services can query. Services without a node (Electrum fork, mobile without a node) need a rule that does not depend on node state.
4. **Recovery export.** Parser on `dumptxoutset` only, or the optional `exportpqprograms` RPC.
5. **Mobile recovery limits.** Maximum acceptable scan time and memory on a phone, to be measured at G1.
6. **Explorer semantics.** How PQ spends are shown before activation (as nonstandard) and after (as standard), and how they are counted in block statistics.
7. **Mobile crypto library.** Pure-Java library (Bouncy Castle) versus native library (Rust crate or C library through the NDK), decided after the measurement of Section 11.
8. **Suite dependency.** All sizes, address examples and test vectors depend on the suite chosen at G1. The 74- or 75-character address and the 40-byte program do not depend on it, the witness sizes do.

## 7. Work packages and order

| Package | Content | Depends on | Gate |
|---|---|---|---|
| WP-A | Pre-activation payment guards in the node wallet (stage CW-0), mobile, pools and the Electrum fork | none | before any PQ address exists |
| WP-B | Reproduce the code facts of this report, inventory of live witness programs | none | G0 |
| WP-C | Test vectors (addresses valid and invalid, derivation, commitment, recovery), published before wallet vendors are asked to implement | paper P1 | G1 |
| WP-D | Regtest prototype of the verifier, policy and activation (paper P1 to P3) | WP-B | G1 |
| WP-E | PQ tool or module with recovery and transaction builder | WP-C | G1 to G2 |
| WP-F | Explorer changes (mempool frontend and backend), electrs regression test | WP-D | G2 |
| WP-G | Mobile integration: signer, recovery, UI, release | WP-E | G2 |
| WP-H | Pool payout rules after activation, documentation of all repositories | WP-D | G3 |
| WP-I | Core wallet integration, stages CW-1 to CW-4 (paper Section 14.3) | WP-C, G1 | G2 |
| WP-J | Repair the functional test framework and run the rehearsals of Section 12.6 | none | G0 |
| WP-K | Readiness measurement, pool coordination, minimum versions and release communication (Section 12) | WP-J | G2 |

WP-A is the only package that does not depend on any research result and prevents a loss of funds today.

### 7.1 Implementation status

| Item | State |
|---|---|
| WP-A, Core wallet (CW-0) | Implemented on branch `DOAPQ` of `elektron-net` in `CreateTransactionInternal` (`src/wallet/spend.cpp`), so every send path, the GUI and the fee bumper are covered. Chain parameters `PQActivationHeight` (-1 = never) and `PQActivationConfirmations` (6, placeholder), regtest option `-testpqactivationheight`. Unit tests and a regtest run pass. |
| `ispq` detection (Section 5.1) | `validateaddress`, `getaddressinfo`, `decodescript` return `ispq: true` for version 2 programs of exactly 40 bytes. |
| PQ wallet (CW-1 to CW-4), Core and Qt | Implemented on `DOAPQ`: opt-in PQ addresses, ownership detection, `importpqseed`, `dumppqseed`, `listpqunspent`, `sendpq`, coin control. The seed follows from the master key only (typed access in `DescriptorScriptPubKeyMan::GetMasterExtKey`, found across all descriptors, secure memory), see `doc-elektron/guideline-pq-wallet-recovery.md` in `elektron-net`. Vectors and a cross-check with the reference model: `test/functional/wallet_pq_vectors.py`. |
| WP-A, mobile wallet | Implemented on branch `DOAPQ` of `elektron-net-mobile`: PQ receive and send switches, balance, restore from the recovery words (also on pruned nodes), sweep of a private key to a normal or PQ address. Not tested on a device. |
| Wallet recovery (Core, Qt, mobile) | A UTXO scan recognises PQ outputs at any index from the locator, independent of the lookahead, and claims an output only when the complete program matches. A seed import on a pruned or syncing node stores a pending recovery in the same database transaction as the seed. A failed write of a recovered output aborts the scan, keeps the pending flag and is undone so a retry stores it. Covered by `wallet_pq_recovery.py`, `wallet_pq_deferred.py` and `pq_wallet_tests`. Recovery time on a production-sized UTXO set is not measured. |
| Explorer, activation parameters, audit | Open: explorer support, mainnet and testnet activation height, confirmation depth, the inventory of existing 40-byte version 2 outputs and an independent audit. |
| WP-A, pools, Electrum fork | Open. |
| WP-J | Partly done. Framework names, protocol version, template-based blocks, node-made forks and several rehearsal tests are repaired, see Section 12.6. Hand-built blocks and Bitcoin values in many tests are open. |
| `verifychain` level 4 | Fixed in the same branch, see Section 12.6. |

The value of `PQActivationConfirmations` and the guard design (open decision 3 of Section 6) still need the owner's decision. The guard currently is a chain parameter.

## 8. Conformance checklist per component

Rules refer to Section 4.3 of the paper. The classes W1 (paying software), W2 (PQ wallet) and W3 (observing software) are defined in [`eip-0002.md`](../eip-0002.md): the Core wallet and the mobile wallet are W1 now and W2 after their PQ signers exist, the pools and the Electrum fork are W1, and the explorer is W3.

| Rule | Node wallet | Mobile | Pools | Explorer | Electrum fork |
|---|---|---|---|---|---|
| 1 Bech32m for version 2, reject Bech32 checksum | decoder exists | decoder exists | check | display only | check |
| 2 PQ only for exactly 40 bytes | missing | missing | missing | needed | missing |
| 3 no payment before activation | missing | missing | missing | not applicable | missing |
| 4 no invented prefixes or variants | ok | ok | ok | ok | ok |
| 5 derivation exactly as paper | not applicable | WP-G | not applicable | not applicable | not applicable |
| 6 pass published test vectors | WP-C | WP-C | not applicable | WP-C | not applicable |
| 7 show type and cost warning | optional | WP-G | optional | WP-F | not applicable |
| 8 `be1q` stays default | ok | ok | ok | not applicable | ok |

## 9. Verification plan

Before this report is used as an acceptance basis:
1. Reproduce every file and line reference of Sections 4 and 5 on the pinned commits and record deviations (AI-1, AI-6).
2. Test F1 on regtest: create a version 2 40-byte address with the node's address tooling, send to it from the Core wallet, the mobile engine and a pool payout path, and record the result.
3. Test F2 and F5 with a handcrafted output and spend on regtest against the node and the mempool backend.
4. Test F8 with a PQ output through electrs, including a snapshot bootstrap.
5. Measure the items listed as unmeasured: mobile recovery scan, explorer rendering of an 8k weight unit witness, relay limits.
6. Measure SLH-DSA-SHA2-128s key generation, signing and verification on a reference phone for each library candidate of Section 11, and run the official known-answer tests (NIST ACVP) against each.
7. Load-test each pool backend with a template that contains PQ-sized transactions (template parsing time, job latency, stale shares, block submission) and measure block propagation with and without the PQ policy on the receiving nodes.

## 10. Rationale and limits of this document

The report is deliberately separate from the EIP text so that the EIP stays a specification and the research paper stays a design. It contains no normative requirement of its own. Normative statements belong in `eip-0002.md` and the paper. Where this report says MUST it restates a rule of the paper for a concrete component, or names the component-specific consequence of such a rule.

Several components of the Elektron Net stack are derived from Bitcoin ecosystem code. Behavior of unknown witness versions in those codebases is inherited, not designed by this project, which is why the guards of WP-A are needed even though PQ is not implemented.

## 11. Android library research for the SLH-DSA suite

Question: is there a suitable library for SLH-DSA-SHA2-128s on Android (Kotlin app, `minSdk` 28, ABIs `arm64-v8a` and `x86_64`)?

Method and limits: web search only, state of December 2026. No library was built, run or benchmarked, and no source code was read. Statements below are taken from the cited pages and are marked where they are an inference. The result is a candidate list, not a selection. The binding suite choice is made at G1 and the library choice follows from the measurements of Section 9.

| Candidate | Language and form | Evidence found | Open points |
|---|---|---|---|
| Bouncy Castle `bcprov-jdk18on` | Java, Gradle dependency, no native build | SLH-DSA with pre-hash and a context parameter added to the provider and the lightweight API in 1.79 (30 October 2024), parameter `slh_dsa_sha2_128s` listed in the JCA spec, current release line 1.87 with a dedicated SLH-DSA engine behind `SLHDSASigner` | Pure-Java speed of signing on phones is unmeasured. The old `pqc.crypto` SLH-DSA classes were removed in 1.86, so new code MUST use the `org.bouncycastle.crypto` classes. Android ships its own repackaged copy of Bouncy Castle that lags upstream, so the app MUST bundle its own copy. Using the lightweight API instead of the JCA provider name avoids a clash with the platform provider (inference, to be verified) |
| RustCrypto `slh-dsa` and the separate `slh_dsa` crate | Rust, native library behind JNI or UniFFI | Pure-Rust implementations of FIPS 205; the second crate supports all 12 parameter sets and compares keys and signatures byte for byte against the RustCrypto crate in its tests | The RustCrypto crate is described as community maintained and not FIPS validated. No Android-specific reports found. Adds a Rust toolchain to the app build |
| `pq-code-package/slhdsa-c` (also the primary SLH-DSA implementation in liboqs) | C, buildable with the NDK | Licence MIT, ISC or Apache 2.0; listed in liboqs as "best effort" maintenance and community tier; a downstream wrapper calls it unaudited and experimental | No information found on constant-time behavior or on Android builds. No evidence of a maintained `liboqs-java` or JNI wrapper with SLH-DSA |

Observations:
- The mobile repository already contains an NDK build setup for the node (`native-build/` in `elektron-net-mobile`), so a native library is possible without a new kind of build.
- No benchmark of SLH-DSA-SHA2-128s on a smartphone was found. A NIST PQC forum discussion calls the 128s signing slow and an OpenTitan team names its verification speed as a challenge on their platform. Neither figure applies to Android phones.
- No independent audit, constant-time analysis or side-channel evaluation was found for any candidate. For a wallet that signs with seed-derived keys this is a separate review item, in line with the crypto review of the paper (AI-2).
- All findings are for SLH-DSA-SHA2-128s. ML-DSA-44 also requires native integration and independent testing; these SLH findings alone do not establish compatibility.

Proposed next steps, to be tracked as part of WP-E and WP-G:
1. Add Bouncy Castle (current release line, with the `org.bouncycastle.crypto` classes) to a throwaway prototype, run the official known-answer tests, and measure key generation, signing and verification on a reference phone.
2. If signing time on the reference phone exceeds the pre-registered budget of the paper (Section 17.1), repeat the measurement with a Rust crate and with the C library through the NDK.
3. Record the library version, build flags, licence, test results and review status in the freeze manifest of the paper (Section 18) before any wallet release.

Sources (accessed December 2026):
- Bouncy Castle release notes: https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md
- Bouncy Castle 1.79 SLH-DSA parameter spec: https://downloads.bouncycastle.org/java/docs/bcprov-jdk13-javadoc/org/bouncycastle/jcajce/spec/SLHDSAParameterSpec.html
- Bouncy Castle `bcprov-jdk18on` API documentation: https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/
- Android platform copy of Bouncy Castle: https://android.googlesource.com/platform/external/bouncycastle/+/947a733d/README.android
- Rust crate documentation (`slh_dsa`): https://docs.rs/lattice-slh-dsa/latest/slh_dsa/
- liboqs SLH-DSA page: https://openquantumsafe.org/liboqs/algorithms/sig/slh-dsa
- NIST PQC forum discussion: https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/vtMTuE_3u-0

## 12. Smooth transition and compatibility plan

Goal: the PQ upgrade MUST NOT disturb the existing operation of nodes, miners, wallets and services. Before activation nothing changes for anyone. After activation, software that has not been upgraded keeps working on the same chain for everything except PQ outputs.

Chain facts used here (explorer API, December 2026, estimates at about 1,300 blocks per day): tip height about 342,900 with an average block time of about 68 seconds; the next checkpoint at height 394,560 is about 40 days away; the already scheduled PoW limit activation of release 4.0.6 at height 500,000 is about 120 days away; the nominal 137 day pruning window of 197,280 blocks is about 155 days at the real block time.

### 12.1 Principles

1. One switch: the activation height. Until the tip of the connected chain has reached the published activation height, a PQ-aware node behaves exactly like a node without the rule for validation and mining; its relay policy is the only difference (principle 3, paper Section 15). Everything that is safe without the rule is deployed early and is active from the first day (Section 12.3).
2. One change at a time: the PQ activation height MUST keep a safe distance from other scheduled consensus changes, in particular the height 500,000 of release 4.0.6, and MUST NOT share a release with unrelated consensus changes.
3. Relay policy from the release, enforcement at the height. The release that contains the PQ code puts the rule into the standard (relay) flags from the release on and treats version 2 outputs as nonstandard before the height, as in the paper (Section 4.1, items 6 and 7). It is published together with the activation height and with enough lead time that operators can update before the height is reached.
4. No receiving before enforcement: wallets and services do not create or accept PQ outputs until activation is confirmed (EIP-2, W1 rule 2). Confirmed means that the tip height of the connected chain is at least the published activation height plus the confirmation depth k published with it. Every component compares the tip height with the same published numbers; no separate readiness protocol is needed.
5. Parallel address families: `be1q`, `be1p` and `be1z` run side by side. Existing funds, addresses and payments are not touched, and each payment chooses its family. This guarantees continuity of existing operation. It does not make a payment to `be1z` safe before activation, which is why the refusal of Section 12.3 is active from the start.
6. No rollback: after funds exist in PQ outputs the rule cannot be withdrawn, so every defer or abort decision is taken before the height is published (paper Section 15, step 5).

### 12.2 Essential items

| ID | Item | Why it matters | Owner repository |
|---|---|---|---|
| T1 | Coordinate with the scheduled height 500,000 and set a minimum node version for both changes | Two flag days close together multiply the risk | `elektron-net` |
| T2 | Pools and miners enforce the rule before or at activation; template creation uses the same PQ script flags as validation | A non-enforcing majority of hash power can mine invalid PQ spends, which upgraded nodes reject | `elektron-net`, `elektron-net-pool`, `elektron-net-ppool`, `elektron-net-photonpool`, `mining/` tools |
| T3 | Readiness measurement with real data: node versions of reachable peers (crawler of `elektron-net-seeder`, `getpeerinfo`), mining share by pool, explorer statistics | Paper gate G2 asks for objective criteria but names no source | `elektron-net-seeder`, `elektron-net-mempool` |
| T4 | Inventory of existing version 2 outputs of exactly 40 bytes on mainnet (paper Section 15, step 1) | Such outputs would become spendable only with a valid PQ signature | `elektron-net` (export and parser) |
| T5 | Repair the functional test framework for Elektron Net (Section 12.6) | Without it there is no mixed-version rehearsal and no reorg test across the activation height | `elektron-net` |
| T6 | Differential tests of the PQ verifier against a second implementation and the official NIST test vectors (ACVP) | A verifier that differs between implementations splits the chain | `elektron-net` |
| T7 | Relay policy is active from the release with the PQ code, consensus enforcement starts at the activation height published with it, with lead time | Nodes without the policy do not relay PQ spends and reject them as nonstandard | `elektron-net` |
| T8 | Release notes with schedule, minimum versions and a clear instruction for each operator type | Operators of pools, exchanges, explorers and nodes need dates and actions | all |

### 12.3 Rollout

The plan has three steps. The activation height is the only switch of the consensus rule; everything else is deployed early where it is safe.

**Step 1: deploy now and keep active.** None of these changes alters validation, relay of valid transactions or mining, and none depends on PQ code:
- the refusal to pay to witness version 2 addresses until activation is confirmed, in the Core wallet (stage CW-0), the mobile wallet, the pools, the Electrum fork and any service (WP-A),
- recognition and display of PQ addresses and scripts in the explorer, including the PQ type and the large witness (WP-F),
- hardening of the pool backends for large templates and a load test with PQ-sized templates (Section 12.4),
- the repaired functional test framework and the rehearsal setup (WP-J),
- readiness measurement of node versions and mining share (T3), the inventory of version 2 outputs (T4), test vectors (WP-C), and release communication (T8).

The PQ code of the wallets (key derivation, recovery, signer, address type, user interface) can be part of the same builds. Using it is locked by the height rule of Section 12.1, principle 4: until activation is confirmed the wallets neither create nor accept PQ addresses.

**Step 2: release with the PQ code and the activation height.** One node release that contains the verifier, the relay policy, the activation height and the wallet functions. Before the height nothing changes in consensus for anyone; upgraded nodes only apply the relay policy of principle 3. Operators and pools update during the lead time (T2), and the readiness measurement shows whether enough hash power and nodes are ready (gate G2). If the criteria are not met, the height is published later; once it is published it is not moved (Section 12.1, principle 6).

**Step 3: activation and enabling.** At the height the upgraded nodes enforce the rule. After the confirmation depth k the wallets enable PQ addresses, the explorer marks valid PQ spends as standard, and pools may pay to PQ addresses.

What goes out only with the code release and the height: the verifier, the relay policy for PQ spends, and the use of PQ addresses.

### 12.4 Mining: will miners keep working undisturbed?

Short answer: for the mining hardware and the Stratum protocol, yes. The risks are in the pool backends, not in the miners.

Facts from the pool code and the PQ design:
- A Stratum V1 job carries the previous block hash, the coinbase parts, the merkle branch, version, bits and time (`elektron-net-pool` `MiningJob.ts` builds the job from the template). Transaction contents, their number and their sizes do not appear in it. The block header stays 80 bytes (paper Section 1). PQ transactions only change the merkle branch, which grows by one hash per doubling of the transaction count. ASIC and CPU miners therefore see no new field and no larger job.
- The coinbase and the UTXO attestation do not change. The attestation commits to the UTXO set through MuHash, and PQ outputs enter it like any other script (paper Section 4). Pools keep using the required outputs of the template.
- `elektron-net-pool` requests templates with `rules: ['segwit']`, parses every template transaction with `bitcoinjs.Transaction.fromHex(t.data)`, take the merkle leaves from the transaction hashes without witness, and submit the block with `block.toHex(false)`, which serializes witnesses (`src/services/stratum-v1-jobs.service.ts`, `src/models/StratumV1Client.ts`). The code has no PQ-specific assumption, but it has never seen witnesses of 3.8 KB primary / 7.9 KB standby. `elektron-net-ppool` has the same file structure (`MiningJob.ts`, `StratumV1Client.ts`) and is expected to behave alike; it was not read in detail.
- `elektron-net-photonpool` reads the transaction `data` of the template and streams it to its workers in length-prefixed records split into chunks of 60,000 bytes (`MAX_TX_CHUNK` in `src/photon/msg.rs`, `src/photon/gateway.rs`). A transaction larger than one chunk continues in the next, so PQ transactions fit by design. The frame limit of 64 KB applies per chunk.
- A height-gated rule needs no new template rule: no version bits are involved, so pools that do not know the rule can still request templates.

Where miners can be disturbed:
1. **Template size and job latency.** A block full of PQ spends is up to about 4 MB, and the template JSON with hex data is about twice that. Pools refresh templates frequently, so parsing, RPC timeouts and memory use of the pool backend (Node.js) can delay new jobs and cause stale shares. This has not been measured. A load test with a PQ-sized template MUST be part of the rehearsal, and operators can bound the template with the node option `-blockmaxweight`.
2. **Block propagation.** Nodes that do not relay PQ spends (not upgraded, or policy not active) do not have these transactions in their mempool. Compact block reconstruction then needs a round trip to fetch every missing transaction. Pools on such nodes see slower block propagation and a higher orphan rate. Upgraded pools are not affected.
3. **Pools running an old node after activation.** Their templates simply contain no PQ transactions, because the old policy rejects them. Their blocks remain valid, so mining continues. They lose the fees of PQ transactions and propagate blocks with PQ transactions slower (item 2).
4. **Unvalidated pool code paths.** Whether the pools' RPC clients and Stratum servers handle responses of this size, and whether coinbase address handling stays correct, MUST be tested. `elektron-net-ppool` and the external miner tools in `elektron-net/mining/` were not read for this.
5. **Payout addresses.** Pools MUST not pay to PQ addresses before activation (Section 5.5).

Conclusion for operators: miners keep working. Pool operators have to upgrade the node before the enforcement height (T2), run a load test with PQ-sized templates, and watch the orphan rate in the first days after activation.

### 12.5 Behavior of non-upgraded software after activation

| Software | Behavior | Risk |
|---|---|---|
| Node without the PQ rule | Follows the same chain while a majority of hash power enforces the rule. Accepts blocks and unconfirmed transactions that spend PQ outputs without a valid signature. Does not relay valid PQ spends (nonstandard) | Receiving a PQ payment on such a node is unsafe |
| Exchange or service on such a node | Operates as before for all other payments | MUST NOT credit PQ deposits |
| Old wallet restoring a new seed | Does not see PQ outputs and shows a lower balance | Users fear lost funds; backup and release texts MUST name the minimum wallet version |
| Mobile app without update | Runs its bundled old node | Same as the first row; update prompts needed |
| Explorer without update | Shows PQ outputs as unknown and flags their spends as nonstandard | Misleading statistics only |

### 12.6 Test infrastructure and rehearsal

The functional test framework of `elektron-net` did not run against Elektron Net, which was found while testing release 4.0.7 (December 2026). Repaired on branch `DOAPQ` (details in `doc-elektron/guideline-functional-test-framework.md` of `elektron-net`):
- the P2P version is 70017, the binaries and files are named `elektron*`, `elektrond.pid` and `elektron.conf`,
- `create_block` takes the attestation and witness commitment outputs from a `getblocktemplate` result,
- the `getblocktemplate` result documents `coinbase_required_outputs` and `coinbase_script_sig_prefix`,
- forks for reorg tests are built by the node (`create_empty_fork`, `submit_fork`), so they carry a valid attestation, and the nodes that received them invalidate them,
- regtest constants (reward 5 coins, difficulty bits, halving period) follow the chain parameters,
- `rpc_blockchain`, `rpc_generate`, `feature_muhash_attestation_activation` and the mempool reorg tests `mempool_resurrect`, `mempool_truc`, `mempool_updatefromblock`, `mempool_packages`, `mempool_ephemeral_dust` and `wallet_v3_txs` pass.

Still open: tests that build blocks by hand need a node-made attestation and the correct difficulty bits, tests with fixed Bitcoin values (`wallet_basic`, `rpc_psbt`, `wallet_send`) need new values, and `-txindex`, `-txospenderindex` and `-reindex-chainstate` are not available on pruned nodes, so `rpc_txoutproof` and `rpc_gettxspendingprevout` were removed and others need a rewrite.

Findings that matter for the rehearsals:
- `verifychain` with check level 4 reported every healthy chain as corrupted. Fixed (`fix-report-verifychain-level4-attestation.md`). A false report could force a full resync of a pruned node.
- Regtest only, fixed: with `PowLimitFixActivationHeight = 1` the minimum-difficulty rule returned the post-fix limit (`0x1f07ffff`) after a time gap longer than two block spacings, while a block that followed quickly returned the genesis bits (`0x207fffff`). The required bits depended on block timing, and a fork built in real time could carry less work than a chain built after a mock time jump. Regtest now sets the height to -1, so its bits are constant, as the fix report intended. Mainnet is not affected, because the minimum-difficulty rule is off there after height 150,000 and the fix applies from 500,000. Testnet and Testnet4 are not affected, because their genesis bits (`0x1d7fffff`) are harder than the limit, so the walk back returns the real difficulty.
- New P2P message types MUST NOT be longer than 12 bytes (`CMessageHeader::MESSAGE_TYPE_SIZE`). A longer name asserts in the V1 header and is silently corrupted in the V2 transport. The snapshot messages were shortened once for this reason.

Required rehearsals: a regtest and Testnet4 network with old and new nodes and miners, a reorg across the activation height, snapshot bootstrap near a checkpoint, a pool load test with a PQ-sized template, and a node restart with the self-heal path of release 4.0.6.

### 12.7 Open decisions

1. Activation by height only, or with a signaling period in addition.
2. The minimum lead time between publishing the height and activation, and the criteria that defer the activation.
3. Whether the node reports its version in a way that lets the crawler count PQ-capable nodes (the user agent is enough if every PQ release changes it).
4. Minimum versions for pools, exchanges and wallets, and how they are communicated.

## 13. Branching and release strategy for `elektron-net`

Situation: release 4.0.7 (security hardening) is prepared on its own branch and not yet merged, while the PQ preparation is long-term work that has to be tested over months. This section proposes how to keep both apart. It is a proposal for the owner. Branch names are chosen by the owner; the names below are examples.

### 13.1 Three strands

| Strand | Content | Base | Lifetime |
|---|---|---|---|
| Hotfix | Release 4.0.7: hardening, no PQ | its own branch, merged into `main` and tagged by the owner | days |
| Early deployment | Step 1 of Section 12.3 for the node: refusal to pay to version 2 addresses in the Core wallet (stage CW-0), repaired functional test framework (WP-J) | `main` after 4.0.7 is merged (example name `4.0.8`) | weeks, released as soon as ready |
| PQ development | Prototype, consensus patches P0 to P3 of the paper, Core wallet stages CW-1 to CW-4, tests and rehearsals | `main` (example name `pq-prototype`), `main` merged in regularly | months, until the gates G0 to G3 |

### 13.2 Why PQ is not built on the hotfix branch

- The hotfix closes a publicly known vulnerability and should stay small and quick to release. PQ work on top of it slows the release and ties the work to a branch that is not merged.
- The time scales differ: days against months.
- The overlap is small. Release 4.0.7 touches `net_processing.cpp`, `net.cpp`, `txdb.cpp`, `dbwrapper.h`, `blockstorage` and parts of `validation.cpp`. PQ touches `script/interpreter.cpp`, `GetBlockScriptFlags` in `validation.cpp`, the policy and the wallet. A later merge of `main` into the PQ branch is expected to be easy.

### 13.3 How the PQ work stays testable and releasable

- `main` stays releasable at any time because the mainnet activation height stays unset (-1) until the release that carries the code (paper Section 15).
- The PQ work is cut into small patches that each build and pass the unaffected legacy tests (paper Section 11.1). The harmless ones (recognition, guards, test vectors) go into `main` early. The verifier and the consensus change go into `main` only after gate G1.
- The activation is rehearsed as the MuHash activation was: a low height on testnet (250 at that time) and a fixed height on regtest (50), so that mixed-version networks and reorganizations across the height can be tested over a longer period. Owner decision of December 2026: the real test network is Testnet4, started fresh with the early-deployment release. All existing activations on it stay as they are. The PQ activation height is -1 (never) until the verifier is released, and is then set as a fixed height in the chain parameters of Testnet4 and Testnet. Only regtest accepts it as a start option (`-testpqactivationheight`), because a differing start value would split a network once a consensus rule exists.
- The repair of the functional test framework (WP-J) goes first and separately, because the early-deployment branch and the PQ branch both depend on it.

### 13.4 Order

1. Merge the 4.0.7 branch into `main` and tag it.
2. Create the early-deployment branch from `main` (guard and test framework repair).
3. Create the PQ branch from `main` and work in parallel.

### 13.5 Version numbers

A large step is a minor version change. The release that carries the PQ code and the activation height changes the minor version (for example 4.1.0). Patch releases (4.0.x) are for hardening and for the early-deployment changes that do not alter consensus. The earlier release 4.0.6 contained a height-gated consensus change as a patch release; the PQ rule is a larger change and should not follow that precedent.

### 13.6 Other repositories

The same naming helps tools and documentation: where a repository needs a branch for the PQ work (`elektron-net-mobile`, `elektron-net-mempool`, `elektron-net-electrs`, `elektron-net-photonpool`, `elektron-net-pool`, `elektron-net-ppool`), the owner can use the same branch names as in `elektron-net`. The early-deployment changes of Section 12.3 (guards, explorer recognition, pool hardening) belong to the short branches, not to the PQ branches.

### Mobile and hardware-wallet evidence requirements

Both suites must pass native Android/ARM64 full-node verification, local signing and complete recovery tests on representative low-end devices. Record worst valid and invalid block validation, peak RAM/stack, thermal throttling, energy, latency percentiles and recovery time including both key generations. Hardware wallets must reproduce the same root and locator derivation without extra backups. Public benchmark sources for evaluation include [pqm4](https://github.com/mupq/pqm4/blob/master/benchmarks.md), [liboqs](https://github.com/open-quantum-safe/liboqs), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). Pin versions, hardware, clock, compiler and parameter set; distinguish precursor SPHINCS+ from standardized SLH-DSA. No new external timing values are asserted without source verification. Existing published measurements are retained as historical evidence, not mobile or hardware-wallet results.

## Copyright

This document is licensed under CC0-1.0.
