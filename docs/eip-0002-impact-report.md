# Elektron Net - EIP-2 (DOA-PQ) Implementation Impact Report

- **Version:** 0.1 (draft)
- **Date:** 6 December 2026
- **Audience:** Core developers, wallet maintainers, explorer, pool and service operators, AI research and engineering agents
- **Reference implementation:** [`elektron-net`](https://github.com/kutlusoy/elektron-net) (ground truth for the code facts cited here; this report does not change it)
- **See also:** [`eip-0002.md`](../eip-0002.md), [`eip-0002-doa-pq-research-paper.md`](eip-0002-doa-pq-research-paper.md)
- **Discussion:** [Elektron Net Google Group](https://groups.google.com/g/elektronnet)
- **Status:** Informational analysis by source reading. Nothing was executed, built or measured. Nothing in any repository was changed.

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
`src/policy/policy.cpp` (`GetDustThreshold`) computes the spend cost of any witness program as a P2WPKH spend (107 witness bytes with the segwit discount). A PQ spend carries about 7.9 KB of witness data. The threshold therefore understates the cost of spending small PQ outputs. Whether to change it is a policy question for the prototype (Section 6).

**F5. Explorers classify unknown scripts as unknown.**
`elektron-net-mempool` maps every script type that Core reports as `witness_unknown` to `unknown` (`backend/src/api/bitcoin/bitcoin-api.ts:366-384`, `backend/src/api/transaction-utils.ts:531-546`), and the frontend recognizes only the `q...` (version 0) and `p...` (version 1) suffixes (`frontend/src/app/shared/address-utils.ts:84-122`). A `be1z...` address has 74 characters and falls through to `unknown`.

**F6. Address length and display.**
A PQ address has 74 characters (`be` + `1` + 1 version character + 64 data characters + 6 checksum characters), compared with 42 for P2WPKH and 62 for P2TR. This affects QR codes, address grouping and emphasis in the mobile app, input fields, and any fixed-width layouts or regular expressions.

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

Findings that need a decision before CW-1: whether wallets created with account-level extended keys can provide the root (paper Section 14.3, open point 1), and how PSBT handles PQ inputs without breaking the mobile wallet's PSBT flows.

### 5.2 `elektron-net-mobile`

Facts: the wallet is the node's descriptor wallet (`wallet/WalletBootstrap.kt`, `createwallet`, `importdescriptors`), new addresses come from `getnewaddress` with `address_type` `bech32` (`wallet/ReceiveWallet.kt`), and the node runs pruned.

Required:
- Strict address handling (F1): `Bech32.decode` and `AddressCheck.classify` MUST distinguish PQ addresses (exactly 40-byte version 2 programs) from unknown witness versions. Until activation is confirmed the app MUST refuse to send to a PQ address, `PaymentUri` and the address book MUST apply the same rule, and the app MUST NOT offer `be1z...` as a receive type.
- PQ module: root and KDF, locator and tag, commitment, address derivation, signing and the transaction builder as described in Section 14 of the paper, running in-process because the node must never receive seed, root or recognition key.
- Transaction building without PSBT: the paper says not to assume PSBT support for unknown witness signing, so the app needs an internal transaction and prevout bundle, fee display and a mixed-input test.
- Recovery: after a seed-only restore the app reads a complete export of the current UTXO set from its own node, filters by tag and verifies the commitment. Memory and time on phones are unmeasured. `wallet/CoinRefresh.kt` and the existing `rescanutxoset` flow are not sufficient, because they only see scripts the Core wallet knows.
- Exposure states EXPOSED, UNKNOWN and CONCEALED (Section 5 of the paper) need local storage. After a seed-only restore all recovered keys are UNKNOWN.
- UI: 74-character addresses (`AddressFormat`, QR density, scanning), a visible "PQ address" label, a warning about the 7.9 KB witness and its fee, the threat level display, and updates to the backup texts.
- Crypto library: the app needs an SLH-DSA-SHA2-128s implementation (or the suite selected at G1) with official known-answer tests. Section 11 lists the candidates found and the open checks. The app currently has no cryptography library dependency besides the Android framework (`app/build.gradle.kts`), `minSdk` is 28 and the ABIs are `arm64-v8a` and `x86_64`.
- Build and release: a new node version (EIP-2 activation) changes the release tag `v<node version>-m<wallet version>`.

### 5.3 `elektron-net-mempool`

Facts: see F2, F5 and F6.

Required:
- Frontend: extend `AddressType` and `detectAddressType` (`frontend/src/app/shared/address-utils.ts`) with a PQ type (prefix `be1z`, `z` plus 70 characters of the Bech32 alphabet after `be1`). The address page, search and link rendering MUST handle it. Show the PQ address type and the PQ witness (two items, public key and signature) in a collapsible block, because a PQ witness is far larger than anything the layout expects.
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
- After activation: payouts to PQ addresses are a policy decision for each pool. A coinbase output is spent later like any output, so the 7.9 KB spend cost lands on the miner.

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
8. **Suite dependency.** All sizes, address examples and test vectors depend on the suite chosen at G1. The 74-character address and the 40-byte program do not depend on it, the witness sizes do.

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

WP-A is the only package that does not depend on any research result and prevents a loss of funds today.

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
- All findings are for SLH-DSA-SHA2-128s. If G1 selects ML-DSA-44 or another suite, the candidate list and the evidence change.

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

## Copyright

This document is licensed under CC0-1.0.
