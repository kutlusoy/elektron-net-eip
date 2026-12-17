# Elektron Net - DOA-PQ SHRINCS+ Research Note

- **Version:** 0.2 (draft)
- **Date:** 17 December 2026
- **Audience:** Core developers, wallet maintainers, AI research and engineering agents
- **Reference implementation:** [`elektron-net`](https://github.com/kutlusoy/elektron-net) (consensus integration target); [`elektron-net-mobile`](https://github.com/kutlusoy/elektron-net-mobile) (native node build and Android wallet)
- **See also:** [`eip-0002.md`](../eip-0002.md), [`eip-0002-doa-pq-research-paper.md`](eip-0002-doa-pq-research-paper.md), [`eip-0002-impact-report.md`](eip-0002-impact-report.md)
- **Status:** Research note. Public documentation review and arithmetic only. No mainnet change and no Android compatibility claim is authorized by this note.

---

## 1. Scope and comparison

ML-DSA-44 is the initial primary and SLH-DSA-SHA2-128s is the precommitted standby, subject to G0-G3 approval. Both are stateless. The initial activation is expected no earlier than height 1,000,000; this is a planning assumption, not a consensus constant. All full nodes, including Android/ARM64 mobile full nodes, retain mandatory pruning at 197,280 blocks. No additional permanent UTXO bytes, index or per-output consensus metadata are introduced relative to the existing 40-byte DOA-PQ program. The existing classical address families remain supported. Recovery of keys and discovery of live outputs are distinct from safe spendability: at least one bound, secure and authorized path must remain available.

The current paired commitment has a serialized primary witness of 3,772 bytes and standby witness of 7,926 bytes. The table below retains single-suite reference sizes for comparison; a paired path adds a 33-byte serialized sibling item.

SHRINCS+ (shrincspl.us) is Blockstream and Yukon's research challenge for smaller stateless hash-based signatures. It is not yet a frozen signature standard or a production library. The existing SHRINCS draft is a separate, semi-stateful construction and is included only as a reference.

| Property | SLH-DSA-SHA2-128s | SHRINCS draft (stateless path) | SHRINCS+ challenge candidate |
|---|---:|---:|---:|
| Signature | 7,856 B | 5,777 B | 2,871 B reported; not independently verified |
| Public key | 32 B | 48 B | Candidate-specific; not confirmed |
| DOA-PQ witness per input | 7,926 B | 5,863 B | 2,957 B if public key is 48 B |
| Signing state required | None | None for recovery path | None by challenge design |
| Cryptographic basis | Hash-based | Hash-based | Hash-based challenge |
| Standardization | NIST FIPS 205 | Draft | Research |
| Android signing/verification timing | Baseline to measure | Not comparable yet | Not measured |

Witness calculation: three stack items (public key, signature, 32-byte sibling), one byte for item count, one byte each for the public-key and sibling lengths and three bytes for signature length. With the existing 153-byte stripped transaction (one input, two PQ outputs), weight = 4 x 153 + 2 + witness bytes. At 4 million WU and 60-second blocks, SLH-DSA permits 468 such transactions per block; a hypothetical 2,957-byte witness permits 1,120 (18.67 TPS), about 2.4 times the baseline. These are arithmetic ceilings excluding block overhead, not benchmarks. The reported 2,871-byte result comes from a public Yukon social-media report; the exact candidate, key size, proof assumptions and current leaderboard position remain unverified.

## 2. Non-negotiable DOA-PQ requirements

- Fully stateless signing for normal operation and recovery: no persistent counter, one-time-key usage ledger, additional backup or dependence on past signatures. Repeated signing, RBF, parallel devices and restored wallets must remain safe within the reviewed signing-query limits.
- Recover every correctly generated live PQ output from either the original wallet seed (including any original passphrase) or its actual BIP32 master extended private key (xprv, including chain code), plus the complete authenticated current UTXO set. A bare scalar or unrelated leaf key is not equivalent to the master xprv.
- Deterministic KeyGen from suite-separated SEC material. Freeze the required seed length and mapping to the selected primitive; no assumption that the SLH-DSA 48-byte KeyGen input can be reused unchanged. Same root and locator must reproduce the same public key across all platforms.
- Preserve the 64-bit locator, full 256-bit commitment, 40-byte witness program and Iron Gate (commitment AND signature verification). Freeze suite-specific domains, encodings and digest semantics before funding. Exactly one bound PQ suite is authorized at a given height; future unbound candidates require a separate EIP and authorized UTXO rotation.
- No dependency on historical blocks, MuHash changes, new permanent indexes, or extra recovery metadata. The existing 197,280-block retention policy remains unchanged. Smaller witnesses reduce relay bandwidth, fees and retained block bodies, not the size of the live PQ output program.
- Review security assumptions, multi-target and chosen-message security, signing-query limits, shared hash dependencies, master-root confidentiality and side channels. Machine-checked challenge proofs must be evaluated for their exact theorem and assumptions; they are not automatically a production audit or proof of DOA-PQ security.

## 3. Android feasibility

The Elektron Mobile repository already cross-compiles the canonical `elektrond` source using its native build pipeline. Its README documents `arm64-v8a` for release, `x86_64` for emulator/CI, Android minSdk 28, and `native-build/build.sh all`. Therefore the preferred integration is in the shared Core C/C++ codebase, not an independent Kotlin consensus verifier.

The SHRINCS+ competition currently uses RISC-V machine code and Lean proof artifacts. Its official source repository is https://github.com/Layr-Labs/shrincs.golf (S3). RISC-V binaries cannot be executed natively on the existing ARM64 or x86-64 targets. No production-ready SHRINCS+-specific Android SDK, portable library, or verified Android build of the reported candidate was located in this research. The older SHRINCS BIP reference and third-party Rust verification crate are not interchangeable with SHRINCS+ entries.

Recommended route:
1. Obtain the exact selected challenge entry, source, proof, license, parameters and reproducible test vectors. Confirm that redistribution and modification are permitted.
2. Prefer a reviewed portable C/C++ implementation (or a small Rust library with stable C ABI if justified). If only RISC-V code is available, a native port and equivalence review are required; do not assume the original machine-code proof automatically covers the port.
3. Vendor the pinned implementation in Core, build with the existing Android NDK toolchain, and use the same consensus parser and verification semantics on desktop and Android. Keep signing and SEC secrets local; no new RPC secret exposure.
4. Test native builds for both supported ABIs; require identical deterministic KeyGen/commitments and cross-platform signature verification, malformed-input rejection and fuzzing. Measure keygen, signing, verification, recovery scanning, peak RAM, thermal/energy load and worst-case invalid-signature traffic on actual phones. No timings are inferred from RISC-V cycle limits.

## 4. Decision

Retain ML-DSA-44 as primary and SLH-DSA-SHA2-128s as precommitted standby. Prioritize SHRINCS+ as a research comparator because it could deliver materially smaller witnesses without sacrificing stateless recovery. Consider it in a future EIP only if its security, deterministic recovery, portability and performance pass EIP-0002 gates G0 to G3. No mainnet change or Android compatibility claim is authorized by this note.

## 5. Original sources and wider engineering bibliography

Access/research date: 6 December 2026. Primary references are preferred. Moving repositories must be pinned to exact commits before implementation; this bibliography is not a dependency approval list.

### 5.1 SHRINCS+, highest priority

- **[S1] Blockstream Research (3 December 2026), Help shrink Bitcoin's post-quantum signatures.** https://blog.blockstream.com/shrincspl-us-challenge: official announcement, baseline sizes, challenge design and limits.
- **[S2] Yukon challenge.** https://www.yukon.org/shrincspl-us: rules and leaderboard entry point; https://shrincspl.us/ is the short address. The live leaderboard could not be fully retrieved.
- **[S3] Official challenge repository.** https://github.com/Layr-Labs/shrincs.golf: actual research contract, proof checker and submission workflow, not an Android SDK. The README documents three RV64IM programs and Lean security/resource proofs. Its bundled submission is explicitly not a certified baseline.
  - Rules: https://github.com/Layr-Labs/shrincs.golf/blob/main/RULES.md
  - Repository pull requests: https://github.com/Layr-Labs/shrincs.golf/pulls: inspect candidate submissions and pin the accepted revision and contract commit.
  - Repository issues: https://github.com/Layr-Labs/shrincs.golf/issues
- **[S4] Yukon announcements.** https://x.com/yukonresearch: original account; https://teapaw.org/YukonResearch: accessible secondary mirror reporting 3,312 and 2,871 bytes. Exact candidate artifact and proof not independently reproduced. Do not treat either number as a frozen wire format.
- **[S5] Lean 4 theorem prover.** https://github.com/leanprover/lean4: proof reproduction infrastructure; not a signature library.
- **[S6] Related hash-signature research challenge.** https://sig.golf/: different optimization objective; results are not automatically suitable for Bitcoin or Elektron Net.

### 5.2 Original SHRINCS, separate construction

- **[S7] SHRINCS working group, specification and Python reference.** https://github.com/SHRINCS/shrincs-bip: semi-stateful draft, not SHRINCS+; examine key generation, stateless fallback and state safety.
- **[S8] Security analysis repository.** https://github.com/SHRINCS/Security-Analysis: developing security argument and assumptions for the original construction.
- **[S9] Bitcoin Development Mailing List, SHRINCS first draft and security update (24 November 2026).** https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8/m/U8neqRsEBAAJ: research status and discussion.
- **[S10] Blockstream Research, Simplicity verifier.** https://github.com/BlockstreamResearch/shrincs-simplicity-verifier: original SHRINCS verification research, not a native SHRINCS+ implementation.
- **[S11] Third-party Rust crate.** https://docs.rs/crate/shrincs/latest: older SHRINCS verifier; check exact version, API, source and license before considering reuse. Not a SHRINCS+ signing SDK.
- **[S12] Jonas Nick, The Race to Replace Bitcoin's Signatures (2026).** https://nickler.ninja/slides/2026-race-to-replace-bitcoins-signatures.pdf: background linked by the official challenge announcement; presentation not independently reviewed here.

- **[S38] Blockstream Research, OP_CHECKSHRINCS: A Hash-Based Signature Opcode for Post-Quantum Bitcoin.** https://blog.blockstream.com/op_checkshrincs-a-hash-based-signature-opcode-for-post-quantum-bitcoin/: opcode proposal for the original SHRINCS; title seen in a search result, page not read.
- **[S39] libshrincs, a C implementation with a machine-checked security proof (Delving Bitcoin, 11 August 2026).** https://mirror.b10c.me/delvingbitcoin-org/2026-08-11-libshrincs-a-c-implementation-with-a-machine-checked-security-proof-id2795.html: a C implementation of the original SHRINCS, relevant for the portability route of Section 3; not SHRINCS+ and not reviewed here.

### 5.3 Standardized baseline, reference implementations and benchmarks

- **[S13] NIST FIPS 205, Stateless Hash-Based Digital Signature Standard (2024).** https://csrc.nist.gov/pubs/fips/205/final: normative SLH-DSA parameters, key generation, signing and verification.
- **[S14] NIST FIPS 204, Module-Lattice-Based Digital Signature Standard (2024).** https://csrc.nist.gov/pubs/fips/204/final: ML-DSA efficiency comparator, not the preferred hash-based candidate.
- **[S15] PQ Code Package, portable SLH-DSA C.** https://github.com/pq-code-package/slhdsa-c: particularly useful baseline for native Core and Android evaluation.
- **[S16] Open Quantum Safe liboqs.** https://github.com/open-quantum-safe/liboqs ; algorithm documentation: https://openquantumsafe.org/liboqs/algorithms/sig/slh-dsa.html: comparative test harness and implementation provenance; prototype library, not automatic consensus approval.
- **[S17] SPHINCS+ historical reference implementation.** https://github.com/sphincs/sphincsplus ; project site: https://sphincs.org/: research ancestry; pre-standard wire formats must not be assumed identical to FIPS 205.
- **[S18] PQClean.** https://github.com/PQClean/PQClean: portable implementations and testing patterns; check version and standard compliance.
- **[S19] NIST ACVP.** https://github.com/usnistgov/ACVP-Server: standardized algorithm test-vector resources; supplement with DOA-specific deterministic vectors.
- **[S20] NIST PQC project.** https://csrc.nist.gov/projects/post-quantum-cryptography: standards and announcements.

### 5.4 DOA-PQ, consensus and deterministic recovery

- **[S21] Elektron Net EIP-0002.** https://github.com/kutlusoy/elektron-net-eip/blob/main/docs/eip-0002-doa-pq-research-paper.md: authoritative project requirements and gates; https://github.com/kutlusoy/elektron-net-eip: specification repository.
- **[S22] Elektron Net Core.** https://github.com/kutlusoy/elektron-net: canonical implementation and consensus integration target.
- **[S23] Elektron Net Mobile.** https://github.com/kutlusoy/elektron-net-mobile: native node build and Android wallet target.
- **[S24] Bitcoin Core.** https://github.com/bitcoin/bitcoin: upstream consensus, script, transaction and wallet reference.
- **[S25] Bitcoin BIPs.** https://github.com/bitcoin/bips: upstream protocol reference. Relevant documents:
  - BIP32, hierarchical deterministic wallets: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
  - BIP85, deterministic entropy derivation: https://github.com/bitcoin/bips/blob/master/bip-0085.mediawiki
  - BIP141, witness and block weight: https://github.com/bitcoin/bips/blob/master/bip-0141.mediawiki
  - BIP341, transaction digest reference: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
  - BIP350, Bech32m: https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki
  - BIP360, P2MR research: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
- **[S26] RFC 5869, HKDF.** https://www.rfc-editor.org/rfc/rfc5869: deterministic suite-separated derivation.
- **[S27] RFC 2104, HMAC.** https://www.rfc-editor.org/rfc/rfc2104: recognition-tag construction background.
- **[S28] NIST FIPS 180-4, Secure Hash Standard.** https://csrc.nist.gov/pubs/fips/180-4/upd1/final: SHA-256/SHA-512 definitions.

### 5.5 Android, ARM64 and reproducible integration

- **[S29] Android NDK CMake.** https://developer.android.com/ndk/guides/cmake: native cross-compilation.
- **[S30] Android ABI guide.** https://developer.android.com/ndk/guides/abis: ARM64 and x86-64 compatibility requirements.
- **[S31] Android NDK repository.** https://github.com/android/ndk: toolchain releases and issues.
- **[S32] LLVM.** https://github.com/llvm/llvm-project: compiler infrastructure for native portability.
- **[S33] RISC-V ISA specifications.** https://github.com/riscv/riscv-isa-manual: relevant to challenge machine-code semantics, not an Android ARM64 ABI.

### 5.6 General cryptanalytic monitoring

- **[S34] IACR Cryptology ePrint Archive.** https://eprint.iacr.org/: monitor new hash-based signature constructions, reductions and cryptanalysis.
- **[S35] Bitcoin Development Mailing List.** https://groups.google.com/g/bitcoindev: monitor proposed signature opcodes and activation discussions.
- **[S36] Delving Bitcoin.** https://delvingbitcoin.org/: technical discussion; relevant alternative: https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228: distinct no-consensus-upgrade proposal, not SHRINCS+.
- **[S37] Blockstream Research publications.** https://blockstream.com/research/: follow work on Bitcoin PQ signatures and related security analyses.

## 6. Evidence mapping and limitations

| Research-note claim | Supporting references | Status |
|---|---|---|
| SHRINCS+ objective, RV64IM and Lean workflow | S1 to S3, S5 | Official documentation |
| 5,777-byte original SHRINCS stateless signature | S1, S7 | Published draft baseline |
| 2,871-byte experimental result | S4 | Reported, exact entry not verified |
| SLH-DSA sizes | S13 | Standardized |
| DOA witness/throughput calculations | S13, S21, S25; conditional S4 | Arithmetic, not measurements |
| Seed/master-xprv recovery requirements | S21, S25 to S28 | Project design; candidate-specific verification required |
| Android port feasibility | S3, S15, S22, S23, S29 to S33, S39 (original SHRINCS only) | Engineering route, no SHRINCS+ build demonstrated |
| Broader cryptographic risk assessment | S8, S9, S20, S34 to S37 | Monitoring references; not a proof of candidate security |

**Verification status:** public documentation and repository README review, not a complete audit. Core primary links were retrieved by the author of the source note; general standards and engineering links are additional reference pointers and were not individually re-audited. No accepted 2,871-byte submission commit, complete live leaderboard, native Android build, proof reproduction, license audit or benchmark was verified. Obtain those before G1.

### 6.1 Independent check of 6 December 2026

Web search and page reads were run for this repository on 6 December 2026. Result:

| Item | Result |
|---|---|
| Blockstream announcement S1 | Read. Title "shrincspl.us: Help Shrink Bitcoin's Post-Quantum Signatures", Blockstream Team, 3 December 2026. It names SLH-DSA-128s at 7,856 bytes, the SHRINCS stateful path at 548 bytes minimum and the stateless path at 5,777 bytes (26 percent below SLH-DSA-128s). It says that newer constructions "already go lower, the smallest so far without a security proof", without a number. The score is the smallest signature, program size breaks ties, entries are RISC-V machine code with Lean proofs and must stay within cycle limits calibrated against BIP-340 and SLH-DSA-128s. It states: "It is not a call for a quick soft fork, and nothing found here changes Bitcoin's rules." |
| Short address `shrincspl.us` S2 | Redirects to the Yukon page `https://www.yukon.org/shrincspl-us`. The page describes the task and renders the leaderboard in the browser, so no result in bytes could be read. |
| Challenge repository S3 | Exists and loads. The README is titled "shrincspl.us on Yukon" and asks for a stateless hash-based signature scheme with a Lean 4 proof of its security and resource bounds, submitted as three RV64IM programs (KeyGen, Sign, Verify). The ranking counts signature bytes first, then program bytes. License Apache-2.0. The bundled submission is stated not to be a verified baseline. The list of pull requests could not be read. |
| 2,871-byte result S4 | Not confirmed. It does not appear in the announcement, on the readable Yukon pages or in the search results. The announcement only says that smaller unproven constructions exist. This is not evidence against it. |
| Original SHRINCS sizes | Consistent with Section 1: stateful from 324 bytes, 548 to 4,619 bytes in the draft, stateless 5,777 bytes. The draft BIP is marked "Do NOT use in production". |
| Media claim "frontrunner for Bitcoin" | A Decrypt article by André Beganski of 19 November 2026 is titled "Meet SHRINCS: Bitcoin's Emerging Frontrunner for a Post-Quantum Signature". Its text calls "SHRINCS, an emerging frontrunner for a post-quantum signature scheme in Bitcoin". It is about the original SHRINCS, predates the SHRINCS+ challenge of 3 December 2026 and does not mention SHRINCS+, Yukon or 2,871 bytes. It also warns about the state-reuse risk of the stateful path. No comparable statement about SHRINCS+ was found. The claim must not be transferred to SHRINCS+, and the announcement itself says the challenge does not change Bitcoin's rules. |

## Copyright

This document is licensed under CC0-1.0.
