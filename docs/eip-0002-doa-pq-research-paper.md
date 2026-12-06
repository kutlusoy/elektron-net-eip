# Elektron Net - Dynamic Ownership Attestation (DOA-PQ)
## Post-quantum ownership and seed-only recovery within existing witness formats

- **Version:** 2.3 (supersedes v2.2). SLH-DSA-SHA2-128s is the favored suite; other suites stay open alternatives; G1 decides. v2.3 adds the Core wallet track (Section 14.3) and the simplified rollout (Section 15).
- **Date:** 4 December 2026
- **Audience:** Core developers and AI research/engineering agents
- **Reference implementation:** [`elektron-net`](https://github.com/kutlusoy/elektron-net) (ground truth for the code facts cited here; EIP repository: [`elektron-net-eip`](https://github.com/kutlusoy/elektron-net-eip))
- **Discussion:** [Elektron Net Google Group](https://groups.google.com/g/elektronnet)
- **See also:** [`eip-0002-impact-report.md`](eip-0002-impact-report.md) (affected repositories and component requirements)
- **Source baseline:** Elektron Net commit `596278b`; v1.0 revised and subsequent review supplied by the project owner. Code facts are inherited from the supplied v1.5 source-reading review at this commit (no execution or independent recheck in v2.0; the supplied v1.9 reviewer also reports checking BIP341 precomputation source); AI-1 and AI-6 MUST reproduce them independently.
- **Status:** Proposed design. No implementation, benchmark, simulation, security proof or deployment approval is claimed.

---

> PQ first. Reuse existing formats. Preserve recovery after history disappears. Treat P = NP hardening as a measurable bonus, never as immunity.

**In short**

- New address family `be1z...` (Bech32m, witness v2, 40-byte program: 8-byte locator plus 32-byte hash). Old addresses stay unchanged and coexist.
- Post-quantum signature suite: SLH-DSA-SHA2-128s (FIPS 205, stateless, hash-based), favored by the owner on 4 December 2026 because the project's long-term direction is hash-based systems. ML-DSA-44 and the other candidates of §19 stay open alternatives; ML-DSA-44 is the efficiency reference. G1 makes the binding choice against measured budgets; no suite is approved for mainnet yet.
- One original seed or its actual BIP32 master xprv restores the same PQ keys and live outputs; legacy tracks retain their own discovery limits.
- Target node change: one native PQ verification branch, one flag, one activation height, digest/checker and precomputation plumbing, cache and policy/mempool integration, one active vendored verifier; exact patch scope subject to testing. No change to block headers, pruning or MuHash. The Core wallet is prepared as a PQ wallet in a separate track (Section 14.3), not by the consensus patches.
- Cost: 8 extra bytes per output relative to a 32-byte PQ program. A spend carries about 7.9 KB of witness data (8,507 WU for a one-input/two-PQ-output payment, about 15 times a P2WPKH payment, 470 such payments per 4M WU block; arithmetic, not measured). §19.8 lists the consequences of the suite decision.
- Strategy: everyday payments stay on `be1q` (cheap); the PQ rule is activated in parallel ahead of any threat; long-term holdings may use `be1z` already; wallets move to `be1z` when the owner raises the threat level (Section 5.2). The activation height is the single switch of the consensus rule; changes that are safe without the rule (payment refusal, explorer recognition, pool and wallet code) are deployed early and are active from the first day (Section 15).
- Status: research specification. The Core wallet guard (stage CW-0) and the `ispq` field of `validateaddress`, `getaddressinfo` and `decodescript` are implemented on the `DOAPQ` branch of `elektron-net` (commits `b59da3b`, `6094aa8`, regtest option `-testpqactivationheight`, unit tests in `src/wallet/test/spend_tests.cpp`, guideline `doc-elektron/guideline-pq-address-guard.md`). Nothing else is implemented, measured or audited.

## Team handoff: implement in this order

Part C (§11–§18) and the failure-analysis contract (§8.1) defines the concrete regtest interface, implementation sequence, test matrix and release manifest. Where a prototype detail in Part C is more specific than Parts A/B, Part C governs the isolated prototype only. No prototype constants are mainnet commitments.

1. AI-1: reproduce source facts, document master-xpub exposure assumptions and inventory live witness programs; confirm local export and root availability.
2. AI-3: build isolated C1 and R64-40-T regtest prototypes using root profile X only, with SLH-DSA-SHA2-128s as the favored arm and ML-DSA-44 as the efficiency arm, both kept in the prototype; add SHAKE-128s and SHA2-128f benchmarks, and research-only candidates per §19. No mainnet changes.
3. AI-2: review root assumptions, digest, commitment and recovery invariant; freeze test vectors with AI-3.
4. AI-4/AI-5: run pruning/recovery and adversarial workload tests; compare locator allocations on identical desktop and mobile hardware; report raw results.
5. AI-6: independently reproduce results and challenge claims. Owner freezes layout at G1; activation only after G0–G3.

# Part A: Implementation track

## 1. Scope and non-negotiable invariants

The primary objective is post-quantum UTXO ownership. The secondary objective is containment of selective or resource-bounded cryptanalytic breakthroughs (N1–N3). Neither a proof of P = NP alone nor a quantum computer implies an efficient universal attack. No claim is made against N4, an unrestricted efficient universal witness-search oracle.

Mandatory pruning is an existing network condition: 197,280 blocks, approximately 137 days at the target 60-second interval. Every honest peer may have discarded all older block bodies and undo data. The implementation MUST NOT require archives, historical witnesses, spent UTXOs, old coinbase attestations, or any historical index to authorize or recover live funds. No changes to pruning, MuHash, snapshots, mining, P2P, Core wallet, or the six-field block header are intended. No new auxiliary chain records, dust transactions, secret-bearing validators, passwords, or new address encodings. No mandatory expiry or block anchors. Existing outputs remain unchanged. A stateless recovery export RPC is optional if existing local snapshot export is insufficient (Section 3.6); no recognition key is sent to a node by default.

Use existing Bech32m encoding and a 40-byte witness program under an unused witness version (v2 is the working candidate, contingent on live inventory and activation safety): an 8-byte seed-recognizable locator followed by a full 32-byte commitment hash (R64-40-T, Section 3). Programs of up to 40 bytes are already supported by the existing script and address formats (`script/script.cpp:251`, `key_io.cpp:20`). This is a new spending rule, not a new address encoding. The output script is 42 bytes, 20 bytes longer than legacy P2WPKH and 8 bytes longer than the 34-byte v1.0 proposal; the 8 extra bytes are paid once per PQ output (Section 6.1). PQ witnesses necessarily increase traffic and retained block data. No claim of zero chain overhead relative to classical signatures is permitted. Existing Bech32 (witness v0) outputs remain unchanged and run in parallel (Sections 4.2 and 6.2).

**Layout of the 40-byte witness program (R64-40-T)**

| Field | Size | Role |
|---|---|---|
| Identifier | 48 bits (6 bytes) | random, derived from the seed |
| Recognition tag | 16 bits (2 bytes) | HMAC-SHA256 filter for recovery |
| Commitment | 256 bits (32 bytes) | tagged SHA-256 hash of the public key |

Locator (first 8 bytes): identifier plus tag. Total: 8 + 32 = 40 bytes.

## 2. PQ baseline and SEC

SLH-DSA-SHA2-128s (FIPS 205) is the favored suite (owner preference, v2.2) and the default planning assumption: 32-byte public key, 7,856-byte signature, 48-byte deterministic key-generation seed (SK.seed, SK.prf, PK.seed), stateless, NIST category 1; its security rests on SHA-256 only. ML-DSA-44 (FIPS 204; 1,312-byte public key, 2,420-byte signature, 32-byte seed) remains the efficiency reference and an open alternative. §19 keeps the comparison. ML-specific examples in Parts A to C are normative only for the ML arm; for the favored suite use the SLH parameters of §19. Do not invent signature primitives or alter standard key generation.

SEC means the deterministic secret key derivation layer. It is not a new cryptographic primitive. The seed, master private key and derived secret key material are secret; the derivation specification and network constants are public.

**Root profile X (the sole v1 root).** PQ ownership is recoverable from the wallet's existing seed or from its master private key `priv` (the BIP32 master `xprv`). Both are existing artifacts; no new backup format is introduced. The PQ root R is derived from the BIP32 master key by a hardened, BIP85-style step, and the intermediate key is never used for signing:

```text
k = private key of the hardened child at m / PQ_PURPOSE' / coin_type' / 0'      # coin_type' = 1370' on mainnet, 1' on test networks
R = first 32 bytes of HMAC-SHA512(key = "ElektronNet/DOA-PQ/root", data = k)
```

`PQ_PURPOSE'` is a constant fixed at G1; it is not a registered number. The step is hardened and one-way, so a stolen PQ key does not reveal the master key, and the classical keys (coin types 0' and 1370') are unaffected. The seed and the master `xprv` of one wallet give the same R. No new password or passphrase is required. If an existing wallet already uses a BIP39 passphrase, its original master key incorporates it and recovery requires the original credentials. A master xprv means the extended private key including chain code, not a bare scalar or arbitrary account xprv. Any wallet with a BIP32 master key obtains R the same way: the Core descriptor wallet (`listdescriptors true` returns the master key, `wallet/scriptpubkeyman.cpp:1530-1534`, as `contrib/wallettools/migrate-cointype.py` already uses; the wallet keeps no separate seed, `wallet/wallet.cpp:3889-3897`), the Electrum-based wallet and BIP39 wallets; AI-1 confirms each wallet's access to its master key. Classical and PQ keys deriving from one master is intended; a stolen master compromises both. R has at most the entropy of the seed, so PQ roots SHOULD come from 256-bit seeds and a shorter seed gives a warning. No second backup is required. An individual ML-DSA key seed (SEC) restores only that key, not the wallet.

Use HKDF-SHA256 with the network genesis hash as salt, canonical fixed-length encodings and disjoint labels for each purpose. A future suite must use a distinct domain. Legacy exposed private keys must not be the source of PQ roots. Longer entropy does not increase the strength of a fixed-size commitment or a fixed-suite key.

```text
PRK = HKDF-Extract(salt = genesis_hash, IKM = R)
SEC(i) = HKDF-Expand(PRK, "ElektronNet/DOA-PQ/v2/key" || U64BE(i), 32)
(pk, sk) = ML-DSA-44.KeyGen_from_seed(SEC(i))
```

The flat identifier `i` is a uniformly random 48-bit address identifier drawn from a CSPRNG (Section 3.2), not a sequential counter or an account limit. Accounts/branches are local organizational labels; if they must be restored exactly, their encoding needs explicit design. No arbitrary 2,000-index, account, or gap limit is imposed on address issuance. A finite encoding has a representational limit; it is not mathematically unlimited. See Section 3 for the concrete candidate and its trade-offs.

## 3. SEC-R: concrete recovery proposal

### 3.1 Why the opaque baseline cannot guarantee complete discovery

Baseline C1 uses `C = TaggedHash(domain, genesis_hash || pk)` (32 bytes). Given only a root and a current UTXO set of opaque commitments, a wallet has no known way to invert the derivation index efficiently. A gap scan can miss an arbitrarily distant funded address when intervening addresses are absent, spent or pruned. A finite scan cannot promise complete recovery over an unbounded opaque domain. Larger seeds do not solve this. Treat this as an engineering limitation, not a proven impossibility theorem for every conceivable cryptographic construction.

A new output may contain a recoverable identifier. If it must fit inside a 32-byte program, some bits are no longer an independent full-length public-key hash, and a full 256-bit generic preimage target cannot be combined with a readable locator by calling the locator implicit. Two ways avoid that conflict: grind the hash prefix to match a locator (about 2^k key generations for a k-bit pattern, not recommended), or lengthen the program. The existing formats allow programs of up to 40 bytes, so the locator can sit next to a full 32-byte hash. R64-40-T (Section 3.2) takes that route; R64 (24-byte tail inside 32 bytes) remains a smaller comparator.

### 3.2 Concrete candidate R64-40-T (preferred; R64 is the comparator; research only until G1)

Use a 40-byte witness program: 8 bytes for a seed-recognizable locator and 32 bytes for a full commitment hash. The Bech32m encoding and checksum are unchanged; the address carries 12 more data characters. The 64-bit locator contains a random 48-bit address identifier and a 16-bit secret recognition check. A 48-bit domain contains 2^48 identifiers; it is a format limit, not a wallet-imposed gap cap. The 16-bit check is only a filter, never an authorization condition. R64 (the same locator with a 24-byte tail inside a 32-byte program) is retained as a comparator for the case that no extra output bytes are acceptable.

The locator is not encrypted. The identifier is a uniformly random 48-bit value and the recognition check is a keyed pseudorandom function of it, so for distinct uniformly sampled identifiers the tags are pseudorandom under the HMAC-SHA256 PRF assumption. This is not a claim that arbitrary sequences of locators are indistinguishable from independent uniform strings: repeated identifiers repeat tags, and address reuse is visible. Identifiers MUST NOT be sequential or otherwise structured: a counter would be visible in the locator. This removes the format-preserving encryption layer, its library and its small-domain review; the wallet needs only HKDF, HMAC-SHA256 and the commitment hash, which it already uses. No node implements any of it. A consequence: addresses cannot be enumerated from the seed alone, so a watch-only or hardware wallet that needs future addresses must generate them with the same procedure and keep a local record. That record is optional for fund recovery, which does not depend on it.

```text
K_tag = HKDF-Expand(PRK, "ElektronNet/DOA-PQ/v2/recognition", 32)
i = 48 uniformly random bits from a CSPRNG (never a counter)
I = U48BE(i)
T = first16bits(HMAC-SHA256(K_tag, "DOA-R64" || I))
L = I || T                                                                   # 8 bytes, not encrypted
SEC = HKDF-Expand(PRK, "ElektronNet/DOA-PQ/v2/key" || U64BE(i), 32)
(pk, sk) = ML-DSA-44.KeyGen_from_seed(SEC)
D = TaggedHash("ElektronNet/DOA-PQ/R64-40-T/commit", genesis_hash || L || pk)    # full 32 bytes
C = L || D                                                                   # 40 bytes
scriptPubKey = OP_2 PUSH40 C                                                 # 42-byte script
```

For the 48/16 prototype, the literal labels in the pseudocode are normative test inputs; the name R64-40-T is used consistently for the tagged commitment domain. All byte orders, tagged hash semantics (BIP340-style tag hash twice) and bit ordering MUST be frozen with cross-language vectors. Do not use the same witness version for more than one of C1, R64 and R64-40-T on a live network: the commitment semantics and program lengths differ. Regtest arms can use isolated chains. The final mainnet choice is made before funding and activation. The sender receives an ordinary Bech32m address and need not know SEC, i or the locator semantics.

### 3.3 Recovery from the seed or the master xprv

```text
for each distinct active v2 program C of length 40 in a consistent UTXO-set view:
    L, D = split(C, 8, 32)
    I, T = split(L, 6, 2)
    if T != first16bits(HMAC-SHA256(K_tag, "DOA-R64" || I)): continue
    i = decode_U48BE(I)
    pk, sk = KeyGen_from_seed(SEC(i))
    if D != TaggedHash(commit_tag, genesis_hash || L || pk): continue
    record all live outpoints with C and derived key i
```

No sequential index scan, and no identifier has to be remembered: i is read from the locator of each program. Every valid, correctly generated wallet-owned program is recognized regardless of gaps or funding age. No dependence on another UTXO surviving. A foreign independently random program passes the 16-bit filter with modeled probability 2^-16, then must pass the full tail check. An adversary can copy a known valid locator into arbitrarily many distinct programs, so the random-filter estimate is not an adversarial bound. Cache tag results and derive each candidate public key only once per identifier; compare every associated tail and retain every matching outpoint. Test many copied locators and many distinct tag-passing identifiers. Never impose a candidate cap that silently loses funds; allow resumable scans and report incomplete results. At one million distinct foreign programs the expected number of expensive candidate key generations is about 15.3, plus actual owned keys; this is an idealized estimate, not a benchmark or guarantee against targeted denial of service. Deduplicate programs, stream bounded batches, verify snapshot/tip consistency, and recheck changes on reorg. A malicious RPC provider can omit outputs; a locally validated state is preferred. The wallet must not send the recognition key or seed to the node.

Existing `scantxoutset` can scan known scripts but does not itself solve unknown-program enumeration. The preferred interface is local enumeration through an existing validated `dumptxoutset` format and streaming parser; a stateless non-consensus export RPC is a fallback if necessary (Section 3.6). Verify actual RPC availability, serialization, authentication, tip and amount consistency at the pinned commit. No new permanent node index. Temporary dumps can cost disk and time; delete them safely when no longer needed. If available interfaces cannot provide the complete set, report the limitation and evaluate the stateless export fallback; do not silently require an archive or new index. An individual SEC import can spend a matching output if its locator is available from current state; without the recognition key, discovering it may require checking the hash part against every candidate L using the restored public key. It cannot restore the root or siblings.

### 3.4 Address generation after recovery

A restored wallet cannot know every previously issued or spent identifier from a pruned chain. It MUST NOT simply restart a sequential counter at zero. During ordinary operation persist a local issuance record (optional for fund recovery) and choose fresh identifiers from a CSPRNG, rejecting duplicates known locally and in the current owned set. After restore use fresh randomness and do not reuse known live identifiers. Historical collisions remain possible: for n uniformly sampled identifiers in a 48-bit domain, approximate collision probability is 1-exp(-n(n-1)/2^49). Here n is the number of identifiers issued under one root (one seed), not the number of outputs on the network: wallets with different roots never interact, because each derives its keys, recognition key and locators from its own root. A collision makes two addresses of the same wallet share one key and one locator. That is key reuse, which exposure-first spending (Section 5) handles; no funds are lost. For n = 10^4 the probability is about 1.8e-7, at one million about 0.18%, at ten million about 16%. High-volume issuers should evaluate a wider identifier within the same 64-bit locator before G1. No automatic selection based solely on issuer size is made. Parallel devices under one root need independent collision testing. Choose the identifier width against the highest expected issuance per seed; investigate wider identifier allocations and deterministic local issuance metadata as trade-offs; no new required backup or on-chain issuance record. No promise of perfect historical non-reuse from seed alone. After a restore a fresh identifier equals a historical, fully spent one with probability about n/2^48 per new address (n = historical identifiers); the wallet then wrongly treats that key as concealed. This residual is accepted and disclosed.

### 3.5 Security and candidate selection

A forger is allowed to ignore the locator entirely. The verifier checks the hash part for a fixed public L and a valid signature under the supplied key. Under ideal hash/preimage models, target substitution costs roughly 2^256 classical trials or 2^128 quantum queries for one target in R64-40-T (2^192 and 2^96 in the 24-byte-tail comparator R64), excluding key generation and oracle overhead. A solver can attack signatures directly once keys are exposed. These are not actual gate costs or claimed ML-DSA security levels. Fixed-L binding reduces straightforward cross-locator candidate reuse but does not prove multi-target resistance. The 16-bit tag is not added to the authorization security budget. R64-40-T requires no tag validation at consensus; an attacker may freely choose keys when searching for a fixed commitment preimage. Locator secrecy is not needed for consensus security and a leaked recognition key does not disclose the independently derived signing keys under the KDF assumptions. The recognition key is a sensitive filtering key: holders can identify a superset of candidate outputs including false positives, link candidate receipts and deliberately create tag-passing programs. It is not an exact viewing key and does not authorize spending under the KDF assumptions.

| Arm | Locator | Identifier / check | Hash tail | Ideal single-target quantum preimage queries | Decision |
|---|---:|---:|---:|---:|---|
| C1 | 0 | opaque | 256 bits | 2^128 | PQ reference, bounded search only |
| R48 | 48 bits | 40 / 8 | 208 bits | 2^104 | compare; higher false positives and collision risk |
| R64 | 64 bits (inside 32 bytes) | 48 / 16 | 192 bits | 2^96 | comparator: no extra output bytes, reduced margin |
| R64-40-T | 64 bits (extra, 40-byte program) | 48 / 16 | 256 bits | 2^128 | preferred: full hash margin, +8 bytes per output |
| R64-I | 64 bits | 64 / 0 | 192 bits | 2^96 | compare; key generation for every distinct program, lower issuance collisions |

For R64-I the whole 64-bit locator is the random identifier and there is no recognition check, so recovery spends one key generation per distinct program; derive SEC with U64BE. For R48 the locator is a 40-bit random identifier plus an 8-bit check, with the corresponding fixed layouts and separate domains. At one million uniformly sampled identifiers, 64-bit birthday collision probability is about 2.7e-8; 40-bit is about 36.5%. Do not recommend 40-bit random identifiers for high-volume use. All locator arms require distinct suite/domain definitions and cannot be retrofitted to a funded C1 version.

The team MUST pre-register a minimum acceptable commitment security target and discovery/issuance performance requirements before selecting an arm. R64-40-T satisfies both the full 256-bit commitment's generic preimage budget and complete direct seed-only discovery, at a cost of 8 extra bytes per output (Section 6.1); the 32-byte-program arms (R48, R64, R64-I) cannot satisfy both. Retain C1 as the engineering reference; production must disclose its recovery limitations or wait for a satisfactory construction. Do not silently impose a fixed issuance cap or silently weaken security. G1 is a decision requiring owner approval. The program grows from 32 to 40 bytes in R64-40-T; no password, new address encoding or extra database is proposed.

### 3.5.1 Locator allocation and owner-approved byte budget

The owner accepts a 64-bit locator provided the data growth remains modest. The tagged 48/16 allocation is the preferred production candidate, not an activation approval. The 52/12 allocation is the mandatory alternative benchmark; R64-40-I (64/0, no tag) is a regtest-only comparator. R64-40-T is therefore the preferred production candidate, subject to G0–G3; this does not authorize mainnet activation. The full 256-bit commitment MUST NOT be truncated to make recovery fit. C1 remains the regtest control. The 32-byte truncated arms are research comparators only.

Compare the following allocations inside the same eight bytes (no additional output bytes). All use separate experimental domains; freeze exactly one layout before mainnet funding. For 52/12, L is the big-endian concatenation of a 52-bit random identifier and the first 12 HMAC bits; SEC uses the zero-extended U64BE identifier. For R64-40-I, L = U64BE(i) for a random 64-bit i, with no tag or recognition key; derive one key per distinct i and compare the full D for each program. Use distinct KDF/commitment domains for isolated experimental arms; the verifier structure is identical, but the frozen domain constant must match the chosen arm. For one million independent identifiers under one root and one million independently random foreign programs:

| Identifier / tag | Probability of at least one issuance collision | Expected foreign filter passes |
|---|---:|---:|
| 48 / 16 (reference) | 0.1775% | 15.26 |
| 52 / 12 | 0.0111% | 244.14 |
| 56 / 8 | 0.000694% | 3,906.25 |
| 64 / 0 | 0.00000271% | 1,000,000 |

These are analytical birthday/filter estimates, not benchmarks. The non-byte-aligned 52/12 layout needs canonical bit packing. The 64/0 arm here retains the full 256-bit tail in a 40-byte program; it is called R64-40-I to distinguish it from the truncated R64-I comparator. It has no filter, so every distinct program costs one key generation and cheap spam outputs can raise recovery cost; a tag reduces expected work for independently random foreign programs by 2^tag_bits, but is not an adversarial bound; copied locators and deliberate filter passes require explicit tests. Measure actual cost after identifier deduplication, and test repeat issuance after seed restore and independent devices. Choose by pre-registered issuance and recovery workload, not merely by average scan speed. Test 10k, 100k, 1M and 10M distinct foreign identifiers. Tag-free recovery requires one key generation per distinct identifier across the entire PQ UTXO set; at a hypothetical 10 ms per key, 10M identifiers take about 27.8 hours on one worker, excluding I/O. Tagged 48/16 expects about 153 random foreign candidates at 10M; 52/12 expects about 2,441. These are analytical estimates, not measurements. Record wall time, memory, energy, thermal throttling, cancellation and resumption; do not impose a silent candidate cap. No artificial account or address count limit; every finite identifier space has a collision trade-off.

### 3.5.2 Root security boundary

**Owner decision (v1.9): no MRI implementation.** Master Root Isolation is optional future wallet hardening, not a new protocol feature or a release gate. The PQ rule and the recovery design require no changes to existing Core wallet storage, BIP32, descriptors, backups or password handling; a Core wallet integration (Section 14.3) adds code on top of these formats and does not change them. The master xpub is not intended for publication; its confidentiality is a documented user responsibility. An attacker who obtains the master public point and chain code and can solve its discrete logarithm can reconstruct the master xprv and all PQ keys. This can occur through an old backup without a live system compromise. Do not claim that an absence of automatic publication proves historical secrecy. A hardened account xpub does not by itself expose the master under the remaining HMAC assumptions. The PQ tool MUST avoid creating any new master-xpub/xprv export, logging or network disclosure beyond the explicitly authorized local import needed to establish X. No MRI audit or redesign of the legacy wallet is required for release. If the root is known exposed, warn and offer an independent fresh wallet using X; migration is voluntary and must occur before the old authorization becomes unsafe. No second credential or profile is introduced.

Inherited source-reading facts, not independently verified: `wallet/wallet.cpp:3889-3897` discards the original random seed after constructing a master key; `wallet/scriptpubkeyman.cpp:1530-1534` private descriptor export may supply the master for native wallets; `:1537` normalizes public descriptors; `wallet/walletutil.cpp:39,55` constructs a descriptor from a master xpub. Imported descriptors may differ. Unencrypted storage or past backup exposure has not been ruled out. AI-1 documents observed behavior where feasible; uncertainty about historical exposure is an explicit security assumption, not a mandatory MRI project. Profile S remains deferred.

### 3.6 Recovery invariant and node interface

**Condition.** Every PQ output that a wallet created under this specification MUST be recoverable from the wallet's seed alone, or from its master private key alone, given the current UTXO set of the wallet's own node. No counter, issuance record, exposure record or history is needed.

**Definitions.** S is the current UTXO set at a recorded tip. For a v2 program C of length 40 let (L, D) = split(C, 8, 32) and (I, T) = split(L, 6, 2). Own(R, C) holds iff T = first16bits(HMAC-SHA256(K_tag(R), "DOA-R64" || I)) and D = TaggedHash(commit_tag, g || L || pk(SEC(I))). Recover(R, S) is the set of outpoints o in S with Own(R, program(o)).

**Invariant.** Every output in S that was created by the wallet procedure of Section 3.2 under R is in Recover(R, S) (no false negatives). For an independently random foreign locator, the tag test passes with probability 2^-16 and the hash check is a full 256-bit match, so a random false positive triggers a candidate check, which must pass the full commitment comparison. Under the stated hash and key-generation assumptions, a false match is negligible, not mathematically impossible. Deduplicate key generation by identifier.

**Procedure.**
1. Derive R from the master key (Section 2), then PRK and K_tag from R.
2. The wallet obtains a complete, consistent local export of eligible programs and outpoints from S, and performs the tag test locally.
3. For each candidate the wallet derives SEC(I), the key pair and the hash part, and keeps the matches.
4. The wallet records outpoints, keys and amounts and sets the exposure state to UNKNOWN.

**Node interface: local export first; optional non-consensus RPC `exportpqprograms`.**
- Prefer existing `dumptxoutset` with a verified parser; no node modification is required if this suffices.
- If needed, the RPC accepts only public filters (witness version and length) and an optional expected tip hash. It streams or exports every matching live outpoint, amount, height and program from a consistent coins view. No seed, SEC or K_tag is accepted.
- Use bounded batches or a consistent snapshot file; do not silently mix chain tips across pages. Progress, abort, access control, resource limits and cleanup are mandatory. No permanent index or state is added.
- Wallet-side deduplication and tag checking precede key generation. Do not log secret material. Exports contain public but potentially sensitive financial data; restrict filesystem and RPC access.
- Remote providers may omit outputs; completeness is conditional on a complete authentic chainstate, not guaranteed by RPC transport.

**Single leaf key.** Given only SEC (the private key of one address), the wallet computes pk and tests every v2 program of length 40 by D = TaggedHash(commit_tag, g || L || pk), at one hash per program. No recognition key and no identifier are needed.

**Equivalence.** The seed and the master private key of one wallet give the same R, the same PRK, the same key set and the same recovered outputs.

**Not recovered.** The exposure state (restored as UNKNOWN), issuance records (not needed), unconfirmed outputs (found after confirmation) and the history of spent outputs.

**Preconditions and limits.** A complete and consistent current UTXO set from the wallet's own node, full or pruned. A wallet without access to a complete authentic chainstate is outside the guarantee, because a third-party node can omit outputs. Scan cost is linear in the number of v2 programs, and each distinct tag-passing identifier costs one key generation after deduplication.

## 4. Consensus and integration

For the selected arm, implement exactly one version/length-specific branch; the pseudocode below is R64-40-T, not a deployed specification.

```text
if witness_version == selected_version and program.size == 40 and not is_p2sh and F_PQ in flags:    # 32 for C1 and R64
    require empty native scriptSig and exactly two witness items
    pk, sig = witness
    require len(pk)==1312 and len(sig)==2420
    L, D = split(program, 8, 32)    # split(program, 8, 24) for R64
    require D == TaggedHash(commit_tag, genesis_hash || L || pk)    # first24bytes(...) for R64
    m = reviewed_ALL_digest(tx, input_index, all_prevouts)
    require ML_DSA_44.Verify(pk, m, sig, fixed_context)
    return true
else:
    apply existing rules
```

C1 instead verifies the full 32-byte tagged hash. No locator tag, KDF or history is checked by nodes. The signature must commit to every input outpoint, amount, script, sequence, output, version and locktime (including locator via the previous script). Review reuse of the existing Taproot key-path ALL/default digest and readiness/cache semantics before freezing. No arbitrary sighash modes in first release. Exact strict parsing, deterministic error behavior and library API/domain separation must be reviewed. The network identifier must be available deterministically to the verifier without adding chain-state dependencies; a frozen per-network domain constant may be used if needed.

Code map at `596278b` (source reading, no execution): `script/interpreter.cpp` VerifyWitnessProgram and WitnessSigOps (~2132); `interpreter.h` flag/checker; `validation.cpp` GetBlockScriptFlags (~2292); `consensus/params.h`, `kernel/chainparams.cpp`; `policy/policy.cpp:81–97,235`, `policy/policy.h`; `crypto/`, `src/CMakeLists.txt`; `kernel/coinstats.cpp:46–51` serializes the full script into MuHash; `node/blockstorage.cpp:358–370` pruning. Reproduce all findings. Unknown versions are currently anyone-can-spend at consensus (`VerifyWitnessProgram`, source reading). Scan current UTXOs for versions 2–16 (count, value, script length, coinbase/payout, duplicates); resolve any pre-existing outputs before choosing a version. Activation by height, no version-bit signaling. Pre-activation wallet refusal and relay policy are not consensus protection. Ensure version-specific policy, standardness, witness item limits, activation/reorg and cache behavior. Do not fund before safe enforcement; miner readiness is mandatory. Exact patch size not guaranteed; additional consensus changes require scope approval. No claim that two policy lines suffice until tests pass.

### 4.1 Formal specification: parallel operation of Bech32 (v0) and PQ outputs (v2)

This section is normative for the prototype. "Bech32 output" means an existing witness-v0 output (classical, not post-quantum). "PQ output" means a witness-v2 output with a 40-byte program, encoded as a Bech32m address (the same encoding family as Taproot). A PQ address is therefore a Bech32m address, not a Bech32 address; witness v0 cannot carry a PQ program because v0 fixes the program length.

**Definitions.** N is the network, g its genesis hash, hrp(N) its address prefix, H_act the activation height (consensus parameter, default -1 meaning inactive). A witness program is a script `OP_v PUSH_n P` with version v in 0..16 and program P of n bytes.

| Type | Version v | Program P | Address encoding | Spend rule |
|---|---|---|---|---|
| T0 | 0 | 20 bytes (P2WPKH) or 32 bytes (P2WSH) | Bech32 | unchanged (BIP141) |
| T1 | 1 | 32 bytes (Taproot) | Bech32m | unchanged (BIP341) |
| T2 | 2 | 40 bytes = L (8) \|\| D (32) | Bech32m | rule V2 below |
| TU | 1 <= v <= 16 other than T1 and T2 | 2 to 40 bytes | per version | existing rules only |

A program with v = 2 and a length other than 40 bytes is of type TU and keeps its present behaviour. A witness-v0 program of any length other than 20 or 32 bytes is invalid under the existing rules (`interpreter.cpp:1945`) and stays invalid. T2 applies to native witness programs only; the Taproot branch likewise requires `!is_p2sh` (`interpreter.cpp:1947`). A P2SH-nested v2 program is of type TU and retains its existing rules; it is never produced by a PQ address. Existing P2SH-nested witness-v0 programs retain all BIP141 checks, and no generic acceptance rule is introduced. Nested and malformed programs require explicit regression vectors.

**Address encoding.** Enc_N(v, P) is the Bech32 string with prefix hrp(N) and data (v, ConvertBits_8to5(P)), using the Bech32 checksum constant if v = 0 and the Bech32m constant if v >= 1. Dec_N accepts a string iff the checksum variant matches v, the prefix equals hrp(N), and either v = 0 and |P| is 20 or 32, or 1 <= v <= 16 and 2 <= |P| <= 40. Enc and Dec are not changed by this proposal (`key_io.cpp:138-199`). The first data symbol identifies the type: `q` for v0, `p` for v1, `z` for v2. A T2 address has 64 program characters, against 52 for a 32-byte program.

**Spend rule V2.** Let input i of transaction tx spend a prevout whose script is of type T2 with program L || D, let W be its witness stack and `prevouts` the spent outputs of all inputs.

```text
V2(tx, i, prevouts, W, flags) =
    existing native witness checks             if F_PQ is not in flags      # no PQ authorization yet
    otherwise:
        scriptSig(i) is empty
        and |W| = 2 and |W[0]| = selected_suite.pk_size and |W[1]| = selected_suite.sig_size
        and D = TaggedHash(selected_suite.commit_tag, g || L || W[0])
        and selected_suite.Verify(W[0], m, W[1], ctx)
    where m = PQDigest(tx, i, prevouts)                                     # §13: tagged outer hash of BIP341 digest
```

F_PQ is in the consensus flags of a block iff H_act >= 0 and its height h >= H_act. F_PQ is in the standard (relay) flags of every upgraded node from the release on.

**Transaction validity.** tx is valid at height h iff all non-script rules hold and for every input i the check for the type of its prevout holds: the existing rules for T0, T1 and TU, and V2 for T2. Inputs are verified independently; inputs of different types interact only through the shared transaction data that each digest commits to.

**Properties.** These are claims to be tested; P1 to P3 follow from the construction.

- **P1, non-interference.** For a prevout of any type other than T2 the verification result is the same with and without F_PQ. The new branch is guarded by (v = 2 and |P| = 40).
- **P2, soft fork.** If tx is valid under the new rules it is valid under the old rules, because the old rules do not impose PQ authorization on otherwise valid native T2 spends. Upgraded nodes only reject more. A block accepted by upgraded nodes is accepted by old nodes; the converse need not hold. Miner enforcement reduces the risk of invalid blocks but does not change the formal validity relation.
- **P3, mixed transactions.** With prevouts of types T0, T1 and T2 in one transaction, each input's check depends only on tx, the prevouts and its own witness. V2 commits to all prevout amounts and scripts, all outputs, the version, the locktime and all sequences. No digest of T0 or T1 changes.
- **P4, protection scope.** T2 outputs are protected by the PQ rule. T0 and T1 outputs keep their classical rules and their classical exposure at spend time. This proposal does not make T0 outputs post-quantum safe.
- **P5, independence from history (G0).** V2 reads only tx, prevouts, W and constants (g and the tag). It uses no block body, attestation, undo data or history.
- **P6, pre-existing outputs.** Any existing output with v = 2 and |P| = 40 becomes subject to V2 at H_act. The inventory scan (G2) MUST show that none exists or resolve each case.

**Normative rules for parallel operation.**

1. Nodes and wallets MUST continue to accept T0 and T1 for sending and receiving. No deadline and no forced migration exist.
2. The Core wallet default address type remains Bech32 (T0). T2 is generated only by a PQ wallet (the external tool or the Core wallet integration of Section 14.3) and only on explicit request until the threat level of Section 5.2 is raised.
3. A PQ wallet (the external tool or the Core wallet integration of Section 14.3) MUST NOT generate a T2 address while H_act < 0 or its tip height is below H_act, MUST NOT fund T2 while H_act < 0 or before the tip height is at least H_act + k (k is frozen at G1), and MUST show the type of every address.
4. A transaction MAY mix input types and output types. The external signer MUST receive all prevouts.
5. Migration is a transaction with inputs of type T0 or T1 and at least one output of type T2. Its inputs are authorized classically until confirmation.
6. Rollout order: early deployment of the changes that are safe without the rule (Section 15); one release that carries the PQ code, with F_PQ in the standard flags (relay enforces V2 from the release on) and the frozen H_act of the network (proposed lead time >= 197,280 blocks after release; G2 may recommend an explicitly approved alternative); consensus enforcement at H_act; wallet receipt at H_act + k. Tests at H_act - 1, H_act and H_act + 1 and across a reorganization of H_act are mandatory. Old nodes treat v2 spends as nonstandard (`policy.cpp:235`) and do not relay them, so T2 spends propagate only through upgraded nodes until adoption is broad; lead time and relay adoption MUST be monitored. Miner readiness (no on-chain signaling exists) is shown by written confirmation from pools representing a majority of observed hashrate before H_act; the criterion is frozen at G2.
7. Upgraded nodes SHOULD treat T2 outputs as nonstandard for relay before H_act (this needs the tip height at mempool acceptance). Consensus cannot prevent premature T2 outputs.

**Exposure state of a T2 key k (external tool).** e(k) is one of CONCEALED, UNKNOWN, EXPOSED. The initial value is CONCEALED for a key generated locally without a recorded disclosure and UNKNOWN for a key found by recovery. A disclosure event (public-key disclosure through signing workflows, PSBT export, broadcast attempt, relay, inclusion in a block including an orphaned one) moves CONCEALED or UNKNOWN to EXPOSED. EXPOSED is absorbing. For T0 keys the Core wallet's `previously_spent` mark exists only if `avoid_reuse` is enabled (`wallet.cpp:1118-1126`) and is optional supporting metadata.

### 4.2 Coexistence of address families (precedent: coin types 0' and 1370')

The coin type change of v4.0.4 is the precedent (`doc-elektron/CHANGELOG-slip44-coin-type.md`): new wallets derive under 1370', old 0' descriptors stay valid and spendable indefinitely, nothing is swept, and one seed covers both tracks. The PQ family follows the same dual-track model and adds a third track. The PQ locator does not solve sparse legacy HD discovery; report any legacy scan bounds or missing metadata explicitly.

| Track | Derivation | Outputs | Status |
|---|---|---|---|
| A | BIP44-style descriptors at coin type 0' (wallets from before v4.0.4) | `be1q...` and `be1p...` addresses (T0, T1) | unchanged, valid and spendable indefinitely |
| B | descriptors at coin type 1370' (default since v4.0.4) | same address types | unchanged |
| C | PQ family: R derived from the master key (Section 2), locator recovery (Section 3.6) | `be1z...` addresses (T2: witness v2, Bech32m, 40-byte program) | new; available from activation |

The prefix `be` is the mainnet Bech32 prefix named in the coin type changelog (the test networks use `tbe` for Testnet, Testnet4 and Signet and `rbe` for regtest, so that their addresses do not collide with Bitcoin's `tb` and `bcrt`); `z` is the symbol of witness version 2 in the Bech32 alphabet.

1. **Co-existence until further notice.** There is no sunset date, no forced sweep, no automatic fund movement and no change to any existing address format or output. Old and new addresses are issued and accepted side by side.
2. **One seed supports all tracks (legacy discovery limits remain).** Seed-based recovery MUST scan A, B and C: A and B by descriptor scanning as defined today, C by the recovery of Section 3.6. This extends the existing MUST for 0' and 1370' (`doc-elektron/guideline-wallet-integration.md`, Section 3.1), which has to be amended accordingly.
3. **Forward-only.** The PQ track is added to an existing wallet without touching tracks A and B, in the manner of `contrib/wallettools/migrate-cointype.py`: it obtains the master through a reviewed local secret-handling interface, adds the new family, moves no funds and is idempotent. For wallets created by the node the private `listdescriptors` export returns the master key (Section 2); do not assume this for imported descriptors, which can contain derived account keys, hardware-backed keys or no private key. If the master is unavailable, use the original seed/master import in an isolated signer; never substitute an account xprv silently. The PQ tool uses existing RPCs and local export, with the optional stateless export RPC of Section 3.6 only if needed.
4. **Migration is explicit.** Moving funds from track A or B to track C is a separate user action, an ordinary payment to a T2 address (Section 4.1, rule 5). No tool moves funds on its own.
5. **Default type.** At activation PQ addresses become available and the default stays Bech32 (`be1q`) until the owner raises the threat level of Section 5.2. Whether new wallets default to track C is a separate owner decision, taken after ecosystem readiness, as the 1370' decision was.
6. **Networks.** Testnet and regtest have their own Bech32 prefixes (`tbe`, `rbe`) and keep coin type 1'. All PQ derivation uses the genesis hash of the network as salt, so no key material is shared between networks.
7. **Other wallets.** Wallet vendors, including wallets with their own seed scheme such as `elektron-net-electrum` and the mobile wallet with its own node, MUST implement the three-track recovery. AI-1 confirms each wallet's access to its master key.

### 4.3 Terminology and wallet conformance

One vocabulary for specification, wallets, explorers and documentation. No new address encoding is introduced; only the address type is new.

| Term | Meaning |
|---|---|
| PQ address | An address of type T2: witness version 2, exactly 40-byte program (8-byte locator plus 32-byte commitment) |
| `be1z...` | How a PQ address looks on the main network: prefix `be`, separator `1`, first data character `z` (witness version 2). `be1q` is v0, `be1p` is v1 |
| Bech32m | The existing checksum encoding (BIP350) used for witness versions 1 and above, including PQ addresses. PQ addresses use it unchanged |
| Bech32 | The existing checksum encoding for witness v0 only (classical, not post-quantum) |
| Locator | The first 8 bytes of the PQ program (48-bit identifier plus 16-bit tag) |
| Commitment | The last 32 bytes of the PQ program |

Use "PQ address" or "witness v2 (PQ) address, Bech32m encoded".

**Wallet and service conformance (MUST unless stated).**
1. Encode and decode PQ addresses with the unchanged Bech32m routine of the network. Reject a version-2 string that carries the Bech32 checksum.
2. Treat a version-2 address as a PQ address only if its program is exactly 40 bytes. Do not pay to version-2 addresses of any other length: they are not PQ outputs and follow the existing rules for unknown witness versions.
3. Do not send funds to a PQ address before activation is confirmed on the chain you are connected to. Before activation the output has no PQ authorization rule and is not protected.
4. Do not invent prefixes, checksums, separators or string variants. Keep the case rules of Bech32 (all lower case or all upper case, never mixed).
5. Derive keys, locators and commitments exactly as in Sections 3 and 12 and recover by the procedure of Section 3.6. Do not change labels or domains.
6. Pass the published test vectors (valid and invalid addresses, derivation, commitment, recovery) before releasing PQ support. The prototype MUST publish them before wallet vendors are asked to implement.
7. Display the address type to users ("PQ address") and warn that a PQ spend carries about 7.9 KB of witness data and costs more than a `be1q` payment (Section 5.2).
8. SHOULD keep `be1q` as the default address type until the threat level of Section 5.2 is raised.

## 5. Wallet and exposure rules

PQ wallet logic lives in an external wallet or tool or in the Core wallet integration of Section 14.3, without a rewrite of the existing Core wallet code paths. Fresh keys per address where possible, fresh change, exposure-first selection (EXPOSED, UNKNOWN, CONCEALED), spend all eligible coins sharing exposed key when fees/privacy/limits permit. Disclosure includes PSBTs, rejected broadcasts, orphan blocks and off-chain leaks. After seed-only restore classify all recovered keys UNKNOWN unless positive evidence exists. No compulsory self-transfer, no archive dependence. `avoid_reuse` excludes spent-from addresses from coin selection (`wallet/spend.cpp:445`, source reading) and is not the desired policy; `avoidpartialspends` is only a grouping aid. Late receipts and offline wallets remain at risk. Migrate legacy outputs to activated PQ addresses before relevant breaks; legacy authorization is still required until confirmed. Release warnings are advisory, not unilateral fund freezes. No guarantee of rescue. Fresh addresses do not fix seed compromise.

### 5.1 Legacy exposure inventory (G2)

Classify the current UTXO set (a validated `dumptxoutset` of type `latest`, with tip hash and height recorded) by script type (P2WPKH, P2WSH, P2TR, P2PKH, P2SH, P2PK, other), with count and value. List scripts held by more than one UTXO (a reuse indicator) and the coinbase and payout scripts. Facts at the pinned commit (source reading):

- The default address type is Bech32 / P2WPKH (`wallet/wallet.h:148`), so an unspent single-use output conceals its key until spend.
- `avoid_reuse` is opt-in and off by default (`wallet/rpc/wallet.cpp:395`). When enabled, the wallet stores `previously_spent` per address (`wallet/wallet.cpp:1118-1126`), a local, pruning-independent mark that a seed-only restore loses.
- `avoid_reuse` also excludes outputs on spent-from addresses from coin selection (`wallet/spend.cpp:445`), so such coins stay unspent with a disclosed key.

Pruning can remove chain-based evidence of earlier disclosure from the local node; retained data or external archives may still provide evidence; the inventory therefore reports an upper bound by script type and reuse indicators. Migration priority follows the inventory, not assumption.

### 5.2 Readiness strategy and threat levels (owner direction)

Goal: very safe, yet cheap transactions. The PQ rule is activated early and runs in parallel with the existing Bech32 outputs; everyday payments stay on `be1q` until a threat level rises. Activation must come before any threat, because the proposed lead time (one checkpoint interval of 197,280 blocks, plus development and testing) may exceed the available warning. This is a proposed rollout interval, not a cryptographic requirement; G2 must justify it or obtain explicit approval for an alternative before release.

**Cost profile** (arithmetic, not measured). Receiving to `be1z` is cheap: a 42-byte script instead of 22 bytes. The expensive part, about 7.9 KB of witness for the favored SLH-DSA-SHA2-128s suite (3.7 KB for the ML arm), is paid once, when a PQ output is spent. A one-input/one-output migration from P2WPKH to PQ costs approximately 518 WU (assuming a 72-byte ECDSA signature including sighash byte and a 33-byte public key). This gives a theoretical ceiling of about 7,722 transactions per 4M WU block before overhead; real migration capacity depends on input counts, fees, competing traffic, miner policy and relay.

**Usage profiles.**
- Everyday money: `be1q`, single-use addresses, no Taproot, spend all outputs of a key together, change to a fresh address.
- Long-term holdings that rarely move: `be1z` from activation on. The one-time PQ spend cost is paid when the funds finally move.
- Everything else moves to `be1z` when the threat level rises.

**Threat levels** (advisory; no central authority, no automatic fund movement; the owner decides level changes and wallets show the level and the reason).

| Level | Example triggers | Wallet behaviour |
|---|---|---|
| 0 Normal | No credible cryptanalytic or quantum advance against the suites in use | `be1q` default, `be1z` opt-in, single-use hygiene |
| 1 Watch | A credible preprint or authoritative statement about a relevant advance | Warn; recommend `be1z` for new long-term holdings; prepare batched migration; default unchanged |
| 2 Serious threat | Independent reproduction of an attack path against a suite in use, or a published practical resource estimate close to deployment | If the threatened primitive is classical and the PQ suite and root remain safe, switch new receiving addresses to `be1z`; offer batched migration of `be1q` and exposed funds, exposed keys first. Otherwise apply the incident matrix in §16 |
| 3 Acute | A demonstrated break | Migrate only toward an already enforced unaffected suite if still safe to authorize; warn about races and possible losses; no promise of rescue |

**Limits of the strategy.** Waiting for a practical break risks a migration race. Classical authorization remains necessary until a legacy migration confirms. Long-term holdings SHOULD use enforced PQ outputs early, subject to the root and suite assumptions. A concealed public key may buy time after a key-dependent break of the active suite, but migration reveals it; a sufficiently fast forgery can race that migration. Do not describe confirmation depth, private relay or pruning as a guaranteed remedy. If the active suite itself is threatened, stop recommending new receipts under that suite as a remedy and follow §16.

**Suite choice.** Owner preference (v2.2): SLH-DSA-SHA2-128s is favored, following the project's long-term hash-based direction. Other candidates of §19 remain open alternatives. G1 decides against the security floor and the pre-registered budgets of §17.1; if the favored suite fails them, the owner chooses explicitly among the alternatives, never silently. SHRINCS and other hash-based schemes are research candidates for a later, separately reviewed witness version. No parallel active PQ rule, dual lock or automatic fallback is in scope. After activation a replacement requires separately reviewed and enforced witness semantics and voluntary migration. Keep classical payments as an explicit risk trade-off, not a PQ claim.

**Monitoring sources** (the team watches them; none is a trigger on its own, and social media posts are not triggers). Consult the Cryptography Incident Review Group (cirg.org) for dated primary statements; its status must be rechecked at decision time. Further sources: NIST PQC announcements, IACR ePrint, publications of Google Quantum AI. Primary sources only.

## 6. Resource budget and gates

For the ML-DSA benchmark arm (the favored SLH-DSA suite is quantified in §19.2 and §19.8) the witness is 1 + (3+1312) + (3+2420) = 3739 bytes; input base 164 WU; total 3903 WU. One input/two 34-byte-script outputs (C1, R64): 4289 WU including marker/flag; theoretical 932 transactions per 4M WU block before overhead, about 15.5/s at mean 60 seconds. With two 42-byte-script outputs (R64-40-T): 4353 WU, 918 per block (Section 6.1). The witness is identical for ML-based locator arms; other suites differ as quantified in §19. CPU, memory, actual capacity, fee and mobile timings are unmeasured. witness sigop accounting returns zero for versions other than 0 (`interpreter.cpp:~2132`, source reading); weight is not a demonstrated sufficient CPU/DoS bound. Measure worst valid/invalid blocks, cache and relay; introduce a separately reviewed verification budget only if necessary. No header changes.

### 6.1 Chain data growth of the 40-byte program

Arithmetic from serialized sizes, not measured. The R64-40 layout adds 8 bytes to each PQ output script (34 to 42 bytes). The ML-DSA benchmark witness (3,739 bytes per input) dominates its growth; for the favored SLH suite the witness is 7,893 bytes (§19.2, §19.8).

| One PQ transaction (1 input, 2 outputs) | C1 / R64 (34-byte script) | R64-40 (42-byte script) | Difference |
|---|---:|---:|---:|
| Serialized size | 3,878 bytes | 3,894 bytes | +16 bytes (+0.41 %) |
| Weight | 4,289 WU | 4,353 WU | +64 WU (+1.5 %) |
| Transactions per 4,000,000 WU block | 932 | 918 | about -1.5 % |

Block data inside the 137-day retention window (illustrative usage, not a forecast for Elektron Net):

| PQ transactions per day | C1 / R64 window | R64-40 window | Extra for R64-40 |
|---:|---:|---:|---:|
| 1,000 | 531 MB | 533 MB | 2.2 MB |
| 10,000 | 5.31 GB | 5.33 GB | 21.9 MB |
| 100,000 | 53.1 GB | 53.3 GB | 219 MB |

The unchanged 4M WU limit bounds serialized block payload to about 4 MB per block (about 789 GB for exactly 197,280 blocks). This is not a disk-usage ceiling: file-granularity pruning, undo, snapshots, headers, chainstate and other overhead are additional.

UTXO set and snapshots: each unspent R64-40-T output adds 8 bytes to the raw script and MuHash serialization; an approximately 8-byte increase in chainstate and snapshot entries is expected but must be measured against actual compression and encoding. Per million PQ outputs that is 8 MB (80 MB per ten million, 800 MB per hundred million). Legacy outputs are unaffected, so growth is proportional to PQ adoption. A first-order estimate of the incremental raw script cost relative to 32-byte PQ programs is the coin count reported by `dumptxoutset` (`coins_written`, `rpc/blockchain.cpp:3070-3125`) multiplied by 8 bytes, if every coin were converted. This is not the total storage cost of migration from legacy scripts.

Over the life of one output the extra 8 bytes are about 0.2 percent of the 3,739 witness bytes spent when it is later used. The address string is 12 data characters longer (64 instead of 52); this is display only and not chain data.

### 6.2 Parallel operation with existing Bech32 (witness v0)

PQ outputs and existing outputs coexist; no migration is forced. The normative specification is Section 4.1; this section summarizes it.

- **Encoding.** Witness v0 addresses keep the Bech32 checksum and must carry a 20- or 32-byte program; witness v1 and above use Bech32m (`key_io.cpp:138-165`), with the same network prefix. A PQ address is a version-2 Bech32m address with a 40-byte program; after the prefix and separator it begins with the character `z`. Programs of up to 40 bytes already decode (`key_io.cpp:194`). PQ cannot be placed under witness v0, because v0 fixes the program length.
- **Wallets.** The Core wallet keeps generating Bech32 P2WPKH addresses by default (`wallet/wallet.h:148`) and can pay to a PQ address (`addresstype.cpp:95,146,162`: `WitnessUnknown` is extracted, converted to a script and accepted as a valid destination). The external tool or the Core wallet integration (Section 14.3) generates and spends PQ outputs. A receiver may publish both address types; the sender chooses.
- **Consensus.** Each input is verified under its own script type. A transaction may spend v0 and v2 inputs together and create outputs of either type. The v2 digest (reused Taproot key-path digest) needs all spent outputs, which validating nodes have; external signers must supply all prevouts. Mixed-input transactions MUST be covered by tests before activation.
- **Migration.** Moving funds from v0 to v2 is an ordinary payment to a v2 address. Until then v0 funds keep the classical exposure at spend time.
- **Default type.** The default address type stays Bech32 until the project owner decides otherwise after activation and ecosystem readiness (Section 5.2).

### 6.3 Gates

- G0: exercise actual protocol pruning (do not manually delete active database files), verify physical absence of old block/undo bodies beyond depth, no archives; old UTXO spend and seed-only recovery, snapshot bootstrap with missing bodies, reorg and offline return. Existing bootstrap trust failures are reported, not bypassed. Run accelerated regtest and production-depth boundary tests.
- G1: select exactly one initial suite under §19 with explicit owner approval; SLH-DSA-SHA2-128s is the favored default, alternatives stay open, current threat assessment, security floor, program length (40 bytes preferred), locator allocation, root assumptions, path, domains, digest, library, resource and recovery budgets, exact encoding and version before funding. Reject unsafe or unmeasured candidates; do not activate until all gates pass.
- G2: live inventory (witness versions 2 to 16 and the legacy exposure inventory of Section 5.1), activation safety, miner readiness criterion, old/new nodes, policy, snapshot parity, existing output handling, migration and cross-repo interoperability.
- G3: cross-architecture KATs, fuzzing, adversarial CPU/memory, wallet discovery and migration, local export/recovery on adversarial UTXO sets, mempool, script-cache and reorg behavior across the activation boundary (policy flag active from release, consensus flag from H_act), fees, bandwidth; independent review. No mainnet until all applicable gates pass.

# Part B: Research appendix (non-blocking for regtest PQ baseline)

## 7. P = NP hardening and CCR

N0 = proof alone; N1 = selective primitive or instance shortcut; N2 = reusable preprocessing; N3 = resource-bounded online solver; N4 = efficient universal witness-search oracle. For publicly checkable polynomial-size spending witnesses, N4 can search for a valid unauthorized spend without deriving the root. The same threat extends to PoW. No proposal here defeats N4. PQ signatures are primary; no quantum algorithm is known to solve all NP problems efficiently merely because it is quantum.

Key concealment restricts instance-specific attacks until disclosure, not attacks on the commitment or root. Single-use keys and spending residual outputs can render an old forged key worthless only if there are no remaining or future outputs and no relevant reorg. Per-key standard parameters can reduce instance-specific preprocessing reuse, not general algorithm reuse. SEC-R's locator is a recovery feature, not an established cryptanalytic defense. A fixed-L hash may reduce generic cross-target amortization (each output hashes its own L); measure the cheapest bypass including a shorter hash part (R64, R48), direct PQ forgery, seed/KDF, shared implementation and PoW. Never count expensive wallet computations that an attacker can bypass. Optional dual AND using a distinct hash-based suite remains a later version, costs more witness bytes and shares dependencies. No mandatory rekey transactions or expiry.

Compare C0 classical, C1 opaque ML-DSA, R48/R64/R64-40-T/R64-I, exposure-aware selection on/off, optional dual AND, and no Secret Map arm (retired from v1; no demonstrated non-bypassable benefit). For each, model 1, 100, 10,000 and 1,000,000 targets, specific and any victim, equal total resources, precomputation, memory, parallelism, compromised value, exposure and repeated keys. Use idealized classical and quantum hash models separately; synthetic solver results are sensitivity analyses, not production cryptanalysis. Pre-register optional bonus thresholds (e.g. 10x lower compromise count or work increase with <=10% extra honest verification and no extra output bytes), confidence intervals and cheapest-path tests. Failure to show bonus does not block the primary PQ prototype. It does block the corresponding marketing claim.

## 8. Temporal defense and system boundary

Retain MuHash, snapshots and mandatory pruning. Established nodes benefit from locally validated state and chain continuity while underlying consensus assumptions hold. New/snapshot nodes have distinct bootstrap trust assumptions; the supplied review reports a sidecar/first-peer hash path when the checkpoint body is absent, not independently verified here. Time does not strengthen the accumulator mathematically; an attacker may archive every pruned byte. Investigate signature failure, accumulator collision and lowered mining cost separately. No whole-network quantum-safe claim before system-level review. No new consensus change in this workstream without separate approval.

### 8.1 Iron Gate and Cryptographic Collapse Resilience (CCR)

Iron Gate is the existing proposed DOA-PQ ownership predicate, not a new primitive, flag, transaction or additional consensus layer. For an activated native witness-v2 40-byte output with program `L || D`, authorization requires BOTH:

```text
D == TH(commit_tag, g || L || pk)
AND selected_suite.Verify(pk, PQDigest(tx, input_index, all_prevouts), sig, ctx)
```

All other transaction/block validity checks, including the existing state attestation rules, remain applicable. SEC derives individual keys; it is not checked by consensus. The tag is only a recovery filter. The commitment conceals the key if no other disclosure exists; it is not encryption or an independent second signature. MuHash authenticates state transitions within the existing trust model, not ownership intent: a forged spend satisfying all consensus rules can produce a valid attestation. Mandatory pruning limits retained historical data, not adversary knowledge or forgery power.

**Failure model.** Evaluate each primitive in isolation AND cumulatively. A break means a specified attack capability, resource budget, affected instances and latency, not a headline or a proof of P = NP alone. Distinguish key recovery, chosen-message forgery, collisions, fixed-target second preimages, arbitrary preimages, digest substitution, and root/KDF compromise. The cheapest successful unauthorized-spend path determines protection; never add security exponents for the two predicates.

| Failure | Remaining protection / limitations |
|---|---|
| RSA only | No direct dependency in Iron Gate; external services may differ. |
| secp256k1 discrete log | Activated PQ ownership remains conditional on the selected suite, hash/digest and secret root. Exposed classical keys and disclosed master xpubs are at risk. A hidden classical key may retain hash concealment but is exposed by spending. |
| ML-DSA key-dependent forgery, with curves already broken | For concealed keys, an attacker still needs a matching key or an alternative bypass; exposed keys can be forged under the assumed break. A public-key-independent ML-DSA attack is not covered by this assumption. |
| SHA-256 collision attack | Does not by itself imply a fixed-target commitment preimage. Separately evaluate transaction digest substitution, PoW, commitments and shared uses. |
| Practical chosen-key commitment preimage attack | An attacker able to find a matching valid public key with a known signing secret can spend even if the selected signature suite remains secure. An arbitrary preimage alone need not provide a usable signing key. |
| SHA-256 digest binding or HMAC/HKDF break | Analyze the actual capability; digest substitution or root/leaf recovery may bypass the intended protections. Shared hash dependence limits independence. |
| Master xprv compromise | All corresponding X-derived keys are at risk. Fresh independent wallet is the only supported root remedy; no guaranteed recovery after exposure. |
| MuHash or snapshot authentication failure | Ownership predicate still applies to authentic prevouts; state/bootstrap assurances may fail independently. No whole-network security claim. |
| PoW failure or economically feasible reorganization | Ordering/finality and availability can fail despite valid ownership signatures. No ownership rule repairs consensus ordering. |
| N4 efficient universal witness search | No claimed protection for publicly verifiable polynomial-size witnesses or PoW. |

Under ideal single-target SHA-256 models, fixed-target preimage search is about 2^256 classical trials or 2^128 quantum oracle queries. These are not measured resource costs, full-system security levels, or a lower bound on the cheapest attack. Multi-target search, side information, key disclosure and shared dependencies must be evaluated separately. The locator binds a public context to the commitment, not additional secret entropy.

**Operational safety net.** Prefer fresh keys and change, avoid exposure/reuse, and group eligible outputs sharing an exposed key when practical. After recovery classify exposure as UNKNOWN; never infer concealment from pruning. Keep replacement code, build recipe and vectors ready, but do not advertise an inactive suite as protection. Start migration before practical forgery, only to an enforced unaffected rule and root. A fully spent key has no remaining spendable value only if no late receipts, reuse or relevant reorg restore that exposure. There is no guaranteed migration window, no forced freeze, and no automatic fallback. If fundamental hash, root or consensus assumptions fail, separate incident-specific engineering and review are necessary.

**CCR evidence contract.** AI-2/AI-4/AI-6 shall construct synthetic fault-injection models on isolated regtest, never weaken production verification. Model key-dependent signature failure for concealed versus exposed keys, chosen-key commitment substitution, digest binding failure, root compromise, and cumulative failures. Verify that the model does not count wallet-only work as attacker cost. Report remaining affected value, exposure distribution, cheapest path, time-to-forgery versus activation/migration latency, and failure cases. Synthetic faults demonstrate conditional behavior only, not real cryptanalysis. Optional N1–N3 research remains non-blocking; ordinary PQ safety gates remain mandatory. No new protocol mechanism is added by CCR.

## 9. AI work packages and falsification

AI-1: reproduce pinned source facts, verify export and scan interface, live inventory and activation. AI-2: review the sole X root and document its confidentiality assumption; formalize locator privacy (indistinguishability of L from a uniform string under the HMAC-SHA256 assumption, random identifiers only), hash-part binding, multi-target security, issuance collisions, KDF/domain separation and possible full-hash alternative. AI-3: isolated regtest C1 and locator arms, external wallet, local recovery and optional stateless export RPC, vectors, reproducible build. AI-4: simulate recovery, sparse identifiers, pruned peers, metadata loss, late receipts, simultaneous restores, adversarial foreign programs, N1–N3. AI-5: benchmark the candidate matrix in §19, locator enumeration, peak memory/disk, mobile and desktop, worst-case block CPU. AI-6: independently reproduce and falsify all claims, compare cheapest bypass and reject unsupported conclusions. No agent approves its own claim. Pin commits, versions, hardware, RNG seeds, raw logs and commands. Report failures and unknowns.

Specific recovery fixtures: fund identifiers 0, 2001, 2^32+1 and 2^48-1 for R64-40-T (identifier values are chosen explicitly in tests; production identifiers are random); leave intervening identifiers absent; prune funding bodies; restore with root only; verify all matching live outpoints and valid spends. Include R64-40-I IDs above 2^48 and up to 2^64-1; test 52/12 bit packing and the maximum 52-bit identifier. Test full-domain boundary rejection, wrong seed/network, malformed locator, altered tail, changed recipient/fee, late receipt, multiple outputs with same locator, adversarial filter passes, and restored single-key scan. Measure false positives and collision probabilities; distinguish simulated from observed. A test vector suite must include exact root, network constant, i, locator, public key, commitment and signature; no fabricated outputs. Include equivalence tests: the seed and the actual master xprv restore identical PQ key sets and recovered outputs, and identical classical keys within each supported legacy derivation/discovery domain; legacy completeness is separately tested and not inferred from the PQ locator; a leaf-key restore finds exactly the outputs of that key; the local recovery/export runs against an adversarial UTXO set with millions of random foreign programs and reports time, memory and false-positive counts.

## 10. Claims register

| Claim | Evidence required | Explicit non-claim |
|---|---|---|
| PQ ownership | FIPS suite, reviewed integration, commitment security analysis | Absolute security or full-network PQ safety |
| SEC seed recovery with locator | Complete current-state scan and correct identifier recovery tests | Unbounded mathematical domain or guaranteed historical non-reuse |
| Recovery of PQ outputs from the seed or master xprv; legacy tracks within their supported discovery schemes | Section 3.6 invariant tests, equivalence of seed and master key, leaf-key scan, adversarial UTXO sets | Recovery without a complete current UTXO set from the wallet's own node; exposure state; unconfirmed outputs |
| Coexistence of legacy and PQ address families | Section 4.2 rules; three-track recovery tested | Forced migration; deprecation of tracks A or B |
| No new address encoding | Existing Bech32m, new version/length-specific spending type (R64-40-T) | Existing v0 ownership rules become PQ automatically |
| Parallel operation with Bech32 (v0) | Section 4.1 properties P1 to P6 tested, including mixed-input transactions and activation boundaries | Quantum safety of v0 or Taproot outputs; forced migration |
| Standby strategy (`be1q` default, `be1z` prepared) | Section 5.2 threat levels; migration capacity measured | Protection of `be1q` funds during a break without prior migration |
| No auxiliary persistent records | Serialization and storage audit | Zero additional witness or output bytes; R64-40-T adds 8 bytes per PQ output script |
| Iron Gate / CCR | §8.1 conditional failure models, exposure and migration tests | Independent dual lock, guaranteed rescue window or resistance to all primitive failures |
| P = NP hardening | Defined N1–N3 measurements versus cheapest baseline | N4 resistance, guaranteed non-amortization |
| Pruning compatibility | Actual deletion and recovery/validation tests | Global erasure or recovered history |

## References

- NIST FIPS 204, ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205, SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- RFC 5869, HKDF: https://www.rfc-editor.org/rfc/rfc5869
- RFC 9881, ML-DSA encodings: https://www.rfc-editor.org/rfc/rfc9881
- BIP 141, 341, 350: https://github.com/bitcoin/bips
- Elektron Net source: https://github.com/kutlusoy/elektron-net/tree/596278b
- Project inputs: DOA-PQ v1.0 revised, subsequent owner/reviewer discussion (November 27, 2026).

**Decision:** implement isolated ML-DSA-44 and SLH-DSA-SHA2-128s reference arms, benchmark alternatives under §19, and freeze one suite and locator allocation only at G1. No mainnet semantics committed. Truncated commitments remain research only.


## Inherited decisions and v2.0 decision record

- One root profile X only: original seed (with original credentials where applicable) and actual master xprv produce the same PQ root. Profile S is deferred; no multi-root scanning in v1.
- R64-40 is the generic 40-byte layout name; R64-40-T denotes the tagged candidate, R64-40-I the tag-free experiment. L is always the complete eight-byte locator; I is its identifier field. The 48/16 layout is preferred, with 52/12 benchmarked before G1. The commitment remains 256 bits in either layout.
- The eight-byte locator overhead is accepted conditionally on modest growth: 16 serialized bytes and 64 WU for the specified two-output PQ transaction, relative to opaque PQ, not classical payments.
- PQ is the delivery objective. N1–N3 hardening is an optional measured bonus; no N4 claim.
- The original v1.5 source-reading findings are preserved; v1.8 did not independently inspect code, implement, run tests or benchmark. No production or activation approval.
- v1.8 introduced the readiness strategy of Section 5.2 (owner direction): everyday payments stay on `be1q`, the PQ rule is activated in parallel ahead of any threat, long-term holdings may use `be1z`, and wallets move to `be1z` when the owner raises the threat level. v2.0 narrows the target to ML-DSA-44 only, subject to G1; SLH remains an inactive replacement candidate. No new mechanism.
- v2.0 names the existing ownership predicate Iron Gate and adds conditional sequential-failure analysis, correcting the earlier incident matrix. MRI remains out of scope; no Secret Map, dual lock or second live PQ suite.

### Deferred research: root profile S

Direct derivation from original seed bytes before BIP32 may avoid dependence on the secrecy of a classical master scalar when the original seed is available. This does not satisfy equivalence with master-xprv-only recovery and is unavailable to existing Core wallets that discard the original seed according to the supplied review. It is not a v1 wallet profile, must not generate v1 addresses, and does not add a recovery scan to v1. Any later proposal requires an explicit compatibility and backup decision.


# Part C: Engineering implementation contract (v2.1)

## 11. Scope, ownership and configuration

This is a concrete prototype contract, not an activated consensus specification. Implement R64-40-T on isolated SLH-DSA-SHA2-128s (favored) and ML-DSA-44 regtest chains; §19 adds candidate adapters. Exactly one suite is selected at G1, with only its verifier active in production. No automatic negotiation or fallback. A second live witness version requires separate review and activation. C1 is a baseline; 52/12 and 64/0 are measurement arms. Do not deploy multiple experimental layouts under one mainnet witness version.

| Item | Regtest proposal | Mainnet status |
|---|---|---|
| witness version / program | 2 / 40 bytes | pending inventory and G1 |
| script bytes | `52 28` followed by 40 bytes | pending G1 |
| locator | 48-bit random identifier, 16-bit tag | preferred 48/16; mandatory 52/12 benchmark before G1, not a second live layout |
| commitment | 32-byte tagged SHA-256 | mandatory full width |
| root | X only | seed or actual master xprv |
| PQ purpose index | 13700 (unhardened numeric value before setting hardened bit) | provisional, collision review and freeze required |
| coin type | 1 on test chains, 1370 mainnet | confirm network constants |
| ML suite | ML-DSA-44, pure mode | open alternative, efficiency reference |
| SLH suite | SLH-DSA-SHA2-128s, pure mode | favored, decided at G1 |
| activation | regtest-only configurable height, default disabled | explicit height after G0–G3, published in the release that carries the code |

No new header, coinbase, attestation, MuHash, pruning, mining, P2P or descriptor database changes, and no Core wallet changes in this prototype (the Core wallet integration is a separate track, Section 14.3). MRI is not a feature of v1. No root secrecy guarantee beyond documented assumptions. No Secret Map, forced migration, special validators, extra password, or permanent recovery index. The optional public-only export RPC is separately scoped. The target patch is small; correctness overrides a fixed line-count estimate.

### 11.1 Patch series and ownership

| Patch | Scope | Required evidence |
|---|---|---|
| P0 | pinned baseline build and test, inventory scripts | reproducible build/logs, source map |
| P1 | vendored PQ verification adapter; no consensus wiring | official KATs, malformed inputs, differential tests |
| P2 | digest/checker plumbing and script verification flag/branch | transaction mutation tests, mixed input tests |
| P3 | height parameter, policy and mempool/cache integration | boundary/reorg tests, old/new node comparison |
| P4 | external signer, recovery parser and user-facing migration | seed/xprv equivalence, no secret in node requests |
| P5 | protocol pruning, snapshot and adversarial integration tests | G0–G3 raw evidence |

AI-1 owns P0; AI-3 P1–P4; AI-2 reviews crypto/digest; AI-4/5 execute P5 and benchmarks; AI-6 independently reproduces. Each patch must build and pass unaffected legacy tests. No external crypto library download during consensus build; pin source commit, license, build flags, configuration and errata review. No runtime dependency on a mutable system crypto provider.

## 12. Canonical byte contract and crypto adapter

All labels are literal ASCII with no terminating NUL. Concatenation is byte concatenation. `U48BE`, `U64BE` are unsigned fixed-width big-endian; transaction serialization follows existing wire encoding. Define `g` as the 32 bytes obtained by hex-decoding the canonical RPC genesis hash string (display order), not a host-memory uint256 representation. Verify with fixtures. This is a proposed byte-order choice, frozen only at G1. `TH(t,x) = SHA256(SHA256(ASCII(t)) || SHA256(ASCII(t)) || x)`.

For the ML 48/16 prototype use the exact labels in §2–3; `k` is the 32-byte big-endian scalar of the hardened BIP32 child, not its chain code or serialized xprv. CKDpriv uses standard BIP32; if a fixed child is invalid, return an explicit derivation failure, never silently change the path. Same original seed format and credentials must recreate the actual master xprv. Validate master depth, private scalar and chain code; never replace a master with an account key. No promise of raw mnemonic equivalence across different wallet seed schemes.

```
L = U48BE(i) || first_2_bytes(HMAC_SHA256(K_tag, ASCII("DOA-R64") || U48BE(i)))
D = TH("ElektronNet/DOA-PQ/R64-40-T/commit", g || L || pk)
program = L || D
script = 0x52 || 0x28 || program
```

SLH prototype: same locator packing, different labels: replace `/v2/key` and `/v2/recognition` with `/v2/slh-sha2-128s/key` and `/v2/slh-sha2-128s/recognition`; replace `DOA-R64` with `DOA-R64-SLH`; commitment label `ElektronNet/DOA-PQ/R64-40-T/slh-sha2-128s/commit`. Expand the leaf KDF to 48 bytes and split into three 16-byte values in order `SK.seed`, `SK.prf`, `PK.seed`; invoke standardized SLH key generation with those seed inputs. No legacy Dilithium/SPHINCS+ encodings substituted for FIPS encodings. For the experimental allocations append a unique ASCII layout suffix to every suite-specific key, recognition, recognition-message and commitment domain and record exact labels in the arm manifest. C1 uses an isolated domain and no locator; benchmark only.

| Suite | Leaf seed input | Public key | Signature | Secret key encoding |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 32 | 1312 | 2420 | 2560 |
| SLH-DSA-SHA2-128s | 48 | 32 | 7856 | 64 |

For the two standardized reference arms, the external signer may retain the leaf seed rather than expanded secret key. Other research adapters require their own documented seed and state contract. Verification receives only the raw standardized public key, signature and fixed message; no ASN.1, base64, length negotiation or signature-type byte inside the witness items. Use the pure standardized signature API, signing the 32-byte transaction digest as the message (not HashML-DSA or prehash SLH mode). For regtest use ASCII context `ElektronNet/DOA-PQ/v2` for both suites, with suite distinction in the digest domain below. Sign with approved fresh randomness when supported; failure of required randomness aborts signing. Deterministic signing may be used for reproducible fixtures per the chosen standard. Nodes never generate keys or sign. Check library behavior, official vectors and published errata against the pinned release. References: [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final), [BIP32](https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki), [RFC5869](https://www.rfc-editor.org/rfc/rfc5869).

## 13. Transaction digest and validation interface

The concrete regtest digest proposal reuses BIP341 key-path SIGHASH_DEFAULT (no annex, ext_flag=0, no ANYONECANPAY) as an inner digest and wraps it in a network- and suite-specific tag. This is a new PQ signature domain, not a change to Taproot. It must be reviewed before mainnet. BIP341 source: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki.

```
b = BIP341_keypath_hash(tx, input_index, all_prevouts,
                        hash_type=0x00, ext_flag=0, annex_present=false)
m = TH("ElektronNet/DOA-PQ/v2/ml-dsa-44/sighash", g || b)
# SLH arm uses .../v2/slh-sha2-128s/sighash instead
```

`b` includes the BIP341 epoch and tagged hash. Do not append another epoch or serialize the digest as hex. The inner digest commits to transaction version, locktime, all outpoints, amounts, scripts, sequences, outputs and current input index. Witnesses are excluded as in the existing signature digest. No annex, script path, extra stack element, alternative hash type or implicit fallback. For all experimental layouts use a distinct digest domain as well. Extend the BIP341 precomputation initialization predicate and checker interface to cover exact native PQ inputs with all prevouts available. The supplied v1.9 reviewer reports that `PrecomputedTransactionData::Init` (`script/interpreter.cpp:1415–1425`) currently recognizes only Taproot scripts for this path; reproduce this finding at the pinned commit before editing. A PQ-only transaction MUST initialize the required hashes even with no Taproot input. Preserve existing force/precomputation behavior and all legacy digest semantics. Do not assume `taproot_ready` or spent-output caches are initialized for witness v2. A missing or inconsistent prevout vector is a validation error or an internal invariant failure handled deterministically; never return a successful verification or sign with fabricated zero amounts. Do not change legacy digest semantics.

```
VerifyPQ(program, witness, tx_context, flags, is_p2sh):
    if not exact_native_selected_program(program, is_p2sh):
        return EXISTING_RULES
    if not flags.contains(F_PQ):
        return EXISTING_RULES
    require native witness scriptSig constraints
    require witness.size == 2
    require witness[0].size == suite.pk_size
    require witness[1].size == suite.sig_size
    L, D = program[0:8], program[8:40]
    require D == TH(suite.commit_tag, g || L || witness[0])
    require tx_context.has_all_prevouts_and_valid_input_index
    m = PQDigest(tx_context)
    require suite.Verify(witness[0], m, witness[1], fixed_context)
    return VALID
```

Use a separate named flag selected from an unused bit after source inventory; never assign a numeric bit from this document without checking. Map error reasons to stable script errors (existing appropriate codes or new codes if necessary); distinguish malformed witness, commitment mismatch and signature failure in tests. Reject before expensive verification where possible. Strictly enforce library parsing and lengths. A recognition tag is NOT a consensus predicate; any locator is legal if the full commitment and signature match. P2SH nested v2 must not be advertised as PQ protected. No witness element size changes for existing scripts: the native v2 handler must handle its larger items without weakening any other branch.

### 13.1 Cost accounting and caches

ML witness = 3,739 bytes, SLH witness = 7,893 bytes. For 1 input and 2 PQ outputs, stripped tx size = 153 bytes, plus 2 marker/flag bytes and witness; total weight ML = 4,353 WU, SLH = 8,507 WU; SLH serialized size = 8,048 bytes. The theoretical ceilings are 918 and 470 such transactions per 4M WU block before block overhead. No measured throughput implied. Verify exact serialized fixtures. Test worst-case many-input blocks (not only 1-in/2-out payments), bad signatures with correct commitments, valid signatures, warm/cold caches and concurrent requests. Existing v2 sigop accounting may be zero; if weight alone is insufficient, propose a bounded per-verification consensus cost with independent review, not an unannounced policy-only fix. Benchmark before selecting limits.

Script execution caches MUST distinguish active flags; any signature cache for PQ MUST distinguish suite, digest, key and signature, or be disabled initially. Test positive cache entries from preactivation against postactivation invalid spends. No cache sharing between experimental domains. Keep all failures deterministic across CPU architectures and builds. Do not let allocator failures, library exceptions or unsupported CPU features become acceptance paths.

## 14. External wallet and recovery implementation

Suggested modules: `root_x`, `sec_kdf`, `pq_suite`, `locator`, `address`, `utxo_export`, `recover`, `tx_builder`, `signer`, `migration`, `cli`. Interfaces are local, not protocol messages. The signer handles seed/xprv in-process; the node receives public scripts, transactions and RPC credentials only. Do not expose recognition key or master in command-line arguments, environment, logs, crash reports or RPC requests added by this tool. Legacy Core export behavior is unchanged; explicit authorized local import is allowed. These are hygiene requirements for new code, not MRI or modifications to the legacy wallet.

### 14.1 Minimal commands (proposed names, not existing RPCs)

| Command | Inputs | Outputs |
|---|---|---|
| `pq address` | local root, chain | address, public program |
| `pq recover` | local root, validated export | tip, matching outpoints, amounts, UNKNOWN exposure, completion flag |
| `pq recover-leaf` | local leaf seed, export | matching outpoints for one public key |
| `pq build` | public outpoints, destinations, fee policy | unsigned transaction + all prevouts |
| `pq sign` | local signer, complete reviewed transaction | finalized witnesses/transaction |
| `pq migrate-plan` | public legacy inventory, fee/size constraints | unsigned plan, risks and totals |
| `pq broadcast` | explicit user-approved signed tx | txid or actual RPC error |

Use existing chain RPCs where feasible (`getblockchaininfo`, `gettxout`, `dumptxoutset`, `testmempoolaccept`, `sendrawtransaction`); confirm signatures and availability at the pinned fork. Do not assume PSBT support for unknown witness signing; initially use a local internal transaction + prevout bundle, no new on-chain or network format. Confirm amounts and scripts against authenticated current state; display fees, recipient amounts and change before signing. Test legacy/PQ mixed input signing independently. No automated migration without consent. External signer must refuse funding when activation is disabled or insufficiently deep; it must also refuse after reorg below the safety threshold. No promises that an older wallet will recognize a new type merely because Bech32m decoding works.

### 14.2 Recovery streaming

Export one complete immutable tip view with metadata (network genesis, tip hash, height, record count where available, format version). Parse the actual snapshot format including compressed scripts and amounts, coinbase/height fields and end-of-stream; no guessed byte offsets. Reject duplicates with conflicting coin data, corrupt/truncated export, wrong network, inconsistent count and stale tip; distinguish valid empty result from failure. Match all live outpoints, not just one per program. Recovery can deduplicate key generation by identifier; for large workloads sort/batch public records or use bounded caches and resumable checkpoints, never silently discard matching coins. On tip changes either rescan the current consistent view or apply a verified complete delta; recheck before spending. Checkpoints need not contain secrets and are not required backups. Never report COMPLETE until every eligible record in the specified view was processed. A remote export is not proof of completeness. No new permanent index.

```
for coin in validated_export:
    if coin.script is not exactly OP_2 PUSH40: continue
    L,D = split_program(coin.script)
    i,T = decode_locator(L)
    if !check_tag(i,T): continue
    pk = cached_or_derive_public_key(i)
    if D == TH(commit_tag,g||L||pk):
        record(coin.outpoint,coin.amount,coin.height,i,UNKNOWN)
```

Do not retain expanded secret keys for rejected candidates. Cache public keys only as needed. Use CSPRNG for identifiers, reject known duplicates; restored wallets cannot prove historical non-reuse. A recognition key leak affects privacy and recovery work, not spending under the KDF assumption. Public-key-only watching is not equivalent to a classic xpub: an observer without signing material cannot generate arbitrary future PQ addresses. Pre-generate public addresses offline if needed; no extra backup is required to recover funded outputs.

### 14.3 Core wallet integration (owner direction, December 2026)

Elektron Net has no third-party wallet vendors yet, and not every user will install the mobile wallet. A node operator who runs the Core wallet needs a way to hold long-term funds in PQ outputs without an additional tool. The Core wallet of the reference implementation SHOULD therefore be prepared as a PQ wallet (class W2 of EIP-2), in a track that is separate from the consensus patches P1 to P3 and from the isolated regtest prototype of Part C. Statements in this paper that exclude Core wallet changes describe the consensus prototype and the PQ rule itself, not this track. The external tool of Section 14.1 remains permitted.

**Constraints.** The invariants of Sections 1 and 3.6 stay unchanged: seed-only recovery, no historical block bodies, no persistent recovery index, no secret material in logs, RPC results or crash reports. The Core wallet, the external tool and the mobile wallet MUST use the same canonical byte contract (Section 12) and the same frozen test vectors, so that all three derive the same addresses and recover each other's outputs. The signing and key generation code MUST come from the same pinned, vendored source as the consensus verifier; the consensus build needs verification only, the wallet needs key generation and signing as well.

**Stages.**

| Stage | Content | Depends on |
|---|---|---|
| CW-0 | Pre-activation guard: every send path (`sendtoaddress`, `sendmany`, `send`, `sendall`, `walletcreatefundedpsbt`) refuses witness version 2 destinations until activation is confirmed | none |
| CW-1 | PQ module: root X from the wallet's master key, SEC KDF, locator, tag, commitment, address derivation; unit tests with the frozen vectors | test vectors, G1 |
| CW-2 | Receive and recover: new output type requested explicitly (`getnewaddress` with a PQ `address_type`, default stays Bech32), ownership detection by tag and commitment, recovery by extending `CWallet::ScanUTXOSet()` with the tag filter over the current UTXO set (the wallet runs inside the node, so no export RPC is needed), key generation deduplicated by identifier, recovered keys in exposure state UNKNOWN | CW-1 |
| CW-3 | Spend: coin selection and fee estimation with the PQ input weight (about 7.9 KB witness), signing with the reviewed digest over all prevouts, mixed legacy and PQ inputs, change to fresh addresses, fee and amount confirmation | CW-2, consensus patch P2 |
| CW-4 | Surface: RPC results (`getaddressinfo`, `listunspent`, `getbalances`), exposure-state storage and display, Qt GUI address type and cost warning, backup, restore and wallet migration, documentation, functional tests | CW-3 |

**Gating.** CW-0 is done before any PQ address exists. CW-1 to CW-4 start after the test vectors exist and the suite is chosen at G1. Receiving to a PQ address is enabled in the wallet only after activation is confirmed on the connected chain (EIP-2, W1 rule 2). The wallet shows the threat level of Section 5.2.

**Open points.**
1. **Root availability.** The root is the original seed or the actual master xprv (Section 2). Descriptor wallets that were created or imported with account-level extended keys do not hold the master xprv. The wallet types that can provide the root MUST be established (AI-1). A wallet without a root reports that PQ is unavailable and does not guess.
2. **PSBT.** Signing of unknown witness programs through PSBT is not assumed (Section 14.1). Whether to define a PSBT field set, or to keep an internal transaction and prevout bundle, MUST be decided without breaking the PSBT flows that the mobile wallet uses today.
3. **Encryption.** PQ keys are derived on demand from the root and are not stored. Wallet encryption and unlock behavior MUST be reviewed so that no derived key is written to disk.
4. **Exposure state.** Local storage of EXPOSED, UNKNOWN and CONCEALED is needed. It is lost on a seed-only restore, where all recovered keys start as UNKNOWN. `avoid_reuse` is not the desired policy (Section 5) and is not reused for this.
5. **Scope of the GUI.** Which parts of the Qt wallet change in the first release.

## 15. Activation and compatibility procedure

The procedure has three steps, with the activation height as the single switch of the consensus rule.

**Early deployment.** Changes that alter neither block validation, nor the relay of valid transactions, nor mining are deployed as soon as they exist and are active from the first day, independent of the PQ code: the refusal to pay to witness version 2 addresses before activation is confirmed (Core wallet, mobile wallet, pools and any service), recognition and display of T2 addresses and scripts in explorers, hardening of the pool backends for large templates with a load test, the repaired functional test framework, the readiness measurement of node versions and mining share, the inventory of step 1, the test vectors and the release communication. The PQ code of the wallets can ship in the same builds; its use stays locked by the height rule of Section 4.1, item 3. The parallel operation of `be1q`, `be1p` and `be1z` guarantees that existing funds, addresses and operation are unaffected. It does not make a payment to a T2 address safe before activation, which is why the refusal belongs to early deployment.

**Release with code and height.** One node release carries the PQ code, F_PQ in the standard flags and the frozen H_act of the network (steps 1 to 4 below). This release is a minor version change (for example 4.1.0), not a patch release: a large consensus step is marked by the minor version, and patch releases (4.0.x) stay reserved for hardening and for the early-deployment changes that do not alter consensus.

**Activation and enabling.** The rule is enforced from H_act. Wallets enable T2 after H_act + k, explorers mark valid T2 spends as standard, and pools may pay to T2 addresses.

1. Inventory exact native v2/40 coins and all other witness versions/lengths before selecting a rule; include counts, amounts and coinbase outputs, plus known P2SH cases. P2SH redeem scripts are opaque until revealed; do not claim exhaustive classification of hidden redeem scripts. Recheck inventory close to activation. Existing funded native v2/40 outputs require resolution before activation; no retroactive exceptions assumed.
2. Establish G1 manifest and G2 rollout plan. H_act = -1 (the default) means no consensus enforcement at any height; this is the state of every network until its height is set, and the release that carries the PQ code sets the mainnet H_act (step 4). Regtest override must not be usable to change mainnet consensus locally. Height flags derive from the block being validated; mempool uses next-block semantics for activation-sensitive behavior. Early standard-policy verification is separate from consensus activation. Check mempool admission and eviction across reorgs. Policy can prohibit premature output relay but cannot stop direct miner inclusion.
3. Verify old/new node block acceptance on both sides of H_act. Before activation unknown native witness spends lack PQ authorization; do not fund them. After activation upgraded validators reject invalid PQ spends; old nodes can accept them and may not relay valid PQ spends. Monitor relay reachability, upgraded mining enforcement and actual block construction, not just written readiness. A majority statement is not a proof of safe activation. G2 must define objective readiness criteria and abort/defer procedure before publishing the release that carries H_act; after that release, changing the height requires coordinated software deployment.
4. Freeze H_act and the safety confirmations k before publishing the release that carries the code, and freeze the readiness evidence before enabling wallet receipt. The 197,280-block lead is a proposed operational buffer, not a dependence on old blocks. Keep protocol pruning unchanged. Test activation with checkpoint bodies absent, snapshot bootstrap, and spending older live PQ outputs. A snapshot must not silently bypass required validation assurances.
5. No rollback that restores anyone-can-spend semantics after funds exist. If a bug is found after activation, incident handling needs separate reviewed consensus coordination. Never advise downgrade as a safe recovery mechanism.

## 16. Incident response and migration capacity

The level system in §5.2 is advisory, not a consensus variable. Track the affected primitive independently of severity; no remote kill switch, forced funds movement or new on-chain signal. Record source, date, affected versions, reproducibility and resource estimate. Social media rumors alone do not establish a break.

| Affected primitive | Before a practical break | After practical break |
|---|---|---|
| secp256k1 only | move exposed legacy first, then remaining legacy; unaffected PQ suite and confidential root required | warn about mempool races, no guaranteed rescue |
| Active suite only | stop recommending new receipts under that suite; prepare an unaffected replacement; migrate only after enforcement and while old authorization is safe | no active PQ fallback; concealed keys may retain conditional hash protection against key-dependent attacks, but spending reveals them |
| Inactive candidate only | reassess candidate; no direct effect on active ownership if its assumptions remain safe | do not activate compromised candidate |
| SHA-256/HMAC or root compromise | assess commitment, KDF, PoW and snapshot dependencies separately; fresh independent root for root-only compromise | no generic PQ migration guarantee |
| N4 universal witness solver | no claimed defense | no claimed defense |

A tested but inactive alternative suite is engineering readiness, not instant usable protection. No second live rule is in the v2.1 initial scope. A later replacement rule requires separate owner approval, inventory, reviewed activation and migration evidence. Keep suite code reproducible and tested so an emergency proposal is not written from scratch. Existing commitments cannot change suite semantics in place.

Migration simulation inputs: actual legacy UTXO inventory by count/value/type; eligible inputs per wallet; fee pressure; output consolidation choices; block competition; relay coverage; miner adoption; offline users; public-key exposure; activation confidence; 1/10/100% adoption scenarios. Report time to migrate by both value and count and unserved value at each scenario. Calculate block budget from serialized transactions, not nominal TPS. Account for change outputs, batching and repeated keys. A migration cannot undo past master compromise; user-controlled fresh X wallets remain the only supported independent-root remedy. Do not wait for demonstrated practical forgery to recommend migration of long-term holdings.

## 17. Acceptance tests and evidence artifacts

| ID | Required test | Pass criterion |
|---|---|---|
| K01 | official ML and SLH known-answer vectors | exact outputs/verification for pinned standards; independent implementation comparison |
| K02 | root X seed vs master xprv; wrong network; fixed child invalid | identical correct PQ outputs; explicit failure for invalid derivation; domain separation |
| K03 | locator min/max, sparse IDs, 52/12 packing | exact canonical bytes and recovery for all funded fixtures |
| K04 | wrong key, tag, commitment, altered locator | invalid commitment/signature rejected; tag not consensus-checked |
| V01 | mutation of amount, prevout script/outpoint, input index, sequence, outputs, version, locktime | original signature fails for each committed mutation; valid unchanged tx accepted |
| V02 | no Taproot input, mixed v0/v1/v2, missing prevout | valid spends succeed; missing context fails closed |
| V03 | wrong witness count/size, annex, nested and other versions | exact v2 rule enforced; legacy behavior unchanged |
| V04 | H_act disabled, -1/+0/+1 boundary, reorg, warm cache | no early consensus change; no postactivation bypass |
| V05 | old/new node and miner relay/template paths | documented acceptance relation and tested upgraded propagation |
| R01 | actual pruning, old live PQ outputs, seed-only restore | complete matching set and successful valid spend without archived bodies |
| R02 | snapshot missing old body, wrong/stale/corrupt export | correct authenticated state or explicit failure; no silent omission |
| R03 | 10k/100k/1M/10M programs, copied locators, distinct tag passes | all matches, bounded resources, cancel/resume, measured runtime/energy |
| R04 | restored issuance, simultaneous devices, late receipts, duplicates | all live funds found; residual historical reuse disclosed |
| P01 | valid and invalid worst-case blocks, caches, multiple CPU builds | identical verdicts; measured CPU/memory within predeclared budget |
| M01 | legacy migration under load; threat-specific action | measured capacity; no forced funds movement or unsafe rescue promise |
| S01 | new tool secret-handling review | no newly introduced accidental master/recognition secret disclosure; not a legacy MRI audit |
| S02 | storage/attestation/pruning regression | no new serialized fields except PQ scripts/witnesses, unchanged existing rules |
| C01 | isolated synthetic key-dependent forgery and exposure fixtures | distinguish concealed, exposed and unknown; no claim of actual cryptanalysis or guaranteed migration |
| C02 | isolated cumulative failure and incident tabletop | recognize root, digest, chosen-key preimage, state and PoW bypasses; never recommend inactive replacement as usable protection |

Use a reproducible `vectors.json` schema with arm, suite, genesis_hex, synthetic_master_xprv, path, child_scalar_hex, root_hex, prk_hex, identifier, locator_hex, leaf_seed_hex, pk_hex, commitment_hex, program_hex, address, raw_unsigned_tx_hex, prevouts, input_index, inner_digest_hex, pq_digest_hex, signature_hex, expected_result. Synthetic test-only secrets; never include real wallet material. Generate vectors with two independent implementations or one implementation plus independent standard reference checks. This document does not invent vector results. Raw logs and scripts must accompany every assertion. Test exact byte lengths, network byte order and domain labels; include negative vectors. Pin baseline full commit SHA, patch SHA, dependency hashes, compiler/platform, hardware and test commands. Release evidence includes machine-readable inventory, benchmark CSV, test results, build manifest and independent review. No fabricated benchmark values.

### 17.1 Suggested pre-registered resource budgets (not measured or approved)

Before measurements, team proposes thresholds for max valid/invalid block CPU, peak RSS, recovery on low-end Android and desktop, thermal throttling and cancellation latency, allowed issuance collision probability per wallet, migration capacity and network bandwidth. Record hardware and baseline loads. Use p50/p95/p99 and worst case. The target of <=10% additional honest verification cost in §7 applies only to optional P=NP hardening relative to the chosen PQ baseline, not to PQ versus classical. No arbitrary recovery candidate cap. If recovery costs exceed the budget, optimize parsing/deduplication or compare locator allocations; do not weaken the full commitment. If a candidate fails the agreed budget or security gate, reject it at G1; selection of a different qualified candidate requires explicit owner approval and its own complete evidence.

## 18. Freeze manifest and definition of done

G1 must produce an immutable, reviewed manifest containing: full fork and library commits; license; standard/errata version; suite name and exact raw formats; witness version and program length; genesis byte order; every domain string/context; BIP32 purpose/path and failure handling; HKDF layout; locator allocation; digest construction; native witness error behavior; flag bit; policy rules; verification cost accounting; known-answer vectors and tests. G2 adds network inventory, activation height, k, readiness evidence, migration/relay plan and abort procedure. G0/G3 add pruning/recovery, snapshot and adversarial results. Owner signs off exact manifest before any mainnet funding. Unresolved G1 parameters are not license for independent teams to choose incompatible defaults.

**Owner security decision:** no MRI, no changes to the legacy wallet/database, no mandatory audit of historical user exports. Master confidentiality remains a documented condition of the X profile. No unconditional claim of PQ security for exposed or compromised roots. Secret Map retired from the delivery scope. Optional P=NP experiments must not delay regtest or the primary PQ release if ordinary PQ safety gates pass.

**Release status:** v2.1 is a research and implementation contract, not an implementation, audit, simulation, benchmark or production approval. External sources were consulted for §19 on 30 November 2026; fork-specific source findings remain inherited and not independently reproduced. Published external timings are not Elektron Net measurements. All candidate domains and consensus constants require G1 approval.


# Part D: Comparative suite selection and AI-era readiness (v2.1)

## 19. Decision rationale and candidate inventory

AI-assisted cryptanalysis is a reason to maintain reproducible alternatives and reassess assumptions before activation, not evidence that any particular scheme has failed. As checked on 30 November 2026, the CIRG statement page still displayed an unpublished notice [R1]. No practical ML-DSA break is established by that source. An alleged title or matching title hash does not establish a theorem, applicability to concrete parameters, an attack cost, or hardware feasibility. Recheck primary sources at G1. Evaluate classical as well as quantum attacks; AI may improve algorithms without improving physical quantum hardware. Do not extrapolate Shor resource estimates to module lattices. Review exact problem, rank, dimension, approximation factor, reductions to signature forgery, concrete constants, logical qubits, depth, fault tolerance, physical qubits, runtime, parallelism and per-key amortization. Distinguish proof, reproduced cryptanalysis, concrete resource estimate, and demonstrated attack.

### 19.1 Candidate roles

| Suite | Assumption family | Status | Role |
|---|---|---|---|
| ML-DSA-44 | Module lattices | FIPS 204, category 2 | Required efficiency reference and open alternative |
| SLH-DSA-SHA2-128s | Hash based | FIPS 205, category 1 | Favored (owner preference, v2.2), open to alternatives |
| SLH-DSA-SHAKE-128s | Hash based | FIPS 205, category 1 | Required microbenchmark; alternate hash instantiation, not full-system SHA-256 independence |
| SLH-DSA-SHA2-128f | Hash based | FIPS 205, category 1 | Required microbenchmark for faster signing/key generation trade-off |
| SLH-DSA-SHA2-192s | Hash based | FIPS 205, category 3 | Higher-margin optional comparison |
| SHRINCS | Hash based, semi-stateful | Draft, targets category 1 | Research only; no production eligibility without independent review and state-safety evidence |
| SHRINCS+ (challenge candidate) | Hash based, stateless by challenge design | Research challenge, not a standard; reported signature of 2,871 B is not independently verified | Research comparator only, see [`eip-0002-shrincs-plus-research-note.md`](eip-0002-shrincs-plus-research-note.md) |
| Falcon-512 (padded/max-size reference) | NTRU lattices | FN-DSA standardization in development in consulted sources | Research control, not a non-lattice fallback |
| Limited-use SLH-DSA | Hash based | SP 800-230 initial public draft | Watchlist; strict signing budget requires separate proof and policy |

NIST categories are not interchangeable numeric quantum bit counts. A larger parameter set does not automatically repair a structural attack. ML-KEM is a KEM, not a signature replacement. Additional signature families in NIST's ongoing process are watchlist items, not delivery dependencies [R7]. HAWK withdrawal following disclosed AI-assisted cryptanalysis is a concrete example of why candidates must be re-evaluated, not evidence that all lattices have failed.

### 19.2 Byte and throughput comparison

All arithmetic below uses the unchanged 40-byte program, 153 stripped transaction bytes for one native input and two PQ outputs, two marker/flag bytes, and exactly two witness items. CompactSize length is 1 byte for lengths below 253, 3 bytes for the lengths used here above that boundary. Witness size = 1 + CompactSize(pk_len) + pk_len + CompactSize(sig_len) + sig_len. Weight = 4*153 + 2 + witness size. Capacity = floor(4,000,000/weight), before block overhead, validation limits and competing traffic. SHRINCS and Falcon values are hypothetical integration budgets, not consensus formats or deployed benchmarks.

| Suite / mode | PK B | Signature B | Witness B | Serialized B | WU | vB | Tx/block | Tx/s at 60 s |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 1,312 | 2,420 | 3,739 | 3,894 | 4,353 | 1,089 | 918 | 15.30 |
| SLH-DSA-SHA2-128s / SHAKE-128s | 32 | 7,856 | 7,893 | 8,048 | 8,507 | 2,127 | 470 | 7.83 |
| SLH-DSA-SHA2-128f | 32 | 17,088 | 17,125 | 17,280 | 17,739 | 4,435 | 225 | 3.75 |
| SLH-DSA-SHA2-192s | 48 | 16,224 | 16,277 | 16,432 | 16,891 | 4,223 | 236 | 3.93 |
| SHRINCS minimum | 48 | 548 | 601 | 756 | 1,215 | 304 | 3,292 | 54.87 |
| SHRINCS maximum stateful | 48 | 4,619 | 4,672 | 4,827 | 5,286 | 1,322 | 756 | 12.60 |
| SHRINCS stateless | 48 | 5,777 | 5,830 | 5,985 | 6,444 | 1,611 | 620 | 10.33 |
| Falcon-512 maximum reference | 897 | 752 | 1,656 | 1,811 | 2,270 | 568 | 1,762 | 29.37 |

Sizes: FIPS 204/205 [R2–R3], SHRINCS draft [R4], Falcon reference [R5]. Retained witness bytes vary by usage, but the live UTXO program remains 40 bytes for every arm. Pruning reduces historical disk retention, not relay bandwidth or verification cost.

### 19.3 Published speed evidence (not Elektron Net measurements)

A November 2026 comparative study [R5, Table 3] reports the following medians on one x86-64 WSL2 platform using liboqs 0.16.0 and 32-byte messages. Its reported SLH rows are retained under the paper's abbreviated names; do not assume these measurements apply to SHAKE, ARM, a different library or the deterministic recovery adapter. Rounded milliseconds:

| Published scheme | KeyGen ms | Sign ms | Verify ms |
|---|---:|---:|---:|
| ML-DSA-44 | 0.024 | 0.058 | 0.024 |
| Falcon/FN-DSA-512 reference | 5.130 | 0.173 | 0.040 |
| SLH-DSA-128s | 61.794 | 476.089 | 0.476 |
| SLH-DSA-128f | 0.972 | 22.932 | 1.391 |
| SHRINCS | Not established on same platform | Not established | Not established |

These are external comparative measurements, not independently reproduced here. No fabricated timings for missing arms. Recovery can be dominated by deterministic key generation rather than signature verification. At 10 million independently random foreign programs, 48/16 expects about 153 tag passes; multiplying by the published 128s KeyGen median gives about 9.5 seconds of candidate generation alone, versus about 0.004 seconds for ML. This excludes UTXO export, HMAC, owned keys, thermal limits, attack traffic and all other costs; the benchmark does not establish deterministic seed-adapter performance. Measure both tag allocations with each finalist.

### 19.4 Implementation contract for alternatives

Use one compile-time or immutable network manifest binding suite name, library revision, exact public-key encoding, accepted signature length predicate, seed input length, context, KDF/recognition/commitment/digest domains and verifier. No algorithm ID, dispatch negotiation or additional bytes in the witness program. Existing ML reference labels stay unchanged on its isolated test arm. For new arms use unique ASCII suite identifiers in every domain as in §12, including the outer digest. SHAKE-128s and SHA2-128f use the same 48-byte SLH keygen seed layout as SHA2-128s; SHA2-192s uses 72 bytes split into three 24-byte values. Use standard pure signature APIs, exact raw lengths and official vectors. Existing 48/16 and 52/12 layouts remain unchanged. No extra backup or secret node data. The chosen network rule verifies only the selected suite; do not link research verifier dispatch into mainnet. For variable-length draft algorithms, test canonical decoding and all allowed lengths rather than assuming fixed signatures; no consensus integration until exact manifest and independent review.

**From seed to consensus rule**

| Step | What happens |
|---|---|
| 1. Root | Seed or master xprv |
| 2. Derivation | SEC and locator derived from the root |
| 3. Candidate arms | SLH-DSA-SHA2-128s (favored) and ML-DSA-44 (efficiency reference) are prototyped on isolated chains; SHRINCS, Falcon and limited-use SLH are research arms |
| 4. Gate G1 | Evidence and explicit owner decision; research arms are eligible only after review |
| 5. Consensus verifier | Exactly one verifier is active |
| 6. Iron Gate | Spend is valid only if the full commitment matches AND the signature verifies |

SHRINCS [R4] uses a compact stateful path and a larger stateless path with a non-standard SLH parameter set. Both authorize the same key; this is OR, not a dual lock. A seed restore does not restore signing state. Never reuse a one-time signing leaf for distinct messages, including fee bumps, aborted signing, parallel devices, backups and reorgs. For research, require stateless-only signing after unknown state; test whether older clones can still misuse the stateful branch. A stateless fallback cannot undo earlier leakage through reuse. The draft's signature budget and deterministic keygen must be pinned and reviewed. Do not claim the 548-byte path in recovery capacity or choose it on size alone. No mandatory persistent signing state may become an additional backup requirement. No production eligibility until independent security review and a safe state-management design compatible with the project's recovery invariant. Limited-use SLH [R6] has a draft 2^24 signing limit per key; single-use addresses do not prove that signing events are bounded after rollback or restore. Keep it research-only pending final specification and a defensible lifetime budget.

### 19.5 Benchmark and decision protocol

AI-3 and AI-5 run identical hardware, compiler and message workloads; pin library commits and record CPU feature dispatch, OS, compiler flags, RNG, warmup, sample count, per-operation p50/p95/p99 and maximum, peak RSS, energy and temperature. Use x86-64 desktop and ARM64 Android, including low-end devices. Separate keygen from deterministic recovery keygen, signing and verification. Include valid and invalid signatures with matching commitments; measure full block validation, worst-case many-input blocks, concurrent relay, cold/warm caches, address generation, 10k–10M UTXO scans, 48/16 and 52/12, and actual pruning/restore. Record raw CSV and fixtures. Compare scalar and optimized paths. Do not extrapolate desktop measurements to mobile. Benchmark the two standardized 128s/ML reference arms end-to-end before G1; additional standardized variants first receive microbenchmarks, then full G0–G3 if shortlisted. Research arms do not delay primary delivery.

G1 first excludes candidates with unacceptable cryptanalysis, noncanonical verification, unresolved state/backup risks, failed recovery or resource budgets. Among eligible candidates prefer conservative assumptions and mature review, then measured recovery, block validation, bandwidth and code complexity. Owner pre-registers budgets before runs and records the explicit trade-off; no unsupported 10–20 year guarantee. Owner preference (v2.2): SLH-DSA-SHA2-128s is favored. If it fails the pre-registered budgets or the security floor at G1, the owner decides explicitly among the open alternatives (for example ML-DSA-44) or defers activation; there is no silent substitution. If credible cryptanalysis invalidates the security floor of the selected suite, apply §16. Keep reproducible replacement code offline; it is not an active safety net.

### 19.6 CCR and operational continuity

A suite change before activation requires no funded-output migration; after activation it cannot reinterpret existing commitments. Maintain one initial active PQ suite, not a runtime switch. Concealment buys conditional time against key-dependent attacks only. A 60-second mean interval is not a deadline or guaranteed inclusion; under ideal constant-rate Poisson mining P(no new block by t)=exp(-t/60). Compare with actual fee, relay, reorg and attack latency; no claim of measured attack success. Classical low-value use is an explicit user risk choice; fresh receiving/change keys and spend-all-per-key reduce residual exposure, while `avoid_reuse` alone does not empty an address. Economic disincentives are not cryptographic security. No changes to MRI policy, MuHash, pruning or attestation. Fundamental SHA-256 or root compromise remains a shared dependency; SHAKE in the signature does not remove SHA-256 from the commitment, digest, HKDF or PoW.

### 19.7 Source register (accessed 30 November 2026)

- R1: CIRG, statement status: https://cirg.org/statements/1/
- R2: NIST FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- R3: NIST FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
- R4: SHRINCS draft: https://github.com/SHRINCS/shrincs-bip/blob/main/SHRINCS.md ; first draft announcement: https://groups.google.com/g/bitcoindev/c/HbVboXIFiG8
- R5: Comparative Performance Analysis of NIST-Selected Post-Quantum Signature Schemes for Distributed Ledger Technology, Sci 8(11), 340, Table 3: https://www.mdpi.com/2413-4155/8/11/340
- R6: NIST SP 800-230 initial public draft: https://csrc.nist.gov/pubs/sp/800/230/ipd
- R7: NIST additional signatures process and HAWK withdrawal update: https://www.nist.gov/news-events/news/2026/05/nine-candidates-advance-third-round-additional-digital-signatures-pqc

### 19.8 Consequences of favoring SLH-DSA-SHA2-128s (v2.2)

All figures are arithmetic from sizes or external published medians (§19.3), not Elektron Net measurements.

- **Spend cost.** Witness 7,893 bytes. One input and two PQ outputs: 8,048 serialized bytes, 8,507 WU, about 15.1 times a P2WPKH payment (562 WU), 470 per 4M WU block (about 7.8 per second at 60 s). Retained block data in the 137-day window is about twice the ML figures of §6.1 (for example about 1.10 GB at 1,000 PQ payments per day, against 0.53 GB). Receiving costs only the 42-byte script. A migration from `be1q` to `be1z` still costs about 518 WU, because the PQ witness is paid only when the new output is spent.
- **Recovery.** A tagged locator (48/16, or 52/12 if benchmarks favor it) is mandatory. The tag-free arm R64-40-I is not viable with this suite (a tagged layout is required if it is selected): at the published 61.8 ms median key generation, one million candidates take about 17.2 hours and ten million about 7.2 days on one worker. With 48/16 at ten million programs, about 153 candidates cost about 9.5 seconds; with 52/12 about 2,441 candidates cost about 151 seconds.
- **Signing and address generation.** The published median signing time is 476 ms on a desktop, so wallets must sign off the user-interface thread and mobile signing must be measured against the p95 budget of §17.1. Each new address needs one key generation (about 62 ms published median).
- **Verification.** The published median is 0.476 ms per signature; a block with 470 such inputs is about 0.22 s on one worker (arithmetic), to be measured against the block budget.
- **Security.** NIST category 1, stateless, no signing-state backup. Security rests on SHA-256, which the chain already depends on for proof of work, Merkle trees, the commitment and key derivation; a SHA-256 failure would affect the chain regardless of the suite. SLH-DSA is not listed in the CNSA 2.0 table of the NSA advisory PP-26-4956 (December 2026); that policy does not bind this project, and the point is recorded for transparency.
- **Later path.** A smaller hash-based scheme (for example SHRINCS, once final, reviewed and with a state-safe design) would require its own separately reviewed witness version; no commitment is reinterpreted in place. SLH-DSA-SHA2-192s (16,224-byte signature) remains an optional higher-margin comparison.

**v2.1 decision record:** Reopen suite selection before activation, preserve a single active verifier and all v2.0 architectural invariants. ML and standardized SLH are delivery candidates; experimental schemes are not production-approved. This revision adds a comparison and evidence contract, not benchmark results, consensus code or a claim that AI has broken ML-DSA.

## Revision 2.2 decision record

- Owner direction of 4 December 2026: SLH-DSA-SHA2-128s is favored, because the project works toward hash-based systems in the long term; other suites stay open alternatives and G1 decides. The direction does not approve mainnet activation: G0 to G3 apply, and failing the pre-registered budgets leads to an explicit owner choice, never a silent switch.
- All earlier invariants are retained: one active verifier, no dual lock, no automatic fallback, full 256-bit commitment, tagged locator, parallel operation with `be1q` and `be1p`, pruning and attestation unchanged.
- No code, benchmark, simulation or audit was performed for this revision; figures in §19.8 are arithmetic or external published medians.

## Revision 2.3 decision record

- Owner direction of December 2026: the Core wallet of the reference implementation is prepared as a PQ wallet in a separate track (Section 14.3), because there are no third-party wallet vendors yet and not every user will install the mobile wallet. Statements that excluded Core wallet changes now describe the consensus prototype only.
- Rollout simplified to one switch: the activation height. Changes that are safe without the rule are deployed early and are active from the first day; one node release carries the PQ code, the relay policy and the frozen height; wallets enable PQ after H_act + k (Section 15). The parallel operation of `be1q`, `be1p` and `be1z` guarantees continuity of existing funds and operation, but not the safety of a payment to a T2 address before activation, so the refusal to pay stays part of early deployment.
- The release that carries the PQ code and H_act is a minor version change (for example 4.1.0). Early-deployment changes go out as patch releases. The branch layout is proposed in the impact report, Section 13.
- All earlier invariants are retained: one active verifier, no dual lock, no automatic fallback, full 256-bit commitment, tagged locator, pruning and attestation unchanged, no rollback after funds exist. G0 to G3 still apply before the release that carries H_act is published.
- The Bech32 prefixes of the test networks are `tbe` (Testnet, Testnet4, Signet) and `rbe` (regtest), decided in December 2026 because Bitcoin's `tb` and `bcrt` addresses were valid on them. PQ addresses there are `tbe1z...` and `rbe1z...`.
- No code, benchmark, simulation or audit was performed for this revision. The per-component analysis is in [`eip-0002-impact-report.md`](eip-0002-impact-report.md).
