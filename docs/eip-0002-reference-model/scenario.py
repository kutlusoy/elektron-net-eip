import os, time
from doapq_ref import *

g = sha256(b"regtest-genesis")
seed = sha256(b"example seed, never use")
w = Wallet(seed, g)
t0 = time.time(); prog = w.program(7); print(f"program: {len(prog)} bytes, keygen+commit {time.time()-t0:.2f}s")
assert len(prog) == 40
digest = sha256(b"tx-1")
ok = lambda c, m: print(("PASS " if c else "FAIL ") + m) or c
res = []

# 1 primary spend before the switch
wit = w.sign(7, PRIMARY, digest)
res.append(ok(verify_input(prog, wit, 1_100_000, digest, g), "primary spend accepted before switch"))
sz = len(serialize_witness(wit)); res.append(ok(sz == 3772, f"primary witness serialized = {sz} bytes"))
res.append(ok(not verify_input(prog, wit, 999_999, digest, g), "rejected before activation height"))
bad = [wit[0], wit[1], bytes(32)]
res.append(ok(not verify_input(prog, bad, 1_100_000, digest, g), "wrong sibling rejected"))
res.append(ok(not verify_input(prog, wit, 1_100_000, sha256(b"tx-2"), g), "signature bound to the tx digest"))
res.append(ok(not verify_input(prog, wit, 1_100_000, digest, sha256(b"other-chain")), "other genesis rejected"))

# 2 standby is invalid before the switch, primary is invalid after it
t0 = time.time(); wit_s = w.sign(7, STANDBY, digest); ts = time.time() - t0
res.append(ok(not verify_input(prog, wit_s, 1_100_000, digest, g), "standby spend rejected before switch"))
res.append(ok(verify_input(prog, wit_s, SWITCH_HEIGHT, digest, g), f"standby spend accepted at switch height (sign {ts:.1f}s)"))
sz = len(serialize_witness(wit_s)); res.append(ok(sz == 7926, f"standby witness serialized = {sz} bytes"))
res.append(ok(not verify_input(prog, wit, SWITCH_HEIGHT, digest, g), "primary spend rejected at switch height"))

# 3 reorg across the boundary: same block content, rule follows the height
res.append(ok(verify_input(prog, wit, SWITCH_HEIGHT - 1, digest, g) and not verify_input(prog, wit, SWITCH_HEIGHT, digest, g),
              "validity flips with the height of the including block"))

# 4 suite-separated digest: a primary signature cannot be replayed as standby input
res.append(ok(sighash(PRIMARY, g, digest) != sighash(STANDBY, g, digest), "digests are suite separated"))

# 5 seed-only recovery with foreign programs mixed in
foreign = [os.urandom(40) for _ in range(2000)]
mine = [w.program(i) for i in (2, 7, 31)]
found, checked = recover(w, foreign + mine, 64)
res.append(ok([i for i, _ in found] == [2, 7, 31], f"recovery found indexes {[i for i,_ in found]}, full checks {checked} of {len(foreign)+3} programs"))

# 6 weight arithmetic for 1 input, 2 PQ outputs (153 stripped bytes, 2 marker/flag)
for name, wt in (("primary", wit), ("standby", wit_s)):
    wu = 4 * 153 + 2 + len(serialize_witness(wt))
    print(f"{name}: weight {wu} WU, {4_000_000 // wu} tx per 4M WU")
# 7 root derivation: vectors, independence from classical derivation
v1 = pq_seed_from_master(bytes.fromhex("000102030405060708090a0b0c0d0e0f")).hex()
res.append(ok(v1 == "563e43b5893553fdfc27b9197356ccf7b8d4ce393f2cf8bc85250dab0a6ca494", "PQ seed vector 1"))
v2 = pq_seed_from_master(bytes.fromhex("fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542")).hex()
res.append(ok(v2 == "dd82e34a894d6ba30ee53cf5b9f00dfa57587d3f001ac7638e417542afb17016", "PQ seed vector 2"))
k, c = bip32_master(bytes.fromhex("000102030405060708090a0b0c0d0e0f"))
for path in ([84, 1370, 0, 0], [84, 1, 0, 0], [84, 0, 0, 0]):
    kk, cc = k, c
    for idx in path:
        kk, cc = bip32_hardened(kk, cc, idx)
    res.append(ok(pq_seed_from_classical_key(kk.to_bytes(32, "big")).hex() != v1, f"a classical key below m/{'/'.join(map(str, path))}' does not give the PQ seed"))
res.append(ok(pq_seed_from_master(bytes.fromhex("000102030405060708090a0b0c0d0e0f")) == bytes.fromhex(v1), "one master key gives one PQ seed"))
print("ALL PASS" if all(res) else "FAILURES")
