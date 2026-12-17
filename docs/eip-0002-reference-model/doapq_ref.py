"""Executable model of the EIP-2 two-leaf commitment and of the PQ root derivation (illustrative, not consensus code)."""
import hashlib, hmac
from dilithium_py.ml_dsa import ML_DSA_44
from slhdsa import KeyPair, PublicKey, SecretKey, sha2_128s
from slhdsa.lowlevel.xmss import XMSS
from slhdsa.lowlevel.addresses import Address

PRIMARY, STANDBY = "ML-DSA-44", "SLH-DSA-SHA2-128s"
SIZES = {PRIMARY: (1312, 2420), STANDBY: (32, 7856)}
SWITCH_HEIGHT = 1_200_000          # standby becomes the only authorized suite
ACTIVATION_HEIGHT = 1_000_000      # PQ outputs become spendable


def sha256(b): return hashlib.sha256(b).digest()

def TH(tag: str, data: bytes) -> bytes:
    t = sha256(tag.encode())
    return sha256(t + t + data)

def hkdf_extract(salt, ikm): return hmac.new(salt, ikm, hashlib.sha256).digest()

def hkdf_expand(prk, info, n):
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t; i += 1
    return out[:n]

def compact(n):
    return bytes([n]) if n < 253 else b"\xfd" + n.to_bytes(2, "little")

def serialize_witness(items):
    return compact(len(items)) + b"".join(compact(len(x)) + x for x in items)


# PQ root derivation (Master Root Isolation): the seed comes only from the BIP32 master key,
# through the hardened child m/2'/0' and a domain-separated HMAC-SHA256.
ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
HARDENED = 0x80000000
ROOT_TAG = b"ElektronNet/DOA-PQ/v2/master-key"

def bip32_master(bip32_seed: bytes):
    d = hmac.new(b"Bitcoin seed", bip32_seed, hashlib.sha512).digest()
    return int.from_bytes(d[:32], "big"), d[32:]

def bip32_hardened(key: int, chain: bytes, index: int):
    d = hmac.new(chain, b"\x00" + key.to_bytes(32, "big") + (index | HARDENED).to_bytes(4, "big"), hashlib.sha512).digest()
    return (int.from_bytes(d[:32], "big") + key) % ORDER, d[32:]

def pq_seed_from_master(bip32_seed: bytes) -> bytes:
    """32-byte PQ seed of a BIP32 seed (the BIP39 seed, with its optional passphrase already applied)."""
    key, chain = bip32_master(bip32_seed)
    key, chain = bip32_hardened(key, chain, 2)
    key, _ = bip32_hardened(key, chain, 0)
    return hmac.new(ROOT_TAG, key.to_bytes(32, "big"), hashlib.sha256).digest()

def pq_seed_from_classical_key(private_key: bytes) -> bytes:
    """What the derivation must NOT be: a seed from a classical spending key. Used only to show the two differ."""
    return hmac.new(ROOT_TAG, private_key, hashlib.sha256).digest()


class Wallet:
    def __init__(self, seed: bytes, g: bytes):
        self.g = g
        self.prk = hkdf_extract(b"ElektronNet/DOA-PQ/v2", seed)
        self.k_tag = hkdf_expand(self.prk, b"ElektronNet/DOA-PQ/v2/recognition", 32)

    def locator(self, i: int) -> bytes:
        I = i.to_bytes(6, "big")
        return I + hmac.new(self.k_tag, b"DOA-R64" + I, hashlib.sha256).digest()[:2]

    def keys(self, L: bytes):
        seed_m = hkdf_expand(self.prk, b"ElektronNet/DOA-PQ/v2/primary" + self.g + L, 32)
        seed_s = hkdf_expand(self.prk, b"ElektronNet/DOA-PQ/v2/standby" + self.g + L, 48)
        pk_m, sk_m = ML_DSA_44.key_derive(seed_m)
        sk_seed, sk_prf, pk_seed = seed_s[:16], seed_s[16:32], seed_s[32:]
        par = sha2_128s
        root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
        slh = KeyPair(PublicKey((pk_seed, root), par), SecretKey((sk_seed, sk_prf, pk_seed, root), par))
        pk_s = pk_seed + root
        return (pk_m, sk_m), (pk_s, slh)

    def program(self, i: int):
        L = self.locator(i)
        (pk_m, _), (pk_s, _) = self.keys(L)
        A, B = leaf_hash(PRIMARY, self.g, L, pk_m), leaf_hash(STANDBY, self.g, L, pk_s)
        return L + TH("ElektronNet/DOA-PQ/v2/branch", A + B)

    def sign(self, i: int, suite: str, digest: bytes):
        L = self.locator(i)
        (pk_m, sk_m), (pk_s, slh) = self.keys(L)
        A, B = leaf_hash(PRIMARY, self.g, L, pk_m), leaf_hash(STANDBY, self.g, L, pk_s)
        m = sighash(suite, self.g, digest)
        if suite == PRIMARY:
            return [pk_m, ML_DSA_44.sign(sk_m, m), B]
        return [pk_s, slh.sign_pure(m), A]


def leaf_hash(suite, g, L, pk): return TH("ElektronNet/DOA-PQ/v2/leaf/" + suite, g + L + pk)
SIGHASH_TAG = {PRIMARY: "ml-dsa-44", STANDBY: "slh-sha2-128s"}
def sighash(suite, g, inner): return TH("ElektronNet/DOA-PQ/v2/" + SIGHASH_TAG[suite] + "/sighash", g + inner)

def authorized_suite(height):
    return STANDBY if height >= SWITCH_HEIGHT else PRIMARY

def verify_input(program: bytes, witness, height: int, digest: bytes, g: bytes) -> bool:
    if height < ACTIVATION_HEIGHT or len(program) != 40 or len(witness) != 3:
        return False
    suite = authorized_suite(height)
    pk, sig, sibling = witness
    if (len(pk), len(sig), len(sibling)) != (*SIZES[suite], 32):
        return False
    L, D = program[:8], program[8:]
    mine = leaf_hash(suite, g, L, pk)
    A, B = (mine, sibling) if suite == PRIMARY else (sibling, mine)
    if TH("ElektronNet/DOA-PQ/v2/branch", A + B) != D:
        return False
    m = sighash(suite, g, digest)
    if suite == PRIMARY:
        return bool(ML_DSA_44.verify(pk, m, sig))
    return PublicKey((pk[:16], pk[16:]), sha2_128s).verify_pure(m, sig)

def recover(wallet: Wallet, programs, max_index: int):
    """Seed-only scan: 16-bit tag filter first, full commitment check second."""
    found, checked = [], 0
    for i in range(max_index):
        L = wallet.locator(i)
        for p in programs:
            if p[:8] == L:
                checked += 1
                if p == wallet.program(i): found.append((i, p))
    return found, checked
