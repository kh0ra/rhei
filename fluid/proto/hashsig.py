"""
hashsig.py: Lamport one-time signature + Merkle tree (stateful, hash-based).
Uses only hashlib. Its security rests only on the preimage and second-preimage
resistance of the hash function (also against quantum computers). RESEARCH CODE:
there is no side-channel protection; use the standard SLH-DSA / XMSS in production.
STATEFUL: security collapses if the same leaf is used twice; Signer prevents this.
"""
import hashlib, secrets

H = lambda b: hashlib.sha3_256(b).digest()
N = 32  # bytes

def lamport_keygen():
    sk = [[secrets.token_bytes(N) for _ in range(256)] for _ in range(2)]
    pk = [[H(x) for x in row] for row in sk]
    return sk, pk

def _bits(msg):
    d = H(msg)
    return [(d[i // 8] >> (7 - i % 8)) & 1 for i in range(256)]

def lamport_sign(sk, msg):
    return [sk[b][i] for i, b in enumerate(_bits(msg))]

def _is_hash_list(values, length):
    return (isinstance(values, (list, tuple)) and len(values) == length
            and all(isinstance(v, bytes) and len(v) == N for v in values))

def lamport_verify(pk, msg, sig):
    if not (isinstance(pk, (list, tuple)) and len(pk) == 2
            and all(_is_hash_list(row, 256) for row in pk) and _is_hash_list(sig, 256)):
        return False
    return all(H(s) == pk[b][i] for i, (b, s) in enumerate(zip(_bits(msg), sig)))

def pk_hash(pk):
    return H(b"".join(pk[0]) + b"".join(pk[1]))

class Signer:
    def __init__(self, height=7):
        self.h = height
        self.keys = [lamport_keygen() for _ in range(2 ** height)]
        self.tree = [[pk_hash(pk) for _, pk in self.keys]]
        while len(self.tree[-1]) > 1:
            lv = self.tree[-1]
            self.tree.append([H(lv[i] + lv[i + 1]) for i in range(0, len(lv), 2)])
        self.root = self.tree[-1][0]
        self.next = 0

    def sign(self, msg):
        if self.next >= len(self.keys):
            raise RuntimeError("signing keys exhausted (stateful scheme)")
        i = self.next; self.next += 1
        sk, pk = self.keys[i]
        self.keys[i] = (None, pk)                       # the used secret key is erased
        path, idx = [], i
        for lv in self.tree[:-1]:
            path.append(lv[idx ^ 1]); idx //= 2
        return (i, lamport_sign(sk, msg), pk, path)

def verify(root, msg, sig):
    if not (isinstance(sig, (list, tuple)) and len(sig) == 4):
        return False
    i, ls, pk, path = sig
    if not (isinstance(i, int) and not isinstance(i, bool) and isinstance(path, (list, tuple))
            and _is_hash_list(path, len(path)) and 0 <= i < 2 ** len(path)):
        return False
    if not lamport_verify(pk, msg, ls):
        return False
    node, idx = pk_hash(pk), i
    for sib in path:
        node = H(node + sib) if idx % 2 == 0 else H(sib + node)
        idx //= 2
    return node == root
