"""
hashsig.py — Lamport tek kullanımlık imza + Merkle ağacı (durumlu, hash tabanlı).
Yalnızca hashlib kullanır. Güvenliği yalnızca hash fonksiyonunun önimge ve
ikinci önimge direncine dayanır (kuantuma karşı da). ARAŞTIRMA KODUDUR:
yan kanal koruması yoktur; üretimde standart SLH-DSA / XMSS kullanılmalıdır.
DURUMLUDUR: aynı yaprak iki kez kullanılırsa güvenlik çöker; Signer bunu engeller.
"""
import hashlib, secrets

H = lambda b: hashlib.sha3_256(b).digest()
N = 32  # bayt

def lamport_keygen():
    sk = [[secrets.token_bytes(N) for _ in range(256)] for _ in range(2)]
    pk = [[H(x) for x in row] for row in sk]
    return sk, pk

def _bits(msg):
    d = H(msg)
    return [(d[i // 8] >> (7 - i % 8)) & 1 for i in range(256)]

def lamport_sign(sk, msg):
    return [sk[b][i] for i, b in enumerate(_bits(msg))]

def lamport_verify(pk, msg, sig):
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
            raise RuntimeError("imza anahtarları tükendi (durumlu şema)")
        i = self.next; self.next += 1
        sk, pk = self.keys[i]
        self.keys[i] = (None, pk)                       # kullanılan gizli anahtar silinir
        path, idx = [], i
        for lv in self.tree[:-1]:
            path.append(lv[idx ^ 1]); idx //= 2
        return (i, lamport_sign(sk, msg), pk, path)

def verify(root, msg, sig):
    i, ls, pk, path = sig
    if not lamport_verify(pk, msg, ls):
        return False
    node, idx = pk_hash(pk), i
    for sib in path:
        node = H(node + sib) if idx % 2 == 0 else H(sib + node)
        idx //= 2
    return node == root
