"""
fluid_proto.py: Fluid Layered Key Establishment, reference protocol (v0.6.3)

RESEARCH REFERENCE, NOT PRODUCTION CODE: not constant time, no side-channel protection.
Numbers of definitions, constructions and results refer to the paper of the same version
(../fluid_layered_key_establishment_v0_6_en.pdf).
- Paths bound to an ML-KEM parameter set (mlkem.py, FIPS 203) or to one of
  LIBOQS_FAMILIES (FrodoKEM-976-SHAKE, sntrup761, HQC-3, Classic-McEliece-460896;
  liboqs through oqs_components.py) are real path channels (Construction 8.1).
  With FLUID_IDEAL=1 the liboqs families are ideal channels (Definition 3.3) and
  liboqs is not needed; ML-KEM stays real. Without it, a missing liboqs is an
  ImportError. A family listed in IDEAL_FAMILIES (the isogeny slot) is an ideal channel
  in both modes; any other name is a ValueError, so a misspelled family is not ideal.
- Path messages are signed with the stateful hash-based signatures of hashsig.py when
  both parties have a signer; otherwise authentication (Definition 3.4) is assumed.
  On a real path the receiver signs the ephemeral public key (message M1) and the
  sender signs the ciphertext with the masked share (message M2), each bound to the
  epoch, the path, the direction and the session identifier; on an ideal path the
  sender signs the content of the channel. Signatures do not enter the adversary's
  view (Correction 10).
  Hub shares carry the one-time MAC of Construction 5.4. The log (Assumption 3.5) is a
  local list.
- The threshold and ramp variants (Corollaries 9.3 and 9.4) share the fresh material
  over abstract authenticated channels (run_epoch_threshold, run_epoch_ramp).
- Purpose: to make the message flow, the epoch logic, the log and the detection and
  revocation layers runnable and testable.
"""
from __future__ import annotations
import hashlib, os, secrets
import hashsig
import mlkem
from dataclasses import dataclass, field

IDEAL_ONLY = os.environ.get("FLUID_IDEAL") == "1"
if not IDEAL_ONLY:
    try:
        import oqs_components
    except ImportError as missing:
        raise ImportError(
            "liboqs-python not found. Run with the project virtual environment for real "
            "components (../../.venv/bin/python), or set FLUID_IDEAL=1 for ideal components only."
        ) from missing

# ------------------------------------------------------------------ parameters
APP, MACK, G = 32, 32, 16          # K = app | mac | confirmation pad of A | confirmation pad of B
ELL = APP + MACK + 2 * G           # block length (bytes)
EK = 32                            # path extension for hub share verification (per hub)
P127 = (1 << 127) - 1              # field of the one-time polynomial MAC

def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))

def xor_all(chunks, n):
    out = bytes(n)
    for c in chunks:
        out = xor(out, c)
    return out

def h(*parts) -> bytes:
    m = hashlib.sha3_256()
    for p in parts:
        raw = p if isinstance(p, bytes) else repr(p).encode()
        m.update((b"b" if isinstance(p, bytes) else b"r") + len(raw).to_bytes(8, "big") + raw)
    return m.digest()

# ------------------------------------------------------------------ one-time MAC (Wegman-Carter)
def mac(key32: bytes, msg: bytes) -> int:
    a = int.from_bytes(key32[:16], "big") % P127
    b = int.from_bytes(key32[16:], "big") % P127
    acc, x = 0, 1
    for i in range(0, len(msg), 15):
        x = (x * a) % P127
        acc = (acc + int.from_bytes(msg[i:i + 15], "big") * x) % P127
    return (acc + b) % P127

# ------------------------------------------------------------------ adversary and channels
@dataclass
class Adversary:
    recorded_paths: set = field(default_factory=set)   # (path, epoch): recorded
    broken_families: set = field(default_factory=set)  # families broken at any time
    hubs: set = field(default_factory=set)              # (hub, epoch): compromised
    tamper: dict = field(default_factory=dict)          # (hub, epoch) -> difference (XOR)
    modify: set = field(default_factory=set)            # (path, epoch): active modification
    replace_key: set = field(default_factory=set)
    corrupt_B: set = field(default_factory=set)         # test hook: B's F is corrupted
    view: list = field(default_factory=list)

KEM_STATS = {"real": 0, "ideal": 0}
LIBOQS_FAMILIES = ("FrodoKEM-976-SHAKE", "sntrup761", "HQC-3", "Classic-McEliece-460896")
IDEAL_FAMILIES = ("isogeny",)

class MLKEMComponent:
    def __init__(self, name):
        self.name = name

    def keygen(self):
        return mlkem.keygen(self.name)

    def encaps(self, pk):
        return mlkem.encaps(pk, self.name)

    def decaps(self, sk, c):
        return mlkem.decaps(sk, c, self.name)

def real_kem(family):
    if not isinstance(family, str):
        raise ValueError(f"a family is named by a string, not {type(family).__name__}")
    if family in mlkem.PARAMS:
        return MLKEMComponent(family)
    if family in LIBOQS_FAMILIES:
        return None if IDEAL_ONLY else oqs_components.OQSComponent(family)
    if family in IDEAL_FAMILIES:
        return None
    raise ValueError(f"unknown family {family!r}: not an ML-KEM set, a liboqs family or a listed ideal slot")

def _sign(signer, message, place):
    try:
        return signer.sign(message)
    except RuntimeError as exhausted:
        raise Abort(f"{place}: {exhausted}") from exhausted

class PathChannel:
    """Path channel (Construction 8.1). If real_kem gives a KEM for the family (ML-KEM,
    or a liboqs family unless FLUID_IDEAL=1) the channel is REAL: the receiver generates
    a fresh ephemeral key, the sender encapsulates, the share is masked with SHAKE256(K),
    and the receiver decapsulates and erases the ephemeral secret key. A liboqs family
    under FLUID_IDEAL=1 and a family in IDEAL_FAMILIES are ideal channels (Definition 3.3);
    real_kem refuses every other name.
    The leakage rule is Definition 4.3 in both cases: recorded and family broken."""
    def __init__(self, idx, adv: Adversary, family_of):
        self.idx, self.adv, self.family_of = idx, adv, family_of

    @staticmethod
    def _mask(K, epoch, idx, n):
        return hashlib.shake_256(b"path-mask" + K + epoch.to_bytes(8, "big")
                                 + idx.to_bytes(4, "big")).digest(n)

    def send(self, epoch, payload, signers=None, direction="", sid=""):
        fam = self.family_of(self.idx, epoch)
        recorded = (self.idx, epoch) in self.adv.recorded_paths
        sender, receiver = signers or (None, None)
        context = h("path", epoch, self.idx, direction, sid)
        place = f"path {self.idx} (epoch {epoch}, {direction})"
        refusal = f"path {self.idx} signature invalid (epoch {epoch}, {direction})"
        kem = real_kem(fam)
        if kem is not None:
            ek, dk = kem.keygen()                               # receiver, fresh
            vouch = _sign(receiver, b"M1" + context + ek, place) if signers else None
            intruder = None
            if (self.idx, epoch) in self.adv.replace_key:
                ek, intruder = kem.keygen()
            if signers and not hashsig.verify(receiver.root, b"M1" + context + ek, vouch):
                raise Abort(refusal)
            K, c = kem.encaps(ek)                               # sender
            wire = c + xor(payload, self._mask(K, epoch, self.idx, len(payload)))
            proof = _sign(sender, b"M2" + context + wire, place) if signers else None
            if intruder is not None:
                stolen = self._mask(kem.decaps(intruder, c), epoch, self.idx, len(payload))
                self.adv.view.append(("path", self.idx, epoch, xor(wire[len(c):], stolen)))
            if (self.idx, epoch) in self.adv.modify:            # active adversary
                wire = wire[:-1] + bytes([wire[-1] ^ 1])
            if recorded:
                self.adv.view.append(("wire", self.idx, epoch, wire))
            if signers and not hashsig.verify(sender.root, b"M2" + context + wire, proof):
                raise Abort(refusal)
            clen = len(c)
            K2 = kem.decaps(dk, wire[:clen])                    # receiver
            del dk                                              # Requirement 3.6
            out = xor(wire[clen:], self._mask(K2, epoch, self.idx, len(payload)))
            KEM_STATS["real"] += 1
        else:
            if (self.idx, epoch) in self.adv.replace_key:
                raise ValueError(f"path {self.idx} is an ideal channel in epoch {epoch}: no ephemeral key to replace")
            out = payload
            proof = _sign(sender, b"M2" + context + payload, place) if signers else None
            if (self.idx, epoch) in self.adv.modify:
                out = bytes([out[0] ^ 1]) + out[1:]
            if signers and not hashsig.verify(sender.root, b"M2" + context + out, proof):
                raise Abort(refusal)
            KEM_STATS["ideal"] += 1
        if recorded and fam in self.adv.broken_families:
            self.adv.view.append(("path", self.idx, epoch, payload))
        return out

@dataclass
class Hub:
    idx: int
    bond: int = 500
    pad_A: list = field(default_factory=list)   # pad pre-shared with A
    pad_B: list = field(default_factory=list)   # pad pre-shared with B
    commits: dict = field(default_factory=dict)
    signer: object = None
    pledges: list = field(default_factory=list)
    relayed: list = field(default_factory=list)
    used: int = 0

    def pledge(self):
        self.pledges = [h("pad-difference", self.idx, "AB", k, xor(a, b))
                        for k, (a, b) in enumerate(zip(self.pad_A, self.pad_B))]

    def relay(self, epoch, ct_from_A, adv: Adversary, sid="", vouch=None, sender_root=None):
        """DSKE-style relay: decrypt with A's pad, re-encrypt with B's pad."""
        slice_index = self.used
        pa, pb = self.pad_A.pop(0), self.pad_B.pop(0)
        self.used += 1
        adv.view.append(("net", self.idx, epoch, ct_from_A))   # network eavesdropper
        signed_in, signed_out = hub_messages(self.idx, slice_index, epoch, sid, ct_from_A)
        if sender_root is not None and not hashsig.verify(sender_root, signed_in, vouch):
            raise Abort(f"hub {self.idx} refuses a message without the sender's signature (epoch {epoch})")
        plain = xor(ct_from_A, pa)                              # u || tag
        u, tag = plain[:-16], plain[-16:]
        self.last_u = u                                         # for testing only
        if (self.idx, epoch) in adv.hubs:
            adv.view.append(("hub", self.idx, epoch, u))
        delta = adv.tamper.get((self.idx, epoch))
        if delta is not None:
            u = xor(u, delta)
        out = xor(u + tag, pb)                                  # the tag is inside the pad as well
        self.commits[slice_index] = h(out)    # commitment to the ciphertext sent on to B
        adv.view.append(("net", self.idx, epoch, out))
        receipt = None
        if self.signer is not None:
            receipt = _sign(self.signer, signed_out + out, f"hub {self.idx} (epoch {epoch})")
        self.relayed.append((slice_index, epoch, sid, ct_from_A, vouch, out, receipt))
        return out, pb, receipt

# ------------------------------------------------------------------ log (append-only)
class Log:
    def __init__(self):
        self.entries = []                     # (epoch, party, session_id, confirmation value)
        self.revoked = set()
        self._rev_votes = {}
    def post(self, epoch, party, sid, g):
        self.entries.append((epoch, party, sid, g))
    def at(self, epoch):
        return [e for e in self.entries if e[0] == epoch]
    def vote_revoke(self, identity, voter, t_rev):
        s = self._rev_votes.setdefault(identity, set()); s.add(voter)
        if len(s) >= t_rev:
            self.revoked.add(identity)

# ------------------------------------------------------------------ party state and chain (Construction 5.1)
@dataclass
class PartyState:
    name: str
    c: int
    R: list                                   # R[1..c], R[0] is unused
    epoch: int = 0
    records: set = field(default_factory=set)
    reported: set = field(default_factory=set)
    signer: object = None                     # hashsig.Signer (optional)

    def compute(self, F: bytes):
        """v0.3 commit rule: compute the new state but do not apply it."""
        c, blk = self.c, [F[t * ELL:(t + 1) * ELL] for t in range(self.c + 1)]
        K = xor(blk[0], self.R[1]) if c >= 1 else blk[0]
        newR = [b""] + [bytes(ELL)] * c
        for t in range(1, c):
            newR[t] = xor(blk[t], self.R[t + 1])
        if c >= 1:
            newR[c] = blk[c]
        return K, newR

    def commit(self, newR):
        self.R = newR                         # the old state is erased only after confirmation
        self.epoch += 1

    def lose(self):
        self.R = self.R[:1] + self.R[2:] + [bytes(ELL)] * min(self.c, 1)
        self.epoch += 1

    def step(self, F: bytes):
        c, blk = self.c, [F[t * ELL:(t + 1) * ELL] for t in range(self.c + 1)]
        K = xor(blk[0], self.R[1]) if c >= 1 else blk[0]
        newR = [b""] + [bytes(ELL)] * c
        for t in range(1, c):
            newR[t] = xor(blk[t], self.R[t + 1])
        if c >= 1:
            newR[c] = blk[c]
        self.R = newR                         # the old state is erased (Requirement 3.6)
        self.epoch += 1
        return K

def split_key(K, newR, epoch):
    """The third item holds the two confirmation values, one per party (Construction 5.1).
    v0.6.1: C_P = G_P xor H("confirm" | P | epoch | app | mac | new state)[:16]. Each party writes its own
    value, masked by its own pad, and compares the value of its counterpart with what it computes
    from its own key and state. Because a pad is used once, a value leaks nothing
    information-theoretically; it catches divergence immediately, in the key and in the next
    state alike (Correction 6)."""
    app, mk = K[:APP], K[APP:APP + MACK]
    pads = {"A": K[APP + MACK:APP + MACK + G], "B": K[APP + MACK + G:]}
    state = b"".join(newR[1:]) if newR else b""
    conf = {party: xor(pad, h("confirm", party, epoch, app, mk, state)[:G]) for party, pad in pads.items()}
    return app, mk, conf

# ------------------------------------------------------------------ one epoch
class Abort(Exception):
    pass

def unwritten_records(log, name, records, epoch=None):
    entries = log.entries if epoch is None else log.at(epoch)
    return [e for e in entries if e[1] == name and (e[0], e[2], e[3]) not in records]

def settle(A, B, side_A, side_B, x, log=None):
    (conf_A, nR_A, K_A), (conf_B, nR_B, K_B) = side_A, side_B
    matched = {A.name: conf_B[B.name] == conf_A[B.name], B.name: conf_A[A.name] == conf_B[A.name]}
    forged = {party.name: log is not None and bool(unwritten_records(log, party.name, party.records, x))
              for party in (A, B)}
    kept = {name: matched[name] and not forged[name] for name in matched}
    for party, new_state in ((A, nR_A), (B, nR_B)):
        if kept[party.name]:
            party.commit(new_state)
        else:
            party.lose()
    if not all(kept.values()):
        lost = " and ".join(name for name in kept if not kept[name])
        causes = [text for applies, text in (
            (not all(matched.values()), "confirmation value mismatch"),
            (any(forged.values()), "record in the name of a party that the party did not write")) if applies]
        error = Abort(f"{' and '.join(causes)} (epoch {x}): epoch lost for {lost}, counters advanced to {x}")
        error.keys = {A.name: K_A if kept[A.name] else None, B.name: K_B if kept[B.name] else None}
        raise error

def _adversary_entries(adv, n, m):
    on_paths = adv.recorded_paths | adv.modify | adv.replace_key
    on_hubs = set(adv.hubs) | set(adv.tamper)
    if any(not 0 <= i < n for i, _ in on_paths) or any(not 0 <= j < m for j, _ in on_hubs):
        raise ValueError(f"adversary entries must name one of the {n} paths or {m} hubs")

def run_epoch(A: PartyState, B: PartyState, paths, hubs, adv, log,
              initiator="A", sid=None):
    """One key exchange. Returns (K_A, K_B, F_A). Raises Abort when a check before the confirmation
    fails (nothing is written to the log, the state is unchanged) and when a confirmation value does
    not match (the epoch is lost for the party that saw the mismatch: lost-epoch step, counter advanced)."""
    _adversary_entries(adv, len(paths), len(hubs))
    if initiator in log.revoked or B.name in log.revoked:
        raise Abort(f"revoked identity: {initiator}")
    if A.epoch != B.epoch:
        raise Abort(f"epoch mismatch A={A.epoch} B={B.epoch} (fork)")
    x, width = A.epoch + 1, (A.c + 1) * ELL
    sid = h("sid", sid or secrets.token_hex(16), secrets.token_hex(16), x).hex()
    m = len(hubs)

    # 1) path shares in both directions (Construction 5.1), with the hub MAC extension (Construction 5.4)
    sA = [secrets.token_bytes(width) for _ in paths]
    sB = [secrets.token_bytes(width) for _ in paths]
    eks = [secrets.token_bytes(EK * m) for _ in paths]
    got_sA, got_sB, got_ek = [], [], []
    signed = A.signer is not None and B.signer is not None
    for i, (ch, a, b, e) in enumerate(zip(paths, sA, sB, eks)):
        for sender, receiver, payload, d in ((A, B, a + e, "AB"), (B, A, b, "BA")):
            got = ch.send(x, payload, (sender.signer, receiver.signer) if signed else None, d, sid)
            if d == "AB":
                got_sA.append(got[:width]); got_ek.append(got[width:])
            else:
                got_sB.append(got)
    ek_A = xor_all(eks, EK * m)                  # the extensions A sent
    ek_B = xor_all(got_ek, EK * m)               # the extensions B received
    kappas_A = [ek_A[j * EK:(j + 1) * EK] for j in range(m)]
    kappas = [ek_B[j * EK:(j + 1) * EK] for j in range(m)]

    # 2) hub shares, with MAC (Construction 5.4)
    u_sent, u_recv = [], []
    for j, hub in enumerate(hubs):
        u = secrets.token_bytes(width)
        tag = mac(kappas_A[j], h(j, x) + u).to_bytes(16, "big")
        ct = xor(u + tag, hub.pad_A[0])                         # v0.2: the tag is encrypted
        signed_in, signed_out = hub_messages(hub.idx, hub.used, x, sid, ct)
        vouch = None
        if signed and hub.signer is not None:
            vouch = _sign(A.signer, signed_in, f"hub {j} (epoch {x}, in)")
        out, pb, receipt = hub.relay(x, ct, adv, sid, vouch, A.signer.root if vouch is not None else None)
        if hub.signer is not None and not (hashsig.verify(hub.signer.root, signed_out + out, receipt)
                                           and (vouch is None or hashsig.verify(A.signer.root, signed_in, vouch))):
            raise Abort(f"hub {j} signature invalid (epoch {x})")
        plain = xor(out, pb)
        u_b, tag_b = plain[:width], plain[width:]
        if mac(kappas[j], h(j, x) + u_b).to_bytes(16, "big") != tag_b:
            raise Abort(f"hub {j} share could not be verified (epoch {x})")
        u_sent.append(u); u_recv.append(u_b)

    # 3) fresh material
    F_A = xor_all(sA + got_sB + u_sent, width)
    F_B = xor_all(got_sA + sB + u_recv, width)
    if x in adv.corrupt_B:
        F_B = bytes([F_B[0] ^ 1]) + F_B[1:]
    if x in getattr(adv, "corrupt_B_future", set()):   # last block only (forward state)
        pos = A.c * ELL
        F_B = F_B[:pos] + bytes([F_B[pos] ^ 1]) + F_B[pos + 1:]
    if x in getattr(adv, "corrupt_B_pad", set()):
        F_B = F_B[:APP + MACK] + bytes([F_B[APP + MACK] ^ 1]) + F_B[APP + MACK + 1:]
    (K_A, nR_A), (K_B, nR_B) = A.compute(F_A), B.compute(F_B)

    # 4) log: one confirmation value per party + session identifier; commit or lost epoch (v0.6)
    conf_A, conf_B = split_key(K_A, nR_A, x)[2], split_key(K_B, nR_B, x)[2]
    log.post(x, initiator, sid, conf_A[A.name]); log.post(x, B.name, sid, conf_B[B.name])
    A.records.add((x, sid, conf_A[A.name])) if initiator == A.name else None
    B.records.add((x, sid, conf_B[B.name]))
    settle(A, B, (conf_A, nR_A, K_A), (conf_B, nR_B, K_B), x, log)
    return K_A, K_B, F_A

def audit_hub(hub: Hub, slice_index, received_wire, p_draw: float, seed: bytes, slash=200):
    """Delivery audit (Construction 12.3): a commitment that differs from the receipt is slashed."""
    if int.from_bytes(h(seed, hub.idx, slice_index)[:4], "big") / 2**32 >= p_draw:
        return None
    if hub.commits.get(slice_index) != h(received_wire):
        hub.bond -= slash
        return "slashed"
    return "clean"

def hub_messages(hub_idx, slice_index, epoch, sid, ct_in):
    context = h("hub", hub_idx, "AB", slice_index, epoch, sid)
    return b"M3in" + context + ct_in, b"M3out" + context + h(ct_in)

def relay_verdict(hub_idx, slice_index, epoch, sid, sender_root, hub_root, ct_in, vouch, out, receipt, pledges):
    if not (isinstance(ct_in, bytes) and isinstance(out, bytes)
            and type(slice_index) is int and 0 <= slice_index < len(pledges)):
        return "no evidence"
    signed_in, signed_out = hub_messages(hub_idx, slice_index, epoch, sid, ct_in)
    if not (hashsig.verify(sender_root, signed_in, vouch) and hashsig.verify(hub_root, signed_out + out, receipt)):
        return "no evidence"
    committed = h("pad-difference", hub_idx, "AB", slice_index, xor(ct_in, out)) == pledges[slice_index]
    return "innocent" if committed else "guilty"

def check_fork(log: Log, party: str, my_records: set, upto=None):
    """The party looks for records in its own name that it did not write."""
    return [f"epoch {e[0]}: record in my name that I did not write (session {e[2]})"
            for e in unwritten_records(log, party, my_records) if upto is None or e[0] <= upto]

def read_log(party: PartyState, log: Log, parties=("A", "B")):
    while any(e[1] in parties for e in log.at(party.epoch + 1)):
        party.lose()
    fresh = [e for e in unwritten_records(log, party.name, party.records) if e not in party.reported]
    party.reported.update(fresh)
    return [f"epoch {e[0]}: record in my name that I did not write (session {e[2]})" for e in fresh]


# ------------------------------------------------------------------ threshold variant (Corollary 9.3)
def _gmul(a, b):
    r = 0
    while b:
        if b & 1: r ^= a
        a <<= 1
        if a & 0x100: a ^= 0x11B
        b >>= 1
    return r

def _ginv(a):
    r = 1
    for _ in range(254): r = _gmul(r, a)
    return r

def shamir_split(secret: bytes, t: int, n: int):
    """Per-byte t-of-n Shamir over GF(256). Share j is the point x = j+1."""
    coeffs = [secrets.token_bytes(len(secret)) for _ in range(t - 1)]
    shares = []
    for j in range(1, n + 1):
        out = bytearray(secret)
        xp = 1
        for co in coeffs:
            xp = _gmul(xp, j)
            for k in range(len(out)): out[k] ^= _gmul(co[k], xp)
        shares.append(bytes(out))
    return shares

def shamir_recover(pts: dict, t: int):
    """pts: {x: share}; recovers the value at x = 0 from any t points."""
    return ramp_recover(pts, t, 1)[0]

def share_mac_key(kappa: bytes, threshold: int, n: int):
    _ramp_parameters(n, threshold, 1)
    return shamir_split(kappa, threshold, n)

def recover_mac_key(extensions: dict, threshold: int):
    return shamir_recover(extensions, threshold)

def _channels(N, *chosen):
    if any(type(j) is not int or not 0 <= j < N for indices in chosen for j in indices):
        raise ValueError(f"channel indices must be integers from 0 to {N - 1}")

def run_epoch_threshold(A, B, N, t, drop=frozenset(), leak=frozenset()):
    """N authenticated channels; each party shares its own component t-of-N.
    drop: silenced channels, leak: channels the adversary listens to.
    Returns: (K_A, K_B, shares the adversary saw, (S_A, S_B))."""
    if A.epoch != B.epoch:
        raise Abort("epoch mismatch")
    width = (A.c + 1) * ELL
    SA, SB = secrets.token_bytes(width), secrets.token_bytes(width)
    _ramp_parameters(N, t, 1)
    _channels(N, drop, leak)
    shA, shB = shamir_split(SA, t, N), shamir_split(SB, t, N)
    recvB = {j + 1: shA[j] for j in range(N) if j not in drop}
    recvA = {j + 1: shB[j] for j in range(N) if j not in drop}
    seen = {"A": {j + 1: shA[j] for j in leak}, "B": {j + 1: shB[j] for j in leak}}
    fromB, fromA = shamir_recover(recvA, t), shamir_recover(recvB, t)
    if len(fromA) != width or len(fromB) != width:
        raise Abort("recovered material has the wrong length")
    F_A, F_B = xor(SA, fromB), xor(fromA, SB)
    (K_A, nA), (K_B, nB) = A.compute(F_A), B.compute(F_B)
    settle(A, B, (split_key(K_A, nA, A.epoch + 1)[2], nA, K_A), (split_key(K_B, nB, A.epoch + 1)[2], nB, K_B), A.epoch + 1)
    return K_A, K_B, seen, (SA, SB)


def _ramp_eval(coeffs, x):
    out = bytearray(len(coeffs[0]))
    for co in reversed(coeffs):
        for k in range(len(out)):
            out[k] = _gmul(out[k], x) ^ co[k]
    return bytes(out)

def _ramp_parameters(N, recover_from, used):
    if not 1 <= used <= recover_from <= N <= 255:
        raise ValueError("need 1 <= used <= recover_from <= N <= 255")

def ramp_split(blocks, N, recover_from):
    _ramp_parameters(N, recover_from, len(blocks))
    width = len(blocks[0])
    if not width or any(len(block) != width for block in blocks):
        raise ValueError("key blocks must be non-empty and of equal length")
    coeffs = list(blocks) + [secrets.token_bytes(width) for _ in range(recover_from - len(blocks))]
    return [_ramp_eval(coeffs, x) for x in range(1, N + 1)]

def _lagrange_rows(xs):
    rows = []
    for xi in xs:
        poly, den = [1], 1
        for xj in xs:
            if xj != xi:
                poly = [a ^ _gmul(b, xj) for a, b in zip([0] + poly, poly + [0])]
                den = _gmul(den, xi ^ xj)
        inv = _ginv(den)
        rows.append([_gmul(a, inv) for a in poly])
    return rows

def ramp_recover(points, recover_from, used):
    _ramp_parameters(255, recover_from, used)
    if any(type(x) is not int or not 1 <= x <= 255 for x in points):
        raise ValueError("evaluation points must be distinct nonzero elements of GF(2^8)")
    if len(points) < recover_from:
        raise Abort(f"insufficient shares: {len(points)} < {recover_from}")
    widths = {len(share) for share in points.values()}
    if len(widths) != 1:
        raise Abort(f"shares of different lengths: {sorted(widths)}")
    width, xs = widths.pop(), sorted(points)
    if not width:
        raise ValueError("shares must not be empty")
    base = xs[:recover_from]
    coeffs = []
    for row in zip(*_lagrange_rows(base)):
        out = bytearray(width)
        for lam, xi in zip(row, base):
            share = points[xi]
            for k in range(width):
                out[k] ^= _gmul(lam, share[k])
        coeffs.append(bytes(out))
    if any(_ramp_eval(coeffs, x) != points[x] for x in xs[recover_from:]):
        raise Abort(f"shares do not lie on one polynomial of degree below {recover_from}")
    return coeffs[:used]

def run_epoch_ramp(A, B, N, recover_from, used, drop=frozenset(), leak=frozenset(), tamper=frozenset()):
    if A.epoch != B.epoch:
        raise Abort("epoch mismatch")
    _ramp_parameters(N, recover_from, used)
    _channels(N, drop, leak, tamper)
    width = (A.c + 1) * ELL
    if width % used:
        raise ValueError(f"used must divide the {width} bytes of fresh material")
    size = width // used
    SA, SB = secrets.token_bytes(width), secrets.token_bytes(width)
    cut = lambda s: [s[k * size:(k + 1) * size] for k in range(used)]
    shA, shB = ramp_split(cut(SA), N, recover_from), ramp_split(cut(SB), N, recover_from)
    recvB = {j + 1: shA[j] for j in range(N) if j not in drop}
    recvA = {j + 1: shB[j] for j in range(N) if j not in drop}
    for j in tamper:
        if j + 1 in recvB:
            recvB[j + 1] = bytes([recvB[j + 1][0] ^ 1]) + recvB[j + 1][1:]
    seen = {"A": {j + 1: shA[j] for j in leak}, "B": {j + 1: shB[j] for j in leak}}
    fromB = b"".join(ramp_recover(recvA, recover_from, used))
    fromA = b"".join(ramp_recover(recvB, recover_from, used))
    if len(fromA) != width or len(fromB) != width:
        raise Abort("recovered material has the wrong length")
    F_A, F_B = xor(SA, fromB), xor(fromA, SB)
    (K_A, nA), (K_B, nB) = A.compute(F_A), B.compute(F_B)
    settle(A, B, (split_key(K_A, nA, A.epoch + 1)[2], nA, K_A), (split_key(K_B, nB, A.epoch + 1)[2], nB, K_B), A.epoch + 1)
    return K_A, K_B, seen, (SA, SB)

def family_of_allocation(families, loads):
    if len(families) != len(loads) or any(type(a) is not int or a < 0 for a in loads):
        raise ValueError("need one non-negative integer load per family")
    binding = [family for family, load in zip(families, loads) for _ in range(load)]
    def family_of(i, x):
        if type(i) is not int or not 0 <= i < len(binding):
            raise ValueError(f"path index {i!r} is outside the {len(binding)} allocated paths")
        return binding[i]
    return family_of
