"""Scenario tests: python3 test_scenarios.py"""
import copy, itertools, os, secrets, sys
from fractions import Fraction
from fluid_proto import *

FAMS = ["ML-KEM-768", "HQC-3", "Classic-McEliece-460896", "FrodoKEM-976-SHAKE"]
SIZES = {"FrodoKEM-976-SHAKE": (15632, 15792), "sntrup761": (1158, 1039),
         "HQC-3": (4514, 8978), "Classic-McEliece-460896": (524160, 156)}
RHEI_KILL_SETS = {"ML-KEM-768": {"generic-lattice", "module/cyclic-structure"},
                  "FrodoKEM-976-SHAKE": {"generic-lattice"},
                  "sntrup761": {"generic-lattice", "NTRU-Prime-structure"},
                  "HQC-3": {"generic-code", "quasi-cyclic-code"},
                  "Classic-McEliece-460896": {"generic-code", "Goppa-distinguisher"},
                  "isogeny": {"isogeny-structure"}}

def setup(n=3, m=2, c=2, epochs=40):
    adv, log = Adversary(), Log()
    fam = lambda i, x: FAMS[(i + x) % len(FAMS)]           # rotation (Definition 3.1)
    paths = [PathChannel(i, adv, fam) for i in range(n)]
    width = (c + 1) * ELL
    hubs = []
    for j in range(m):
        hubs.append(Hub(j, pad_A=[secrets.token_bytes(width + 16) for _ in range(epochs)],
                        pad_B=[secrets.token_bytes(width + 16) for _ in range(epochs)]))
        hubs[-1].pledge()
    A = PartyState("A", c, [b""] + [bytes(ELL)] * c)
    B = PartyState("B", c, [b""] + [bytes(ELL)] * c)
    return A, B, paths, hubs, adv, log, fam

def closed_form(Fhist, c, x):
    K = bytes(ELL)
    for r in range(0, min(c, x - 1) + 1):
        K = xor(K, Fhist[x - r][r * ELL:(r + 1) * ELL])
    return K

def t_honest():
    A, B, paths, hubs, adv, log, _ = setup()
    Fh = {}
    for _ in range(20):
        KA, KB, F = run_epoch(A, B, paths, hubs, adv, log)
        Fh[A.epoch] = F
        assert KA == KB
        assert KA == closed_form(Fh, A.c, A.epoch)       # Lemma 5.2
    assert not check_fork(log, "A", A.records, A.epoch)
    return "20 epochs: keys equal, same as the closed form, no alarm"

def t_hub_tamper():
    A, B, paths, hubs, adv, log, _ = setup()
    run_epoch(A, B, paths, hubs, adv, log)
    adv.tamper[(1, 2)] = bytes([1]) + bytes((A.c + 1) * ELL - 1)  # difference aimed at the app bit only
    try:
        run_epoch(A, B, paths, hubs, adv, log)
    except Abort as e:
        chunks = -(-(len(h(1, 2)) + (A.c + 1) * ELL) // 15)
        assert chunks == 22 and chunks / P127 + 2.0 ** -125 < 2.0 ** -122
        return f"targeted XOR difference rejected: {e}; the tag covers {chunks} chunks of 120 bits"
    raise AssertionError("tampering got through")

def t_all_paths_leak_tamper():
    """If every path leaks, the hub knows the MAC key: no integrity (stated explicitly in the document)."""
    A, B, paths, hubs, adv, log, fam = setup()
    x = 1
    adv.recorded_paths |= {(i, x) for i in range(len(paths))}
    adv.broken_families |= set(FAMS)
    adv.hubs.add((0, x))
    pad_of_A = hubs[0].pad_A[0]
    run_epoch(A, B, paths, hubs, adv, log)
    width, m = (A.c + 1) * ELL, len(hubs)
    eks = [p[width:] for (k, i, ep, p) in adv.view if k == "path" and ep == x and len(p) > width]
    kappa0 = xor_all(eks, EK * m)[:EK]         # same as A's, because every path leaked
    u_seen = next(p for (k, i, ep, p) in adv.view if k == "hub" and ep == x)
    forged = xor(u_seen, bytes([1]) + bytes(width - 1))
    assert len(eks) == len(paths)                        # the adversary has every part of the extension
    wire = next(p for (k, i, ep, p) in adv.view if k == "net" and i == 0 and ep == x)
    honest_tag = xor(wire, pad_of_A)[-16:]
    assert mac(kappa0, h(0, x) + u_seen).to_bytes(16, "big") == honest_tag
    tag = mac(kappa0, h(0, x) + forged)                  # the forged tag that B would accept
    assert tag.to_bytes(16, "big") != honest_tag
    return "limit confirmed: when every path leaks, the hub can produce a valid forged tag (Remark 7.5)"

def t_tag_confidentiality():
    """v0.2 fix: even if every path leaks and the MAC key is known, the honest
    hub's tag does not appear on the network; the adversary cannot test a candidate share with the tag."""
    A, B, paths, hubs, adv, log, fam = setup(n=2, m=1)
    x = 1
    adv.recorded_paths |= {(i, x) for i in range(2)}; adv.broken_families |= set(FAMS)
    run_epoch(A, B, paths, hubs, adv, log)
    width = (A.c + 1) * ELL
    eks = [p[width:] for (k, i, ep, p) in adv.view if k == "path" and ep == x and len(p) > width]
    kappa = xor_all(eks, EK)
    real_tag = mac(kappa, h(0, x) + hubs[0].last_u).to_bytes(16, "big")
    net = [p for (k, i, ep, p) in adv.view if k == "net" and ep == x]
    assert all(real_tag != p[-16:] for p in net)
    return "no tag on the network even though the MAC key is known; a candidate share cannot be tested"

def t_passive_theft():
    A, B, paths, hubs, adv, log, fam = setup(n=3, m=0, c=0)
    for _ in range(3):
        run_epoch(A, B, paths, hubs, adv, log)
    stolen = copy.deepcopy(A.R)                         # passive read, no trace
    x = A.epoch + 1
    adv.broken_families |= set(FAMS)
    adv.recorded_paths |= {(1, x), (2, x)}              # path 0 was not recorded
    KA, _, _ = run_epoch(A, B, paths, hubs, adv, log)
    leaked = [p for (k, i, ep, p) in adv.view if k == "path" and ep == x]
    guess = xor_all([p[:ELL] for p in leaked], ELL)
    ok1 = guess != KA
    # comparison: if path 0 had been recorded too
    A2, B2, p2, h2, adv2, log2, _ = setup(n=3, m=0, c=0)
    run_epoch(A2, B2, p2, h2, adv2, log2)
    x2 = A2.epoch + 1
    adv2.broken_families |= set(FAMS); adv2.recorded_paths |= {(i, x2) for i in range(3)}
    K2, _, _ = run_epoch(A2, B2, p2, h2, adv2, log2)
    full = xor_all([p[:ELL] for (k, i, ep, p) in adv2.view if k == "path" and ep == x2], ELL)
    assert ok1 and full == K2
    return "one unrecorded path: the guess is wrong; if all leak the guess is right (the condition is tight)"

def t_active_theft():
    A, B, paths, hubs, adv, log, _ = setup()
    for _ in range(3):
        run_epoch(A, B, paths, hubs, adv, log)
    evilA = copy.deepcopy(A); evilA.records = set()    # state + signing key stolen
    run_epoch(evilA, B, paths, hubs, adv, log, initiator="A")
    assert check_fork(log, "A", A.records, B.epoch)
    behind = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    alarms = read_log(A, log)
    assert alarms and "epoch mismatch" in behind and A.epoch == B.epoch == 4 and A.R != B.R
    lost = [_expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log)) for _ in range(A.c)]
    assert all("epoch lost for A and B" in reason for reason in lost) and A.epoch == B.epoch == 4 + A.c
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB and A.R == B.R and not read_log(A, log)
    return (f"log alarm: {alarms[0]} | before A reads the log: {behind} | A takes the lost-epoch step, "
            f"then {len(lost)} epochs are lost for both ({lost[0]}) and the next exchange agrees")

def t_revoke():
    A, B, paths, hubs, adv, log, _ = setup()
    run_epoch(A, B, paths, hubs, adv, log)
    log.vote_revoke("A", "authority1", t_rev=2)
    run_epoch(A, B, paths, hubs, adv, log)              # one vote is not enough
    log.vote_revoke("A", "authority2", t_rev=2)
    try:
        run_epoch(A, B, paths, hubs, adv, log)
    except Abort as e:
        return f"withholding takes effect once the threshold is met: {e}"
    raise AssertionError("revocation did not work")

def t_hub_audit():
    A, B, paths, hubs, adv, log, _ = setup()
    run_epoch(A, B, paths, hubs, adv, log)
    hub = hubs[0]
    sent, delivered = [p for (k, i, ep, p) in adv.view if k == "net" and i == hub.idx and ep == 1]
    assert hub.commits[0] == h(delivered) and hub.commits[0] != h(hub.last_u)
    honest = audit_hub(hub, 0, delivered, 1.0, b"seed")
    mismatch = audit_hub(hub, 0, sent, 1.0, b"seed")
    assert honest == "clean" and mismatch == "slashed" and hub.bond == 300
    A2, B2, paths2, hubs2, adv2, log2, _ = setup()
    adv2.tamper[(hubs2[0].idx, 1)] = bytes([1]) + bytes((A2.c + 1) * ELL - 1)
    caught = _expect_abort(lambda: run_epoch(A2, B2, paths2, hubs2, adv2, log2))
    forwarded = [p for (k, i, ep, p) in adv2.view if k == "net" and i == hubs2[0].idx and ep == 1][-1]
    assert audit_hub(hubs2[0], 0, forwarded, 1.0, b"seed") == "clean" and hubs2[0].bond == 500
    return ("the hub commits to the ciphertext it sends on, a value on the network and not a hash of the "
            "share; the ciphertext the receiver got is clean, and a receipt that differs from the commitment "
            "is slashed, bond 500 to 300; a hub that modifies the share before it commits passes the audit "
            f"and is caught only by the tag ({caught})")

def t_attributable_relay():
    import hashsig
    A, B, paths, hubs, adv, log, _ = setup(n=2, m=1, c=1)
    for ch in paths:
        ch.family_of = lambda i, x: "isogeny"
    hub = hubs[0]
    A.signer, B.signer, hub.signer = hashsig.Signer(5), hashsig.Signer(5), hashsig.Signer(3)

    def verdict(entry, **changed):
        k, epoch, sid, ct_in, vouch, out, receipt = entry
        given = dict(ct_in=ct_in, vouch=vouch, out=out, receipt=receipt)
        given.update(changed)
        return relay_verdict(hub.idx, k, epoch, sid, A.signer.root, hub.signer.root, pledges=hub.pledges, **given)

    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    honest = hub.relayed[-1]
    assert KA == KB and verdict(honest) == "innocent"
    flipped = bytes([honest[5][0] ^ 1]) + honest[5][1:]
    assert verdict(honest, out=flipped) == "no evidence" and verdict(honest, receipt=None) == "no evidence"
    assert verdict(honest, vouch=None) == "no evidence" and verdict(honest, out=None) == "no evidence"
    other_in = bytes([honest[3][0] ^ 1]) + honest[3][1:]
    second = A.signer.sign(hub_messages(hub.idx, honest[0], honest[1], honest[2], other_in)[0])
    assert verdict(honest, ct_in=other_in, vouch=second) == "no evidence"
    adv.tamper[(hub.idx, 2)] = bytes([1]) + bytes((A.c + 1) * ELL - 1)
    caught = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    cheat = hub.relayed[-1]
    assert "could not be verified" in caught and A.epoch == B.epoch == 1
    assert audit_hub(hub, cheat[0], cheat[5], 1.0, b"seed") == "clean" and verdict(cheat) == "guilty"
    adv.tamper.clear()
    shift = bytes([1]) + bytes(len(hub.pad_A[0]) - 1)
    false_pledge = lambda: h("pad-difference", hub.idx, "AB", hub.used, xor(xor(hub.pad_A[0], hub.pad_B[0]), shift))
    hub.pledges[hub.used] = false_pledge()
    adv.tamper[(hub.idx, 2)] = shift[:(A.c + 1) * ELL]
    planned = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    assert "could not be verified" in planned and verdict(hub.relayed[-1]) == "innocent"
    adv.tamper.clear()
    hub.pledges[hub.used] = false_pledge()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB and verdict(hub.relayed[-1]) == "guilty"
    RA, RB, spent = list(A.R), list(B.R), ""
    try:
        while True:
            at = A.epoch
            KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
            assert KA == KB and verdict(hub.relayed[-1]) == "innocent"
            RA, RB = list(A.R), list(B.R)
    except Abort as e:
        spent = str(e)
    assert "exhausted" in spent and f"hub {hub.idx}" in spent
    assert A.R == RA and B.R == RB and A.epoch == B.epoch == at
    return (f"signed relay with a commitment to the pad difference: honest hub innocent; an out modified in "
            f"transit, a missing signature of the hub or of the sender, and a second in signed by the "
            f"sender give no evidence; a hub that modifies the share: {caught}, its audit digest is clean "
            f"and the evidence says guilty; a hub that committed to a false difference: the relay that "
            f"matches the commitment fails the tag and is found innocent, the faithful relay is found "
            f"guilty; after {len(hub.relayed)} relays the hub signer is spent: {spent}, state and counters "
            f"unchanged")

def t_relay_across_attempts():
    import hashsig
    A, B, paths, hubs, adv, log, _ = setup(n=2, m=2, c=1)
    for ch in paths:
        ch.family_of = lambda i, x: "isogeny"
    A.signer, B.signer = hashsig.Signer(5), hashsig.Signer(5)
    for hub in hubs:
        hub.signer = hashsig.Signer(3)
    first, second = hubs
    adv.tamper[(second.idx, 1)] = bytes([1]) + bytes((A.c + 1) * ELL - 1)
    aborted = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    adv.tamper.clear()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert "could not be verified" in aborted and KA == KB and A.epoch == B.epoch == 1 and first.used == 2
    attempts = first.relayed
    assert [entry[:2] for entry in attempts] == [(0, 1), (1, 1)]
    verdicts = [relay_verdict(first.idx, k, epoch, sid, A.signer.root, first.signer.root, ct_in, vouch, out,
                              receipt, first.pledges)
                for k, epoch, sid, ct_in, vouch, out, receipt in attempts]
    audits = [audit_hub(first, k, out, 1.0, b"seed") for k, _, _, _, _, out, _ in attempts]
    assert verdicts == ["innocent", "innocent"] and audits == ["clean", "clean"] and first.bond == 500
    k, epoch, sid, ct_in, vouch, out, receipt = attempts[0]
    assert relay_verdict(first.idx, 1, epoch, sid, A.signer.root, first.signer.root, ct_in, vouch, out, receipt,
                         first.pledges) == "no evidence"
    assert relay_verdict(first.idx, len(first.pledges), epoch, sid, A.signer.root, first.signer.root, ct_in,
                         vouch, out, receipt, first.pledges) == "no evidence"
    before, slices = first.used, len(first.pad_A)
    refused = _expect_abort(lambda: first.relay(2, bytes(len(first.pad_A[0])), adv, "sid", b"", A.signer.root))
    assert "refuses" in refused and first.used == before + 1 and len(first.pad_A) == slices - 1
    return (f"an epoch attempted twice ({aborted}): the honest hub used two pad slices, is innocent for both "
            f"relays against the commitment of the slice that its signature names, and both audit digests are "
            f"clean; evidence of one slice presented for another, or for a slice without a commitment, is no "
            f"evidence; a message that the hub refuses uses up its slice ({refused})")

def t_session_identifier():
    A, B, paths, hubs, adv, log, _ = setup()
    twins = []
    for _ in range(2):
        twin_log = Log()
        run_epoch(copy.deepcopy(A), copy.deepcopy(B), copy.deepcopy(paths), copy.deepcopy(hubs), adv, twin_log,
                  sid="nonce of A")
        twins.append(twin_log.at(1)[0][2])
    assert twins[0] != twins[1] and "nonce of A" not in twins
    run_epoch(A, B, paths, hubs, adv, log, sid="nonce of A")
    (own,) = A.records
    assert own[:2] == (1, log.at(1)[0][2]) and own != next(iter(B.records)) and own[1] not in twins
    evilA = copy.deepcopy(A); evilA.records = set()
    run_epoch(evilA, B, paths, hubs, adv, log, initiator="A", sid="nonce of A")
    alarms = check_fork(log, "A", A.records, B.epoch)
    assert alarms and read_log(A, log) and A.epoch == B.epoch == 2
    return (f"two exchanges from copies of one state, with the same nonce of the initiator and the same "
            f"epoch, get different session identifiers, because the responder draws a nonce of its own; an "
            f"impersonator that repeats the nonce of an old session is reported: {alarms[0]}")

def t_foreign_record():
    A, B, paths, hubs, adv, log, _ = setup()
    run_epoch(A, B, paths, hubs, adv, log)
    old_session = log.at(1)[0][2]
    log.post(1, "A", old_session, bytes(G))
    log.post(5, "A", "a later session of the adversary", bytes(G))
    early = read_log(A, log)
    assert len(early) == 2 and not read_log(A, log) and not read_log(B, log) and A.epoch == B.epoch == 1
    log.post(2, "A", old_session, bytes(G))
    reused = read_log(A, log)
    assert len(reused) == 1 and not read_log(B, log) and A.epoch == B.epoch == 2
    assert len(check_fork(log, "A", A.records, 2)) == 2 and len(check_fork(log, "A", A.records)) == 3
    assert not check_fork(log, "B", B.records)
    log.post(3, "Z", "a session of others", b"")
    assert not read_log(A, log) and not read_log(B, log) and A.epoch == B.epoch == 2
    log.post(3, "A", "a session of the adversary", bytes(G))
    try:
        run_epoch(A, B, paths, hubs, adv, log)
        raise AssertionError("expected a lost epoch")
    except Abort as error:
        beside, keys = str(error), error.keys
    assert "epoch lost for A," in beside and "did not write" in beside and "mismatch" not in beside
    assert keys["A"] is None and isinstance(keys["B"], bytes) and A.epoch == B.epoch == 3
    log.post(4, "A", "one more session of the adversary", bytes(G))
    both = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    assert "epoch lost for A and B" in both and "mismatch" in both and "did not write" in both
    return (f"a record in the name of A is reported once, whatever its epoch: one for a committed epoch "
            f"with another value and one for a later epoch ({early[0]}; {early[1]}), and no epoch is lost "
            f"for them; a record that repeats a session identifier of A in the next epoch raises the alarm "
            f"and the epoch is lost for both; a record in the name of a third party makes no epoch lost; "
            f"with a record in its name that it did not write already in the log, A does not commit an "
            f"exchange whose comparison succeeds, while B commits ({beside}); when the values differ as "
            f"well, the report names both causes")

def t_window_recovery():
    """c=2: after a compromise, secrecy returns from the first epoch that does not leak."""
    A, B, paths, hubs, adv, log, fam = setup(n=2, m=0, c=2)
    for _ in range(3):
        run_epoch(A, B, paths, hubs, adv, log)
    stolen = copy.deepcopy(A.R)
    adv.broken_families |= set(FAMS)
    x1 = A.epoch + 1
    adv.recorded_paths |= {(0, x1), (1, x1)}            # x1 is a full leak
    K1, _, F1 = run_epoch(A, B, paths, hubs, adv, log)
    leakF1 = xor_all([p[:3 * ELL] for (k, i, ep, p) in adv.view if k == "path" and ep == x1], 3 * ELL)
    guess1 = xor(leakF1[:ELL], stolen[1])
    x2 = A.epoch + 1                                    # x2: path 1 was not recorded
    adv.recorded_paths |= {(0, x2)}
    K2, _, _ = run_epoch(A, B, paths, hubs, adv, log)
    leakF2 = xor_all([p[:3 * ELL] for (k, i, ep, p) in adv.view if k == "path" and ep == x2], 3 * ELL)
    R1_after_x1 = xor(leakF1[ELL:2 * ELL], stolen[2])
    guess2 = xor(leakF2[:ELL], R1_after_x1)
    assert guess1 == K1 and guess2 != K2
    return "key is open in the full-leak epoch; with one missing share the next epoch is closed"

def t_signed_paths():
    import hashsig
    A, B, paths, hubs, adv, log, _ = setup()
    A.signer, B.signer = hashsig.Signer(7), hashsig.Signer(7)
    for _ in range(5):
        KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
        assert KA == KB
    adv.modify.add((1, A.epoch + 1))
    try:
        run_epoch(A, B, paths, hubs, adv, log)
        raise AssertionError("modification got through")
    except Abort as e:
        msg = str(e)
    assert A.epoch == B.epoch == 5
    adv.modify.clear()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB
    return f"Lamport+Merkle signed paths: {msg}; state preserved, next epoch succeeds"

def t_malformed_signatures():
    import hashsig
    signer = hashsig.Signer(3)
    genuine = signer.sign(b"genuine")
    index, lamport, public_key, path = genuine
    one_row = [[public_key[0][0]], [public_key[1][0]]]
    forgeries = {
        "empty Lamport signature": (b"forged", (index, [], public_key, path)),
        "truncated Lamport signature": (b"forged", (index, lamport[:255], public_key, path)),
        "one-element public key": (b"forged", (index, [], one_row, path)),
        "index outside the tree": (b"genuine", (index + 2 ** len(path), lamport, public_key, path)),
        "short secret value": (b"genuine", (index, [s[:16] for s in lamport], public_key, path)),
        "missing fields": (b"genuine", (index, lamport, public_key)),
    }
    assert hashsig.verify(signer.root, b"genuine", genuine)
    accepted = [name for name, (message, signature) in forgeries.items()
                if hashsig.verify(signer.root, message, signature)]
    assert not accepted, accepted
    return f"{len(forgeries)} malformed signatures rejected (empty, truncated, wrong shape, index out of range)"

def t_commit_rule():
    A, B, paths, hubs, adv, log, _ = setup()
    Fh = {}
    for x in (1, 2):
        Fh[x] = run_epoch(A, B, paths, hubs, adv, log)[2]
    RA, RB = list(A.R), list(B.R)
    adv.corrupt_B.add(3)
    msg = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    assert "epoch lost for A and B" in msg and A.epoch == B.epoch == 3
    assert A.R == RA[:1] + RA[2:] + [bytes(ELL)] and B.R == RB[:1] + RB[2:] + [bytes(ELL)] and A.R == B.R
    assert not check_fork(log, "A", A.records, A.epoch) and len(log.at(3)) == 2
    Fh[3] = bytes((A.c + 1) * ELL)
    for x in (4, 5, 6):
        KA, KB, Fh[x] = run_epoch(A, B, paths, hubs, adv, log)
        assert KA == KB == closed_form(Fh, A.c, x)
    return (f"{msg}; both parties took the lost-epoch step, the states stay equal, and the next three keys "
            f"are equal and match the closed form with zero material for the lost epoch")

def t_lost_epochs():
    A, B, paths, hubs, adv, log, _ = setup()
    for _ in range(3):
        run_epoch(A, B, paths, hubs, adv, log)
    adv.corrupt_B |= {4, 5, 6}
    lost, empty = [], [b""] + [bytes(ELL)] * A.c
    for count in range(1, A.c + 2):
        lost.append(_expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log)))
        assert "epoch lost for A and B" in lost[-1] and A.R == B.R and (A.R == empty) == (count >= A.c)
    assert A.epoch == B.epoch == 6
    KA, KB, F = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB == F[:ELL]
    return (f"c={A.c}: the state is empty on both sides after {A.c} lost epochs in a row and not before; "
            f"after {len(lost)} the next key is the first block of the fresh material alone")

def t_one_sided_commit():
    A, B, paths, hubs, adv, log, _ = setup()
    run_epoch(A, B, paths, hubs, adv, log)
    RA = list(A.R)
    adv.corrupt_B_pad = {2}
    try:
        run_epoch(A, B, paths, hubs, adv, log)
        raise AssertionError("expected a lost epoch")
    except Abort as error:
        one, keys = str(error), error.keys
    assert "epoch lost for B," in one and A.epoch == B.epoch == 2
    assert keys["B"] is None and isinstance(keys["A"], bytes) and len(keys["A"]) == ELL
    assert B.R == RA[:1] + RA[2:] + [bytes(ELL)] and A.R != B.R
    both = [_expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log)) for _ in range(A.c)]
    assert all("epoch lost for A and B" in reason for reason in both)
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB and A.R == B.R and A.epoch == B.epoch == 3 + A.c
    return (f"B's material differs in one bit of A's pad: {one}, while A commits the epoch and gets its key; the next "
            f"{len(both)} epochs are lost for both and then the keys are equal again (c={A.c})")

def _pair(c=1):
    return (PartyState("A", c, [b""] + [bytes(ELL)] * c),
            PartyState("B", c, [b""] + [bytes(ELL)] * c))

def t_threshold_drop():
    A, B = _pair()
    N, t = 5, 3
    for drop in [set(), {0}, {1, 4}]:
        KA, KB, _, _ = run_epoch_threshold(A, B, N, t, drop=drop)
        assert KA == KB
    try:
        run_epoch_threshold(A, B, N, t, drop={0, 1, 2})
        raise AssertionError("continued despite too many losses")
    except Abort:
        pass
    return "5 channels, threshold 3: 2 losses tolerated, abort at 3 losses (Theorem 9.1 bound)"

def t_threshold_secrecy():
    from fluid_proto import _gmul
    # t = 2: a single share v = s xor a*x; for every v the map from a to s is one-to-one, so s is uniform
    ok = all(len({v ^ _gmul(a, x) for a in range(256)}) == 256
             for x in range(1, 6) for v in (0, 7, 255))
    A, B = _pair()
    _, _, seen, (SA, SB) = run_epoch_threshold(A, B, 5, 3, leak={0, 2, 4})
    rec = shamir_recover(seen["A"], 3)
    assert ok and rec == SA
    return "t-1 shares: every secret value is equally likely; t shares: the adversary fully recovers the component (bound is tight)"

def t_future_block():
    """Correction 6: the corruption hits only a forward block (not this epoch's key but
    the next state). The v0.3 confirmation would see it c epochs later; v0.4 sees it at once."""
    A, B, paths, hubs, adv, log, _ = setup(c=2)
    run_epoch(A, B, paths, hubs, adv, log)
    adv.corrupt_B_future = {2}
    msg = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    assert "epoch lost for A and B" in msg and A.epoch == B.epoch == 2 and A.R == B.R
    adv.corrupt_B_future = set()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB
    return f"{msg}; states stayed equal, next epoch succeeds"

def t_real_mlkem():
    """Every path is real ML-KEM: the keys agree; a recording plus an unbroken family
    gives the adversary only ciphertext; a bit change on the wire is caught."""
    import fluid_proto as fp
    before = fp.KEM_STATS["real"]
    A, B, paths, hubs, adv, log, _ = setup(n=3, m=1)
    sets = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    for ch in paths:
        ch.family_of = lambda i, x: sets[(i + x) % 3]            # real rotation
    adv.recorded_paths |= {(i, x) for i in range(3) for x in range(1, 7)}
    for _ in range(5):
        KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
        assert KA == KB
    leaked_plain = [v for v in adv.view if v[0] == "path"]
    wires = [v for v in adv.view if v[0] == "wire"]
    assert not leaked_plain and len(wires) == 5 * 3 * 2
    adv.modify.add((0, A.epoch + 1))
    try:
        run_epoch(A, B, paths, hubs, adv, log); raise AssertionError("corruption got through")
    except Abort as e:
        msg = str(e)
    assert A.epoch == B.epoch == 5
    n = fp.KEM_STATS["real"] - before
    return (f"{n} real ML-KEM encapsulations (512/768/1024 rotation); keys equal; "
            f"recorded but unbroken: the adversary has only {len(wires)} ciphertexts; "
            f"bit on the wire: {msg}")

def t_real_liboqs():
    import fluid_proto as fp
    import hashsig
    before = dict(fp.KEM_STATS)
    A, B, paths, hubs, adv, log, _ = setup(n=len(LIBOQS_FAMILIES), m=1)
    A.signer, B.signer = hashsig.Signer(5), hashsig.Signer(5)
    for ch in paths:
        ch.family_of = lambda i, x: LIBOQS_FAMILIES[i]
    adv.recorded_paths |= {(i, x) for i in range(len(paths)) for x in range(1, 4)}
    for _ in range(2):
        KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
        assert KA == KB
    real = fp.KEM_STATS["real"] - before["real"]
    ideal = fp.KEM_STATS["ideal"] - before["ideal"]
    assert not [v for v in adv.view if v[0] == "path"]
    adv.modify.add((len(paths) - 1, A.epoch + 1))
    try:
        run_epoch(A, B, paths, hubs, adv, log); raise AssertionError("corruption got through")
    except Abort as e:
        msg = str(e)
    assert A.epoch == B.epoch == 2
    sends = 2 * 2 * len(paths)
    if fp.IDEAL_ONLY:
        assert real == 0 and ideal == sends
        return (f"FLUID_IDEAL=1: the {len(paths)} liboqs families ran as ideal channels "
                f"({ideal} sends); keys equal; bit flip: {msg}")
    assert real == sends and ideal == 0
    width = (A.c + 1) * ELL
    wires = [(i, w) for (k, i, ep, w) in adv.view if k == "wire" and ep <= 2]
    assert len(wires) == sends
    ct = {f: min(len(w) for i, w in wires if LIBOQS_FAMILIES[i] == f) - width for f in LIBOQS_FAMILIES}
    pk = {f: len(fp.real_kem(f).keygen()[0]) for f in LIBOQS_FAMILIES}
    assert all((pk[f], ct[f]) == SIZES[f] for f in LIBOQS_FAMILIES)
    sizes = ", ".join(f"{f} pk {pk[f]} ct {ct[f]}" for f in LIBOQS_FAMILIES)
    return (f"{real} real liboqs encapsulations (liboqs {fp.oqs_components.LIBOQS_VERSION}); keys equal; "
            f"recorded but unbroken: only ciphertexts; bytes: {sizes}; bit on the wire: {msg}")

def _expect_abort(action):
    try:
        action()
    except Abort as e:
        return str(e)
    raise AssertionError("expected an abort")

def t_ramp_drop():
    N, recover_from, used = 7, 5, 3
    blocks = [secrets.token_bytes(ELL) for _ in range(used)]
    shares = ramp_split(blocks, N, recover_from)
    delta, tried = N - recover_from, 0
    for k in range(delta + 1):
        for drop in itertools.combinations(range(N), k):
            got = ramp_recover({j + 1: shares[j] for j in range(N) if j not in drop}, recover_from, used)
            assert got == blocks
            tried += 1
    short = _expect_abort(lambda: ramp_recover({j + 1: shares[j] for j in range(recover_from - 1)},
                                               recover_from, used))
    uneven = _expect_abort(lambda: ramp_recover({1: shares[0], 2: shares[1][:-1], 3: shares[2],
                                                 4: shares[3], 5: shares[4]}, recover_from, used))
    try:
        ramp_recover({0: shares[0], 2: shares[1], 3: shares[2], 4: shares[3], 5: shares[4]}, recover_from, used)
        raise AssertionError("zero evaluation point accepted")
    except ValueError:
        pass
    A, B = _pair(c=2)
    for drop in [set(), {0, 6}, {2, 3}]:
        KA, KB, _, _ = run_epoch_ramp(A, B, N, recover_from, used, drop=drop)
        assert KA == KB
    lost = _expect_abort(lambda: run_epoch_ramp(A, B, N, recover_from, used, drop={0, 1, 2}))
    assert A.epoch == B.epoch == 3 and A.R == B.R
    return (f"N={N}, recover from {recover_from}, {used} key blocks: all {tried} drop sets of at most "
            f"{delta} recovered, keys equal with {delta} dropped; {delta + 1} dropped in an epoch: "
            f"{lost}, state kept; {recover_from - 1} shares: {short}; {uneven}; zero point rejected")

def t_ramp_tamper():
    A, B = _pair(c=2)
    N, recover_from, used = 7, 5, 3
    run_epoch_ramp(A, B, N, recover_from, used)
    RA, RB = list(A.R), list(B.R)
    extra = _expect_abort(lambda: run_epoch_ramp(A, B, N, recover_from, used, drop={0}, tamper={3}))
    assert A.R == RA and B.R == RB and A.epoch == B.epoch == 1
    exact = _expect_abort(lambda: run_epoch_ramp(A, B, N, recover_from, used, drop={0, 1}, tamper={3}))
    shifted = lambda R: R[:1] + R[2:] + [bytes(ELL)]
    assert "epoch lost for A and B" in exact and A.R == shifted(RA) and B.R == shifted(RB)
    assert A.epoch == B.epoch == 2
    KA, KB, _, _ = run_epoch_ramp(A, B, N, recover_from, used)
    assert KA == KB
    return (f"one extra share: {extra}, state preserved; no extra share: {exact}; next epoch succeeds")

def t_ramp_chain():
    A, B = _pair(c=2)
    N, recover_from, used = 7, 5, 3
    Fh = {}
    for x in range(1, 9):
        drop, leak = {x % N, (x + 3) % N}, {(x + 1) % N, (x + 5) % N}
        KA, KB, seen, (SA, SB) = run_epoch_ramp(A, B, N, recover_from, used, drop=drop, leak=leak)
        assert KA == KB
        Fh[A.epoch] = xor(SA, SB)
        assert KA == closed_form(Fh, A.c, A.epoch)
        assert len(seen["A"]) == len(seen["B"]) == recover_from - used
    share = len(next(iter(seen["A"].values())))
    assert share == ELL and (A.c + 1) + (N - recover_from) + (recover_from - used) == N
    secret, room = (A.c + 1) * (APP + MACK), share * used
    assert Fraction(secret, room) == Fraction(ELL - 2 * G, ELL) == Fraction(2, 3)
    return (f"8 epochs, c={A.c}, {N} channels, {N - recover_from} dropped and {recover_from - used} "
            f"leaking per epoch: keys equal and equal to the closed form; shares of {share} bytes "
            f"against {(A.c + 1) * ELL} in the threshold variant; (c+1)+delta+lambda = N; the secret "
            f"part is {Fraction(secret, room)} of the rate bound for one sender and "
            f"{Fraction(secret, 2 * room)} for the two senders of this run (Remark 9.5)")

def t_shared_mac_key():
    n, threshold, hub, x = 5, 3, 0, 1
    width = 3 * ELL
    kappa, u = secrets.token_bytes(EK), secrets.token_bytes(width)
    extensions = share_mac_key(kappa, threshold, n)
    tag = mac(kappa, h(hub, x) + u)
    delivered = {i + 1: extensions[i] for i in range(n) if i not in {1, 3}}
    key_at_B = recover_mac_key(delivered, threshold)
    assert len(delivered) == threshold and key_at_B == kappa and mac(key_at_B, h(hub, x) + u) == tag
    assert mac(key_at_B, h(hub, x) + xor(u, bytes([1]) + bytes(width - 1))) != tag
    triples = list(itertools.combinations(range(n), threshold))
    assert all(recover_mac_key({i + 1: extensions[i] for i in kept}, threshold) == kappa for kept in triples)
    too_few = _expect_abort(lambda: recover_mac_key({1: extensions[0], 5: extensions[4]}, threshold))
    changed = bytes([extensions[0][0] ^ 1]) + extensions[0][1:]
    wrong_key = recover_mac_key({1: changed, 3: extensions[2], 5: extensions[4]}, threshold)
    assert wrong_key != kappa and mac(wrong_key, h(hub, x) + u) != tag
    noticed = _expect_abort(lambda: recover_mac_key({1: changed, 2: extensions[1], 3: extensions[2],
                                                     5: extensions[4]}, threshold))
    refused = _expect_value_error(lambda: share_mac_key(kappa, n + 1, n))
    return (f"MAC key of a hub shared {threshold}-of-{n} over the paths: with two paths lost B recovers "
            f"the key and the tag verifies; a modified hub share is rejected; all {len(triples)} sets of "
            f"{threshold} extensions give the key; two extensions: {too_few}; a modified extension gives a "
            f"wrong key and the tag fails, and with a fourth extension it is noticed ({noticed}); "
            f"t_kappa above n: {refused}")

def t_allocation():
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), os.pardir, os.pardir, "scythe"))
    import scythe
    names = list(RHEI_KILL_SETS)
    kills = [RHEI_KILL_SETS[f] for f in names]
    n, silenced, depth = 6, 1, 1
    loads = scythe.best_allocation(n, kills, depth)
    family_of = family_of_allocation(names, loads)
    assert [sum(family_of(i, 1) == f for i in range(n)) for f in names] == list(loads)
    A, B, paths, hubs, adv, log, _ = setup(n=n, m=0, c=1)
    for ch in paths:
        ch.family_of = family_of
    leaks = {}
    for event in scythe.events(kills):
        x = A.epoch + 1
        adv.recorded_paths |= {(i, x) for i in range(n)}
        adv.broken_families = {names[f] for f in scythe.hit(kills, [event])}
        KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
        assert KA == KB
        leaks[event] = {v[1] for v in adv.view if v[0] == "path" and v[2] == x}
    worst = max(leaks, key=lambda event: len(leaks[event]))
    lam = len(leaks[worst])
    flat = scythe.coverage([1] * len(names), kills, depth)
    assert lam == scythe.coverage(loads, kills, depth) < flat
    recover_from, used = n - silenced, n - silenced - lam
    C, D = _pair(c=used - 1)
    quiet = next(i for i in range(n) if i not in leaks[worst])
    KC, KD, seen, _ = run_epoch_ramp(C, D, n, recover_from, used, drop={quiet}, leak=leaks[worst])
    assert KC == KD and len(seen["A"]) == lam == recover_from - used
    binding = ", ".join(f"{f} {a}" for f, a in zip(names, loads) if a)
    return (f"best_allocation({n} paths, depth {depth}) binds {binding}; worst single discovery "
            f"({worst}) reads {lam} paths (= coverage), one path per family would give {flat}; "
            f"ramp chain with recover_from {recover_from} and {used} key blocks agrees with "
            f"{lam} paths leaking and one silenced")

def t_hash_encoding():
    import hashsig
    made, other = h("path", 1, 23, "AB", "s"), h("path", 12, 3, "AB", "s")
    assert made != other
    assert h(b"ab", b"c") != h(b"a", b"bc") and len({h(1), h("1"), h(b"1")}) == 3
    signer = hashsig.Signer(1)
    signature = signer.sign(b"M2" + made + b"wire")
    assert hashsig.verify(signer.root, b"M2" + made + b"wire", signature)
    assert not hashsig.verify(signer.root, b"M2" + other + b"wire", signature)
    return ("the contexts of (epoch 1, path 23) and (epoch 12, path 3) differ; a path signature made for "
            "the first is not accepted for the second; every part is typed and length-prefixed (Correction 16)")

def t_key_replacement():
    import fluid_proto as fp
    import hashsig

    def fresh(m):
        A, B, paths, hubs, adv, log, _ = setup(n=2, m=m)
        for ch in paths:
            ch.family_of = lambda i, x: "ML-KEM-768"
        return A, B, paths, hubs, adv, log

    A, B, paths, hubs, adv, log = fresh(1)
    A.signer, B.signer = hashsig.Signer(4), hashsig.Signer(4)
    run_epoch(A, B, paths, hubs, adv, log)
    RA, RB, before = list(A.R), list(B.R), fp.KEM_STATS["real"]
    adv.recorded_paths |= {(i, 2) for i in range(len(paths))}
    adv.replace_key.add((0, 2))
    signed = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    assert "signature invalid" in signed and fp.KEM_STATS["real"] == before
    assert not [v for v in adv.view if v[0] in ("wire", "path") and v[2] == 2]
    assert A.R == RA and B.R == RB and A.epoch == B.epoch == 1
    adv.replace_key.clear()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB

    A, B, paths, hubs, adv, log = fresh(1)
    adv.replace_key.add((0, 1))
    payload = secrets.token_bytes(48)
    got = paths[0].send(1, payload)
    assert ("path", 0, 1, payload) in adv.view and got != payload
    by_mac = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    assert "could not be verified" in by_mac and A.epoch == B.epoch == 0
    A, B, paths, hubs, adv, log = fresh(0)
    adv.replace_key.add((0, 1))
    by_confirmation = _expect_abort(lambda: run_epoch(A, B, paths, hubs, adv, log))
    assert "epoch lost for A and B" in by_confirmation and A.epoch == B.epoch == 1
    assert len([v for v in adv.view if v[0] == "path"]) == 2
    return (f"signed paths: the replaced ephemeral key is refused before anything is encapsulated ({signed}), "
            f"state preserved, next epoch succeeds; without signatures the adversary reads the payload and "
            f"the epoch aborts ({by_mac}, one hub) or is lost ({by_confirmation}, no hub)")

def t_signer_exhaustion():
    import hashsig
    lasted, refused = {}, {}
    for family in ("ML-KEM-512", "isogeny"):
        A, B, paths, hubs, adv, log, _ = setup(n=1, m=0, c=1)
        paths[0].family_of = lambda i, x, family=family: family
        A.signer, B.signer = hashsig.Signer(2), hashsig.Signer(2)
        try:
            while True:
                RA, RB, at = list(A.R), list(B.R), A.epoch
                KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
                assert KA == KB
        except Abort as e:
            refused[family] = str(e)
        assert "exhausted" in refused[family]
        assert A.R == RA and B.R == RB and A.epoch == B.epoch == at
        lasted[family] = at
    assert lasted == {"ML-KEM-512": 2, "isogeny": 4}
    return (f"4 one-time keys per party, one path: a real path lasts {lasted['ML-KEM-512']} epochs (two "
            f"signatures per party and epoch), an ideal path {lasted['isogeny']} (one); then "
            f"{refused['ML-KEM-512']}; state and epoch counters unchanged")

def _expect_value_error(action):
    try:
        action()
    except ValueError as e:
        return str(e)
    raise AssertionError("expected a ValueError")

def t_rejected_inputs():
    import fluid_proto as fp
    A, B = _pair()
    N, recover_from, used, typo = 5, 3, 2, "ML-KEM-786"

    def stray_entries():
        A2, B2, paths, hubs, adv, log, _ = setup(n=2, m=1)
        adv.replace_key.add((7, 1))
        adv.tamper[(9, 1)] = bytes(1)
        run_epoch(A2, B2, paths, hubs, adv, log)

    refused = {
        "ramp epoch with used = 0": lambda: run_epoch_ramp(A, B, N, recover_from, 0),
        "tamper index outside the channels": lambda: run_epoch_ramp(A, B, N, recover_from, used, tamper={N}),
        "negative drop index": lambda: run_epoch_ramp(A, B, N, recover_from, used, drop={-1}),
        "leak index outside the channels": lambda: run_epoch_threshold(A, B, N, recover_from, leak={N}),
        "empty key block": lambda: ramp_split([b""], N, recover_from),
        "empty shares": lambda: ramp_recover({1: b"", 2: b"", 3: b""}, recover_from, 1),
        "negative path index of an allocation": lambda: family_of_allocation(["a", "b"], [1, 1])(-1, 1),
        "misspelled family name": lambda: real_kem(typo),
        "path bound to a misspelled family": lambda: PathChannel(0, Adversary(), lambda i, x: typo).send(1, b"share"),
        "threshold above the number of channels": lambda: run_epoch_threshold(A, B, N, N + 1),
        "family that is not a name": lambda: real_kem(["ML-KEM-768"]),
        "adversary entry for a path and a hub that do not exist": stray_entries,
    }
    reasons = [_expect_value_error(action) for action in refused.values()]
    assert real_kem("isogeny") is None and A.epoch == B.epoch == 0
    whole = fp.shamir_split
    fp.shamir_split = lambda secret, t, n: whole(secret[:-1], t, n)
    try:
        short = _expect_abort(lambda: run_epoch_threshold(A, B, N, recover_from))
    finally:
        fp.shamir_split = whole
    assert "wrong length" in short and A.epoch == B.epoch == 0
    blocks = [secrets.token_bytes(ELL)]
    shares = ramp_split(blocks, N, recover_from)
    assert ramp_recover({1: shares[0], 2: shares[1]}, recover_from - 1, 1) != blocks
    return (f"{len(reasons)} invalid inputs raise ValueError ({', '.join(refused)}); a threshold sharing of "
            f"the wrong length aborts ({short}); the isogeny slot is the one listed ideal family; a receiver "
            f"that recovers from 2 shares with recover_from 2 when the sender used 3 gets a wrong value with "
            f"no error, so both parties must use the same public parameters")

if __name__ == "__main__":
    for t in [t_honest, t_hub_tamper, t_all_paths_leak_tamper, t_tag_confidentiality, t_passive_theft,
              t_active_theft, t_revoke, t_hub_audit, t_attributable_relay, t_relay_across_attempts,
              t_session_identifier, t_foreign_record, t_window_recovery,
              t_signed_paths, t_malformed_signatures, t_commit_rule, t_lost_epochs, t_one_sided_commit,
              t_threshold_drop,
              t_threshold_secrecy,
              t_future_block, t_real_mlkem, t_real_liboqs, t_ramp_drop, t_ramp_tamper,
              t_ramp_chain, t_shared_mac_key, t_allocation, t_hash_encoding,
              t_key_replacement, t_signer_exhaustion, t_rejected_inputs]:
        print(f"[PASS] {t.__name__}: {t()}")
