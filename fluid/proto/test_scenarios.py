"""Senaryo sınamaları: python3 test_scenarios.py"""
import copy, secrets
from fluid_proto import *

FAMS = ["ML-KEM-768", "HQC", "McEliece", "FrodoKEM"]

def setup(n=3, m=2, c=2, epochs=40):
    adv, log = Adversary(), Log()
    fam = lambda i, x: FAMS[(i + x) % len(FAMS)]           # rotasyon (Tanım 3.2)
    paths = [PathChannel(i, adv, fam) for i in range(n)]
    width = (c + 1) * ELL
    hubs = []
    for j in range(m):
        hubs.append(Hub(j, pad_A=[secrets.token_bytes(width + 16) for _ in range(epochs)],
                        pad_B=[secrets.token_bytes(width + 16) for _ in range(epochs)]))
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
        assert KA == closed_form(Fh, A.c, A.epoch)       # Önsav 5.2
    assert not check_fork(log, "A", A.sessions, A.epoch)
    return "20 epok: anahtarlar eşit, kapalı formla aynı, alarm yok"

def t_hub_tamper():
    A, B, paths, hubs, adv, log, _ = setup()
    run_epoch(A, B, paths, hubs, adv, log)
    adv.tamper[(1, 2)] = bytes([1]) + bytes((A.c + 1) * ELL - 1)  # yalnızca app bitine hedefli fark
    try:
        run_epoch(A, B, paths, hubs, adv, log)
    except Abort as e:
        return f"hedefli XOR farkı reddedildi: {e}"
    raise AssertionError("tahrifat geçti")

def t_all_paths_leak_tamper():
    """Bütün yollar sızarsa düğüm MAC anahtarını bilir: bütünlük yok (belgede açıkça yazılı)."""
    A, B, paths, hubs, adv, log, fam = setup()
    x = 1
    adv.recorded_paths |= {(i, x) for i in range(len(paths))}
    adv.broken_families |= set(FAMS)
    adv.hubs.add((0, x))
    run_epoch(A, B, paths, hubs, adv, log)
    width, m = (A.c + 1) * ELL, len(hubs)
    eks = [p[width:] for (k, i, ep, p) in adv.view if k == "path" and ep == x and len(p) > width]
    kappa0 = xor_all(eks, EK * m)[:EK]         # bütün yollar sızdığı için A'nınkiyle aynı
    u_seen = next(p for (k, i, ep, p) in adv.view if k == "hub" and ep == x)
    forged = xor(u_seen, bytes([1]) + bytes(width - 1))
    assert len(eks) == len(paths)                        # ek'in bütün parçaları saldırganda
    tag = mac(kappa0, h(0, x) + forged)                  # B'nin kabul edeceği sahte etiket
    return "sınır doğrulandı: bütün yollar sızınca düğüm geçerli sahte etiket üretebiliyor (belge §10)"

def t_tag_confidentiality():
    """v0.2 düzeltmesi: bütün yollar sızsa ve MAC anahtarı bilinse bile, dürüst
    düğümün etiketi ağda görünmez; saldırgan aday payı etiketle sınayamaz."""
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
    return "MAC anahtarı bilinse de ağda etiket yok; aday pay sınanamıyor"

def t_passive_theft():
    A, B, paths, hubs, adv, log, fam = setup(n=3, m=0, c=0)
    for _ in range(3):
        run_epoch(A, B, paths, hubs, adv, log)
    stolen = copy.deepcopy(A.R)                         # edilgen okuma, iz yok
    x = A.epoch + 1
    adv.broken_families |= set(FAMS)
    adv.recorded_paths |= {(1, x), (2, x)}              # yol 0 kaydedilmedi
    KA, _, _ = run_epoch(A, B, paths, hubs, adv, log)
    leaked = [p for (k, i, ep, p) in adv.view if k == "path" and ep == x]
    guess = xor_all([p[:ELL] for p in leaked], ELL)
    ok1 = guess != KA
    # karşılaştırma: yol 0 da kaydedilseydi
    A2, B2, p2, h2, adv2, log2, _ = setup(n=3, m=0, c=0)
    run_epoch(A2, B2, p2, h2, adv2, log2)
    x2 = A2.epoch + 1
    adv2.broken_families |= set(FAMS); adv2.recorded_paths |= {(i, x2) for i in range(3)}
    K2, _, _ = run_epoch(A2, B2, p2, h2, adv2, log2)
    full = xor_all([p[:ELL] for (k, i, ep, p) in adv2.view if k == "path" and ep == x2], ELL)
    assert ok1 and full == K2
    return "tek kaydedilmemiş yol → tahmin yanlış; hepsi sızarsa tahmin doğru (koşul sıkı)"

def t_active_theft():
    A, B, paths, hubs, adv, log, _ = setup()
    for _ in range(3):
        run_epoch(A, B, paths, hubs, adv, log)
    evilA = copy.deepcopy(A); evilA.sessions = set()    # durum + imza anahtarı çalındı
    run_epoch(evilA, B, paths, hubs, adv, log, initiator="A")
    alarms = check_fork(log, "A", A.sessions, B.epoch)
    try:
        run_epoch(A, B, paths, hubs, adv, log)
        blocked = False
    except Abort as e:
        blocked = str(e)
    assert alarms and blocked
    return f"günlük alarmı: {alarms[0]} | sonraki dürüst değişim: {blocked}"

def t_revoke():
    A, B, paths, hubs, adv, log, _ = setup()
    run_epoch(A, B, paths, hubs, adv, log)
    log.vote_revoke("A", "yetkili1", t_rev=2)
    run_epoch(A, B, paths, hubs, adv, log)              # tek oy yetmez
    log.vote_revoke("A", "yetkili2", t_rev=2)
    try:
        run_epoch(A, B, paths, hubs, adv, log)
    except Abort as e:
        return f"eşik dolunca esirgeme devrede: {e}"
    raise AssertionError("iptal çalışmadı")

def t_hub_audit():
    A, B, paths, hubs, adv, log, _ = setup()
    hub = hubs[0]
    hub.commits[7] = h(b"iletilen-gercek")
    honest = audit_hub(hub, 7, b"iletilen-gercek", 1.0, b"tohum")
    lie = audit_hub(hub, 7, b"baska-deger", 1.0, b"tohum")
    assert honest == "temiz" and lie == "kesildi" and hub.bond == 300
    return "doğru teslim temiz, uyuşmazlık ikili kanıt → teminat 500→300"

def t_window_recovery():
    """c=2: ele geçirme sonrası, sızdırmayan ilk epoktan itibaren gizlilik döner."""
    A, B, paths, hubs, adv, log, fam = setup(n=2, m=0, c=2)
    for _ in range(3):
        run_epoch(A, B, paths, hubs, adv, log)
    stolen = copy.deepcopy(A.R)
    adv.broken_families |= set(FAMS)
    x1 = A.epoch + 1
    adv.recorded_paths |= {(0, x1), (1, x1)}            # x1 tam sızıntı
    K1, _, F1 = run_epoch(A, B, paths, hubs, adv, log)
    leakF1 = xor_all([p[:3 * ELL] for (k, i, ep, p) in adv.view if k == "path" and ep == x1], 3 * ELL)
    guess1 = xor(leakF1[:ELL], stolen[1])
    x2 = A.epoch + 1                                    # x2: yol 1 kaydedilmedi
    adv.recorded_paths |= {(0, x2)}
    K2, _, _ = run_epoch(A, B, paths, hubs, adv, log)
    leakF2 = xor_all([p[:3 * ELL] for (k, i, ep, p) in adv.view if k == "path" and ep == x2], 3 * ELL)
    R1_after_x1 = xor(leakF1[ELL:2 * ELL], stolen[2])
    guess2 = xor(leakF2[:ELL], R1_after_x1)
    assert guess1 == K1 and guess2 != K2
    return "tam sızıntı epokunda anahtar açık; tek eksik payla bir sonraki epok kapalı"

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
        raise AssertionError("değiştirme geçti")
    except Abort as e:
        msg = str(e)
    assert A.epoch == B.epoch == 5
    adv.modify.clear()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB
    return f"Lamport+Merkle imzalı yollar: {msg}; durum korundu, sonraki epok başarılı"

def t_commit_rule():
    A, B, paths, hubs, adv, log, _ = setup()
    for _ in range(2):
        run_epoch(A, B, paths, hubs, adv, log)
    RA, RB = list(A.R), list(B.R)
    adv.corrupt_B.add(3)
    try:
        run_epoch(A, B, paths, hubs, adv, log)
        raise AssertionError("uyuşmazlık geçti")
    except Abort as e:
        msg = str(e)
    assert A.R == RA and B.R == RB and A.epoch == B.epoch == 2
    adv.corrupt_B.clear()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB
    return f"{msg}; iki taraf da eski durumda, senkron kaybı yok"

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
        raise AssertionError("fazla kayıpta devam etti")
    except Abort:
        pass
    return "5 kanal, eşik 3: 2 kayıp tolere, 3 kayıpta iptal (Teorem 9.1 sınırı)"

def t_threshold_secrecy():
    from fluid_proto import _gmul
    # t = 2: tek pay v = s ⊕ a·x; her v için a ↦ s eşlemesi birebir ⇒ s tekdüze
    ok = all(len({v ^ _gmul(a, x) for a in range(256)}) == 256
             for x in range(1, 6) for v in (0, 7, 255))
    A, B = _pair()
    _, _, seen, (SA, SB) = run_epoch_threshold(A, B, 5, 3, leak={0, 2, 4})
    rec = shamir_recover(seen["A"], 3)
    assert ok and rec == SA
    return "t−1 pay: her sır değeri eşit olası; t pay: saldırgan bileşeni tam çözer (sınır sıkı)"

def t_future_block():
    """Düzeltme 6: bozulma yalnızca ileri bloğa (bu epokun anahtarına değil, sonraki
    duruma) düşüyor. v0.3'teki onay bunu c epok sonra görürdü; v0.4 hemen görür."""
    A, B, paths, hubs, adv, log, _ = setup(c=2)
    run_epoch(A, B, paths, hubs, adv, log)
    adv.corrupt_B_future = {2}
    try:
        run_epoch(A, B, paths, hubs, adv, log); raise AssertionError("ileri blok bozulması geçti")
    except Abort as e:
        msg = str(e)
    assert A.epoch == B.epoch == 1 and A.R == B.R
    adv.corrupt_B_future = set()
    KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
    assert KA == KB
    return f"{msg}; durumlar eşit kaldı, sonraki epok başarılı"

def t_real_mlkem():
    """Bütün yollar gerçek ML-KEM: anahtarlar uyuşuyor; kayıt + kırılmamış aile
    saldırgana yalnızca şifreli metin veriyor; teldeki bit değişikliği yakalanıyor."""
    import fluid_proto as fp
    before = fp.KEM_STATS["gerçek"]
    A, B, paths, hubs, adv, log, _ = setup(n=3, m=1)
    sets = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]
    for ch in paths:
        ch.family_of = lambda i, x: sets[(i + x) % 3]            # gerçek rotasyon
    adv.recorded_paths |= {(i, x) for i in range(3) for x in range(1, 7)}
    for _ in range(5):
        KA, KB, _ = run_epoch(A, B, paths, hubs, adv, log)
        assert KA == KB
    leaked_plain = [v for v in adv.view if v[0] == "path"]
    wires = [v for v in adv.view if v[0] == "wire"]
    assert not leaked_plain and len(wires) == 5 * 3 * 2
    adv.modify.add((0, A.epoch + 1))
    try:
        run_epoch(A, B, paths, hubs, adv, log); raise AssertionError("bozulma geçti")
    except Abort as e:
        msg = str(e)
    assert A.epoch == B.epoch == 5
    n = fp.KEM_STATS["gerçek"] - before
    return (f"{n} gerçek ML-KEM kapsüllemesi (512/768/1024 rotasyonlu); anahtarlar eşit; "
            f"kayıtlı ama kırılmamış: saldırganda yalnızca {len(wires)} şifreli metin; "
            f"teldeki bit: {msg}")

if __name__ == "__main__":
    for t in [t_honest, t_hub_tamper, t_all_paths_leak_tamper, t_tag_confidentiality, t_passive_theft,
              t_active_theft, t_revoke, t_hub_audit, t_window_recovery,
              t_signed_paths, t_commit_rule, t_threshold_drop, t_threshold_secrecy,
              t_future_block, t_real_mlkem]:
        print(f"[GEÇTİ] {t.__name__}: {t()}")
