"""İhanet ödülü (ortak sorumluluk) teşvik sınaması: beklenen getiriler."""
def payoffs(D_A, D_H, R, m, pi):
    # (a) A'nın sahte ihbarı: R alır, D_A kaybeder
    frame_A = R - D_A
    # (b) düğüm j payı alıcıya satar: alıcı rasyonelse ihbar eder -> düğüm D_H kaybeder
    hub_sell = pi - D_H
    # (c) alıcının bütün m düğümü satın alması: öder m*pi, geri alır m*R (her düğüm için ihbar)
    buyer_cost_min = m * (D_H - R)          # pi >= D_H olmalı ki düğümler satsın
    return frame_A, hub_sell, buyer_cost_min
for (D_A, D_H, R, m) in [(1000, 1000, 800, 5), (500, 2000, 400, 7)]:
    fa, hs, bc = payoffs(D_A, D_H, R, m, pi=D_H)
    assert fa < 0 and hs <= 0 and bc == m * (D_H - R)
    print(f"D_A={D_A} D_H={D_H} R={R} m={m}: sahte ihbar {fa} < 0; "
          f"π=D_H'de satış kârı {hs}; iş birliğinin alıcıya en az maliyeti {bc}")
