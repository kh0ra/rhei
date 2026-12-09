"""Betrayal reward (joint liability) incentive check: expected payoffs."""
def payoffs(D_A, D_H, R, m, pi):
    # (a) A's false report: A receives R, loses D_A
    frame_A = R - D_A
    # (b) hub j sells its share to the buyer: if the buyer is rational it reports -> the hub loses D_H
    hub_sell = pi - D_H
    # (c) the buyer buys all m hubs: pays m*pi, gets back m*R (a report for every hub)
    buyer_cost_min = m * (D_H - R)          # pi >= D_H is needed so that the hubs sell
    return frame_A, hub_sell, buyer_cost_min
for (D_A, D_H, R, m) in [(1000, 1000, 800, 5), (500, 2000, 400, 7)]:
    fa, hs, bc = payoffs(D_A, D_H, R, m, pi=D_H)
    assert fa < 0 and hs <= 0 and bc == m * (D_H - R)
    print(f"D_A={D_A} D_H={D_H} R={R} m={m}: false report {fa} < 0; "
          f"profit from selling at π=D_H {hs}; minimum cost of collusion to the buyer {bc}")
