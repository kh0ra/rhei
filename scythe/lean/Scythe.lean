namespace Scythe

def capacity (n s leaks : Nat) : Nat := n - s - leaks

theorem leak_count (leak r cov : Nat) (recorded : leak ≤ r) (broken : leak ≤ cov) :
    leak ≤ min r cov := by
  omega

theorem everlasting_floor (n s r cov : Nat) :
    capacity n s r ≤ capacity n s (min r cov) := by
  unfold capacity; omega

theorem dividend (n s r cov : Nat) :
    capacity n s (min r cov) - capacity n s r = min r (n - s) - cov := by
  unfold capacity; omega

theorem no_dividend_when_all_break (n s r cov : Nat) (all : r ≤ cov) :
    capacity n s (min r cov) = capacity n s r := by
  unfold capacity; omega

theorem recording_irrelevant (n s r cov : Nat) (all_recorded : cov ≤ r) :
    capacity n s (min r cov) = capacity n s cov := by
  unfold capacity; omega

theorem used_symbols_safe (n s used leaks : Nat) (room : leaks ≤ n - s - used) (fits : used ≤ n - s) :
    used ≤ capacity n s leaks := by
  unfold capacity; omega

theorem relations_known (n s used leaks : Nat) (fits : used ≤ n - s) (bounded : leaks ≤ n - s) :
    used - capacity n s leaks = leaks - (n - s - used) := by
  unfold capacity; omega

theorem tight_bound (n s leaks l c w : Nat) (positive : 1 ≤ l)
    (rate : l * (c + 1) ≤ w * capacity n s leaks) : s + leaks < n := by
  have one : 1 ≤ l * (c + 1) := Nat.mul_le_mul positive (Nat.succ_le_succ (Nat.zero_le c))
  have room : 0 < capacity n s leaks := by
    cases h : capacity n s leaks with
    | zero => rw [h, Nat.mul_zero] at rate; omega
    | succ k => exact Nat.succ_pos k
  unfold capacity at room
  omega

theorem sum_ge (m : Nat) : ∀ (L : List Nat), (∀ x ∈ L, m ≤ x) → L.length * m ≤ L.sum
  | [], _ => by simp
  | a :: t, h => by
    have head : m ≤ a := h a (List.mem_cons_self ..)
    have tail := sum_ge m t (fun x hx => h x (List.mem_cons_of_mem _ hx))
    simp only [List.length_cons, List.sum_cons, Nat.succ_mul]
    omega

theorem sum_le (m : Nat) : ∀ (L : List Nat), (∀ x ∈ L, x ≤ m) → L.sum ≤ L.length * m
  | [], _ => by simp
  | a :: t, h => by
    have head : a ≤ m := h a (List.mem_cons_self ..)
    have tail := sum_le m t (fun x hx => h x (List.mem_cons_of_mem _ hx))
    simp only [List.length_cons, List.sum_cons, Nat.succ_mul]
    omega

theorem later_terms_average_less (m : Nat) (P S : List Nat)
    (early : ∀ x ∈ P, m ≤ x) (late : ∀ y ∈ S, y ≤ m) :
    P.length * S.sum ≤ S.length * P.sum := by
  have lower := sum_ge m P early
  have upper := sum_le m S late
  calc P.length * S.sum ≤ P.length * (S.length * m) := Nat.mul_le_mul_left _ upper
    _ = S.length * (P.length * m) := by rw [Nat.mul_left_comm]
    _ ≤ S.length * P.sum := Nat.mul_le_mul_left _ lower

theorem tier_line (w E V m : Nat) (P S : List Nat)
    (early : ∀ x ∈ P, m ≤ x) (late : ∀ y ∈ S, y ≤ m)
    (everlasting : E ≤ S.sum)
    (dividend_key : V + (P.sum + S.sum) ≤ w * (P.length + S.length)) :
    E * (P.length + S.length) + V * S.length ≤ w * S.length * (P.length + S.length) := by
  have average := later_terms_average_less m P S early late
  have step1 : E * (P.length + S.length) ≤ S.sum * (P.length + S.length) :=
    Nat.mul_le_mul_right _ everlasting
  have step2 : S.sum * (P.length + S.length) ≤ S.length * (P.sum + S.sum) := by
    rw [Nat.mul_add, Nat.mul_add, Nat.mul_comm S.sum P.length, Nat.mul_comm S.sum S.length]
    exact Nat.add_le_add_right average _
  have step3 : S.length * (V + (P.sum + S.sum)) ≤ S.length * (w * (P.length + S.length)) :=
    Nat.mul_le_mul_left _ dividend_key
  have expand : S.length * (V + (P.sum + S.sum)) = V * S.length + S.length * (P.sum + S.sum) := by
    rw [Nat.mul_add, Nat.mul_comm S.length V]
  have shape : S.length * (w * (P.length + S.length)) = w * S.length * (P.length + S.length) := by
    rw [← Nat.mul_assoc, Nat.mul_comm S.length w]
  omega

end Scythe

#print axioms Scythe.leak_count
#print axioms Scythe.everlasting_floor
#print axioms Scythe.dividend
#print axioms Scythe.no_dividend_when_all_break
#print axioms Scythe.recording_irrelevant
#print axioms Scythe.used_symbols_safe
#print axioms Scythe.relations_known
#print axioms Scythe.tight_bound
#print axioms Scythe.sum_ge
#print axioms Scythe.sum_le
#print axioms Scythe.later_terms_average_less
#print axioms Scythe.tier_line
