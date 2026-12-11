PYTHON ?= python3
VENV_PYTHON ?= .venv/bin/python
KYBER_PYTHON ?= python3

.PHONY: check check-pure check-fluid check-fluid-real check-rhei check-rhei-ideal check-scythe check-oqs check-lean check-interop check-rust check-dualring check-eprint check-submission check-tamarin

TAMARIN_LEMMAS = exec_two_epochs agree_B_with_A agree_A_with_B sk_secret hubsk_secret ek_secret pad_a_secret pad_b_secret origin_m1 origin_m2 hub_share_secret path_share_secret link_first link_commit link_lost

check: check-fluid check-fluid-real check-rhei check-scythe check-dualring check-eprint check-submission check-oqs check-lean

check-pure: check-fluid check-rhei-ideal check-scythe check-dualring check-eprint check-submission

check-fluid:
	$(PYTHON) -I fluid/check/mlkem_acvp.py fluid/check/acvp fluid/proto
	cd fluid/proto && FLUID_IDEAL=1 $(PYTHON) test_scenarios.py
	$(PYTHON) fluid/check/ramp_rank.py
	$(PYTHON) fluid/check/view_scope.py
	$(PYTHON) fluid/check/lean_mirror.py

check-fluid-real:
	cd fluid/proto && ../../$(VENV_PYTHON) test_scenarios.py

check-rhei-ideal:
	cd rhei && RHEI_IDEAL=1 $(PYTHON) test_rhei.py
	$(PYTHON) rhei/check/threshold_rules.py
	$(PYTHON) rhei/check/cca_simulator.py
	$(PYTHON) rhei/check/weighted_rules.py
	$(PYTHON) rhei/check/board_rules.py
	$(PYTHON) rhei/check/qrom_decoder.py

check-rhei: check-rhei-ideal
	cd rhei && ../$(VENV_PYTHON) test_rhei.py
	cd rhei && ../$(VENV_PYTHON) check/kat_oqs.py

check-scythe:
	$(PYTHON) scythe/check/secrecy_exhaustive.py
	$(PYTHON) scythe/check/allocation_game.py
	$(PYTHON) scythe/test_scythe.py

check-dualring:
	$(PYTHON) dualring/check/dual_ring.py

check-eprint:
	$(PYTHON) eprint/make_package.py --check

check-submission:
	$(PYTHON) scythe/submission/make_submission.py --check

check-oqs:
	$(VENV_PYTHON) scythe/check/sizes_oqs.py

check-lean:
	lean fluid/lean/Fluid.lean
	lean scythe/lean/Scythe.lean

check-interop:
	cd fluid/proto && $(KYBER_PYTHON) interop_kyberpy.py

check-rust:
	cd rust/rhei-kem && cargo test
	cd rust/rhei-kem && cargo run --example interop
	cd rust/rhei-kem && ../../$(VENV_PYTHON) tools/vectors.py check target/interop/rust_vectors.json
	cd rust/rhei-kem && ../../$(VENV_PYTHON) tools/vectors.py check tests/vectors/python_vectors.json
	cd rust/rhei-kem && ../../$(VENV_PYTHON) tools/vectors.py check tests/vectors/python_weighted_vectors.json

check-tamarin:
	cd fluid/formal && ./run.sh 600 "" $(TAMARIN_LEMMAS) | awk '{print} /: verified/{n++} END{print "TAMARIN: " n+0 " of 15 lemmas verified"; exit (n==15)?0:1}'
