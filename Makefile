.PHONY: up down test reproduce fix drill check evidence summary

up:
	./setup.sh

down:
	./teardown.sh

test:
	python3 -m unittest -v tests.test_lab

reproduce:
	python3 -m lab.reproduce

fix:
	python3 -m lab.fix

drill:
	python3 -m lab.drill

check:
	python3 -m lab.healthcheck

summary:
	python3 -m lab.summary

# The full recorded run: break it, show the check catches it, fix it,
# show the check is clean, then pull a node out from under it.
evidence:
	python3 -m lab.reproduce
	python3 -m lab.healthcheck --evidence 05-health-while-broken.json || true
	python3 -m lab.fix
	python3 -m lab.healthcheck --evidence 06-health-after-fix.json || true
	python3 -m lab.drill; status=$$?; python3 -m lab.summary; exit $$status
