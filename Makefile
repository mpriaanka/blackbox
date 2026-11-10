PY ?= python3
export PYTHONPATH := src

.PHONY: test doctor simulate demo demo-cpu demo-mem record serve install deps service bench
test:
	$(PY) -m unittest discover -s tests -v
doctor:
	sudo -E PYTHONPATH=src $(PY) -m blackbox doctor
simulate:
	$(PY) -m blackbox simulate io --out ./sample-reports
	$(PY) -m blackbox simulate mem --out ./sample-reports
	$(PY) -m blackbox simulate cpu --out ./sample-reports
	$(PY) -m blackbox simulate hang --out ./sample-reports
	$(PY) -m blackbox simulate victim --out ./sample-reports
	$(PY) -m blackbox simulate shared --out ./sample-reports
demo:            # live I/O fault; add sudo for eBPF
	bash scripts/demo.sh io
demo-cpu:
	bash scripts/demo.sh cpu
demo-mem:
	bash scripts/demo.sh mem
bench:
	$(PY) -m blackbox bench sim --n 50
	$(PY) -m blackbox bench overhead --procs 2000
	@echo 'live fault injection (~5 min): python3 -m blackbox bench live --n 3'
record:
	sudo -E PYTHONPATH=src $(PY) -m blackbox record -v
serve:
	$(PY) -m blackbox serve
deps:
	sudo apt-get install -y python3-bpfcc bpfcc-tools linux-headers-$$(uname -r)
install:
	pip install -e .
service:         # boot-time systemd service
	sudo bash scripts/install.sh
