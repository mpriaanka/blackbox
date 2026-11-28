#!/usr/bin/env bash
# BlackBox VM setup for Ubuntu 22.04/24.04 (run from the project root or scripts/).
# Usage: bash scripts/setup-vm.sh [--ebpf]
# Installs dependencies, runs the tests and `doctor`, and prints a summary.
# It never aborts on one failure, so the summary shows everything that went wrong.

set -uo pipefail

WANT_EBPF=0
for arg in "$@"; do
  case "$arg" in
    --ebpf) WANT_EBPF=1 ;;
    -h|--help) echo "Usage: bash scripts/setup-vm.sh [--ebpf]"; exit 0 ;;
    *) echo "Unknown option: $arg"; exit 2 ;;
  esac
done

# Move to the project root (the folder that contains src/ and Makefile).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"
[ -d src ] || cd ..
if [ ! -d src ] || [ ! -f Makefile ]; then
  echo "ERROR: run this from inside the blackbox project (needs src/ and Makefile)."
  exit 1
fi
ROOT="$(pwd)"

RESULTS=()
record() { RESULTS+=("$1|$2|$3"); }   # name|PASS/FAIL/SKIP|detail

step() { echo; echo "=== $* ==="; }

# 0. Fix Windows line endings and make scripts executable (safe to repeat).
step "Fixing line endings and permissions"
if sed -i 's/\r$//' scripts/*.sh 2>/dev/null && chmod +x scripts/*.sh 2>/dev/null; then
  record "line endings / chmod" PASS ""
else
  record "line endings / chmod" FAIL "could not fix scripts/*.sh"
fi

# 1. Base packages.
step "Installing base packages (needs your password)"
if sudo apt-get update && sudo apt-get install -y python3 make git procps stress-ng; then
  record "base packages" PASS "python3, make, git, procps, stress-ng"
else
  record "base packages" FAIL "apt-get failed (check internet: ping -c1 archive.ubuntu.com)"
fi

# 2. Optional eBPF (bcc).
if [ "$WANT_EBPF" -eq 1 ]; then
  step "Installing eBPF tools (bcc)"
  if sudo apt-get install -y bpfcc-tools python3-bpfcc "linux-headers-$(uname -r)"; then
    if python3 -c "import bcc" 2>/dev/null; then
      record "eBPF (bcc)" PASS "python3 can import bcc"
    else
      record "eBPF (bcc)" FAIL "installed, but 'import bcc' fails"
    fi
  else
    record "eBPF (bcc)" FAIL "apt install failed (kernel headers for $(uname -r) may be missing)"
  fi
else
  record "eBPF (bcc)" SKIP "run with --ebpf to install"
fi

# 3. Kernel features BlackBox relies on.
step "Checking kernel features"
if [ -r /proc/pressure/io ]; then
  record "PSI (/proc/pressure)" PASS ""
else
  record "PSI (/proc/pressure)" FAIL "missing; BlackBox needs a kernel with PSI (boot with psi=1)"
fi
if [ -r /proc/kmsg ] || dmesg >/dev/null 2>&1 || sudo dmesg >/dev/null 2>&1; then
  record "kernel log access" PASS ""
else
  record "kernel log access" FAIL "cannot read kernel log"
fi

# 4. Tests.
step "Running tests"
TEST_OUT="$(PYTHONPATH=src python3 -m unittest discover -s tests 2>&1 || true)"
echo "$TEST_OUT" | tail -n 8
if echo "$TEST_OUT" | grep -qE '^OK'; then
  record "tests" PASS "$(echo "$TEST_OUT" | grep -E '^Ran ' | head -n1)"
elif command -v make >/dev/null 2>&1 && make test >/tmp/blackbox-make-test.log 2>&1; then
  record "tests" PASS "via make test"
else
  record "tests" FAIL "see output above or /tmp/blackbox-make-test.log"
fi

# 5. Doctor (the project's own environment check).
step "Running blackbox doctor"
if sudo -E env PYTHONPATH=src python3 -m blackbox doctor; then
  record "blackbox doctor" PASS ""
else
  record "blackbox doctor" FAIL "see output above"
fi

# Summary.
echo
echo "=============== SUMMARY ==============="
echo "Project: $ROOT"
echo "Kernel:  $(uname -r)   OS: $(. /etc/os-release && echo "$PRETTY_NAME")"
FAILS=0
for r in "${RESULTS[@]}"; do
  IFS='|' read -r name status detail <<<"$r"
  printf '%-24s %-5s %s\n' "$name" "$status" "$detail"
  [ "$status" = "FAIL" ] && FAILS=$((FAILS+1))
done
echo "======================================="
if [ "$FAILS" -eq 0 ]; then
  echo "All good. Next:  make demo   then   make serve"
else
  echo "$FAILS step(s) failed. Copy this whole summary and send it back."
fi
exit 0
