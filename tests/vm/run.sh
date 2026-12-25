#!/usr/bin/env bash
# Runs the gate-user VM test (gate-user.nix) and says, in its output,
# everything a reader needs to trust the result:
#
#   vm: realise exit <n>      the driver's build (it type-checks the script)
#   vm: driver exit <n>       the test driver's own exit status
#   CASE-PASSED <case>        printed by the driver at the end of each case
#   vm: cases passed: ...     and, when any is missing, "vm: cases MISSING"
#
# It exits 0 only when the driver built, the driver exited 0 and every
# case below printed its CASE-PASSED line. No exit status passes through
# a pipe: each is taken from the command itself.
#
# Usage: tests/vm/run.sh <nixpkgs source path> [<log file>]
# Run it from anywhere; it reads the checkout it lives in. A resource
# limit (memory, time, priority) is the caller's to wrap around it.
set -euo pipefail

NIXPKGS=${1:?usage: run.sh <nixpkgs source path> [<log file>]}
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
LOG=${2:-}
#: The cases gate-user.nix defines, each of which must pass.
EXPECTED=(1 2 2b 3 4 5 6 8 9 9b 10 11 12 12b)

WORK=$(mktemp -d "${TMPDIR:-/tmp}/gate-user-vm.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
[ -n "$LOG" ] || LOG=$WORK/driver.log

drv_status=0
drv=$(nix-instantiate "$HERE/gate-user.nix" -A driver --arg nixpkgs "$NIXPKGS" \
  2>"$WORK/instantiate.err") || drv_status=$?
echo "vm: instantiate exit $drv_status"
if [ "$drv_status" -ne 0 ]; then
  tail -20 "$WORK/instantiate.err"
  exit 1
fi
echo "vm: driver derivation $drv"

realise_status=0
out=$(nix-store --realise "$drv" 2>"$WORK/realise.err") || realise_status=$?
echo "vm: realise exit $realise_status"
if [ "$realise_status" -ne 0 ]; then
  tail -40 "$WORK/realise.err"
  exit 1
fi
driver=${out##*$'\n'}
[ -x "$driver/bin/nixos-test-driver" ] || { echo "vm: no driver at $driver"; exit 1; }
echo "vm: driver $driver"

driver_status=0
(cd "$WORK" && TMPDIR="$WORK" "$driver/bin/nixos-test-driver") >"$LOG" 2>&1 || driver_status=$?
echo "vm: driver exit $driver_status"

passed=()
missing=()
for case in "${EXPECTED[@]}"; do
  if grep -qx "CASE-PASSED $case" "$LOG"; then passed+=("$case"); else missing+=("$case"); fi
done
echo "vm: cases passed: ${passed[*]:-none}"
if [ "${#missing[@]}" -ne 0 ]; then
  echo "vm: cases MISSING: ${missing[*]}"
  grep -E "^Exception|failed with error" "$LOG" | head -5 || true
fi
echo "vm: log $LOG"

[ "$driver_status" -eq 0 ] && [ "${#missing[@]}" -eq 0 ]
