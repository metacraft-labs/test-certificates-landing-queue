#!/usr/bin/env bash
# Runs the whole unit suite in its reference environment and says, in its
# output, what it measured: the commit, the nixpkgs it took every program
# from, and unittest's own verdict. Its exit status is unittest's.
#
#   tests/run-full-suite.sh <nixpkgs source path> [<log file>]
#
# The suite runs real git, ssh-keygen and prek, and the queue refuses a
# signing program that is not a /nix/store path, so every program comes
# from the nixpkgs given here (python3, git, openssh, coreutils, bash,
# prek, grep, sed, findutils, util-linux), and nothing else is on PATH.
# Locales come from the same nixpkgs: one test checks how git's German
# output is read, and skips when git cannot print German. Any Linux host
# with Nix works; the host's own /usr/bin is never used. The environment
# is built from nothing (env -i) with a fresh HOME, so no git or ssh
# configuration of the caller's is read.
#
# Run it from a clean git checkout of this project (some tests read the
# checkout's own git state: its files, commit and remote), as a user other
# than root (several tests check what an unprivileged user cannot read,
# and skip as root). The suite takes about 20 minutes. It is verbose, so
# the log names every test and the reason for every skip.
set -euo pipefail

NIXPKGS=${1:?usage: run-full-suite.sh <nixpkgs source path> [<log file>]}
LOG=${2:-}
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)

fail() {
  echo "run-full-suite: $*" >&2
  exit 2
}

[ "$(id -u)" -ne 0 ] || fail "run it as a user other than root: tests that check what an unprivileged user cannot read skip as root"
[ -f "$NIXPKGS/default.nix" ] || fail "$NIXPKGS is not a nixpkgs source tree"
git -C "$ROOT" rev-parse --verify -q HEAD >/dev/null || fail "$ROOT is not a git checkout with a commit"
[ "$(git -C "$ROOT" rev-parse --show-toplevel)" = "$ROOT" ] || fail "$ROOT is not the top of its checkout"
[ -z "$(git -C "$ROOT" status --porcelain)" ] || fail "$ROOT has uncommitted changes: the run would not measure its commit"
commit=$(git -C "$ROOT" rev-parse HEAD)

# Realise every program from the given nixpkgs; a failed realise stops here.
attrs=(python3 git openssh coreutils bash prek gnugrep gnused findutils util-linux)
args=()
for attr in "${attrs[@]}"; do args+=(-A "$attr"); done
outs=$(nix-build "$NIXPKGS" "${args[@]}" --no-out-link) || fail "nix-build of ${attrs[*]} from $NIXPKGS failed"
path=""
while read -r out; do
  [ -d "$out/bin" ] || fail "$out has no bin directory"
  path="${path:+$path:}$out/bin"
done <<<"$outs"

locales=$(nix-build "$NIXPKGS" -A glibcLocales --no-out-link) || fail "nix-build of glibcLocales from $NIXPKGS failed"
archive=$locales/lib/locale/locale-archive
[ -f "$archive" ] || fail "$archive is missing"

# Each program the suite runs must resolve to the store under that PATH.
for tool in python3 git ssh-keygen env sh sleep true false prek grep sed find setsid; do
  found=$(PATH=$path type -P "$tool" || true)
  case "$found" in
    /nix/store/*) ;;
    *) fail "$tool is not a /nix/store program on the suite's PATH (found '${found}')" ;;
  esac
done

# Everything printed goes to the log too, when one is given.
out() {
  if [ -n "$LOG" ]; then tee -a "$LOG"; else cat; fi
}
[ -z "$LOG" ] || : > "$LOG"

home=$(mktemp -d "${TMPDIR:-/tmp}/run-full-suite-home.XXXXXX")
trap 'rm -rf "$home"' EXIT

{
  echo "suite: commit $commit"
  echo "suite: nixpkgs $NIXPKGS"
  echo "suite: host $(uname -srm)"
  echo "suite: locales $archive"
  for tool in python3 git ssh-keygen prek; do
    echo "suite: $tool $(PATH=$path type -P "$tool")"
  done
} | out

status=0
(
  cd "$ROOT"
  env -i HOME="$home" PATH="$path" TMPDIR="${TMPDIR:-/tmp}" LANG=C.UTF-8 LOCALE_ARCHIVE="$archive" \
    USER="$(id -un)" LOGNAME="$(id -un)" PYTHONPATH=src:tests PYTHONDONTWRITEBYTECODE=1 \
    "$(PATH=$path type -P python3)" -m unittest discover -v -s tests -t tests
) 2>&1 | out || status=$?
echo "suite: unittest exit $status" | out
exit "$status"
