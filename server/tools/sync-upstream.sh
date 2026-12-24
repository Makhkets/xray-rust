#!/usr/bin/env bash
# Preview a real merge in a detached worktree. Only fast-forward a verified
# server branch. Never push, force-update or modify the mirror branch.
set -euo pipefail
umask 077
fail() { printf 'sync-upstream: %s\n' "$*" >&2; exit 1; }
mode=check
expect=
refresh=no
while (( $# )); do
    case "$1" in
        --check) mode=check ;;
        --apply) mode=apply ;;
        --refresh-lock) refresh=yes ;;
        --expect) shift; expect="$1" ;;
        -h|--help)
            echo "Usage: server/tools/sync-upstream.sh [--check | --apply] [--expect FULL_SHA] [--refresh-lock]"
            exit 0 ;;
        *) fail "unknown argument $1" ;;
    esac
    shift
done
cd "$(dirname "$0")/../.."
root="$(git rev-parse --show-toplevel)"
cd "$root"
base="$(git rev-parse HEAD)"
clean_server() {
    [[ "$(git branch --show-current)" == server ]] || fail 'check out server first'
    [[ "$(git rev-parse HEAD)" == "$base" ]] || fail 'server changed during verification'
    [[ -z "$(git status --porcelain --untracked-files=normal)" ]] || fail 'commit or stash local changes first'
    for ref in MERGE_HEAD REBASE_HEAD CHERRY_PICK_HEAD REVERT_HEAD; do
        if git rev-parse --verify -q "$ref" >/dev/null; then fail 'resolve pending Git operation first'; fi
    done
}
clean_server

url=https://github.com/aimalygin/xray-rust.git
if ! git remote get-url upstream >/dev/null 2>&1; then
    git remote add upstream "$url"
    git remote set-url --push upstream DISABLED
fi
case "$(git remote get-url upstream)" in
    "$url"|https://github.com/aimalygin/xray-rust|git@github.com:aimalygin/xray-rust.git) ;;
    *) fail 'unexpected upstream remote' ;;
esac
previous="$(git rev-parse --verify -q refs/remotes/upstream/main || true)"
git fetch --no-tags --no-recurse-submodules upstream refs/heads/main:refs/remotes/upstream/main
tip="$(git rev-parse --verify 'refs/remotes/upstream/main^{commit}')"
printf 'server   %s\nupstream %s\n' "$base" "$tip"
[[ -z "$expect" || "$expect" == "$tip" ]] || fail 'upstream advanced, review the new commit first'
if [[ -n "$previous" ]]; then
    git merge-base --is-ancestor "$previous" "$tip" || fail 'upstream history was rewritten'
fi
git merge-base "$base" "$tip" >/dev/null || fail 'unrelated histories'
git diff --stat "$base...$tip"
if ! git diff --quiet "$base...$tip" -- server; then
    fail 'upstream touched the server directory, reconcile its changes manually'
fi
tmp="$(mktemp -d)"
tree="$tmp/candidate"
cleanup() {
    if [[ -d "$tree" ]]; then
        git worktree remove --force "$tree" || printf 'Review leftover worktree %s\n' "$tree" >&2
    fi
    rmdir "$tmp" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM
git worktree add --quiet --detach "$tree" "$base"
candidate() { git -C "$tree" "$@"; }
if ! git merge-base --is-ancestor "$tip" "$base"; then
    # Ignore machine-local automatic conflict resolutions for this preview.
    candidate -c rerere.enabled=false merge --no-ff --no-commit "$tip" ||
        fail 'merge conflict in candidate, server is untouched'
    if [[ "$refresh" == yes ]]; then
        (cd "$tree" && cargo metadata --format-version 1 --manifest-path server/Cargo.toml >/dev/null)
        candidate diff -- server/Cargo.lock
        candidate add -- server/Cargo.lock
    fi
    candidate diff --cached --check
    candidate commit -m "Merge upstream/main $tip into server"
fi
head="$(candidate rev-parse HEAD)"
git merge-base --is-ancestor "$base" "$head" || fail 'candidate discarded server history'
git merge-base --is-ancestor "$tip" "$head" || fail 'candidate discarded upstream history'
if [[ -n "${XRAY_VERIFY_WRAPPER:-}" ]]; then
    # A local runner can provide an isolated build namespace and toolchain.
    "$XRAY_VERIFY_WRAPPER" "$tree" bash server/tools/verify.sh
else
    (cd "$tree" && bash server/tools/verify.sh)
fi
[[ "$(candidate rev-parse HEAD)" == "$head" ]] || fail 'verification changed candidate HEAD'
[[ -z "$(candidate status --porcelain --untracked-files=normal)" ]] || fail 'verification modified the candidate'
clean_server
[[ "$(git rev-parse refs/remotes/upstream/main)" == "$tip" ]] || fail 'upstream ref changed during verification'
if [[ "$mode" == apply ]]; then
    git merge --ff-only "$head"
    printf 'Verified server at %s. Previous commit %s. No push performed.\n' "$head" "$base"
else
    printf 'Verified preview. To apply, run server/tools/sync-upstream.sh --apply --expect %s' "$tip"
    if [[ "$refresh" == yes ]]; then printf ' --refresh-lock'; fi
    printf '\n'
fi
