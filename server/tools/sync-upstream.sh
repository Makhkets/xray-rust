#!/usr/bin/env bash
# Preview a real merge in a detached worktree. Only fast-forward a verified
# server branch. Never push, force-update or modify the mirror branch.
set -euo pipefail
umask 077
fail() { printf 'sync-upstream: %s\n' "$*" >&2; exit 1; }
mode=check
expect=
expected_tree=
refresh=no
xanmod=auto
while (( $# )); do
    case "$1" in
        --check) mode=check ;;
        --apply) mode=apply ;;
        --refresh-lock) refresh=yes ;;
        --xanmod) xanmod=true ;;
        --expect) shift; expect="${1:-}" ;;
        --expect-tree) shift; expected_tree="${1:-}" ;;
        -h|--help)
            echo "Usage: server/tools/sync-upstream.sh [--check | --apply] [--expect FULL_SHA] [--expect-tree TREE_SHA] [--refresh-lock] [--xanmod]"
            exit 0 ;;
        *) fail "unknown argument $1" ;;
    esac
    shift
done
if [[ "$mode" == apply ]]; then
    [[ "$expect" =~ ^[0-9a-f]{40}$ && "$expected_tree" =~ ^[0-9a-f]{40}$ ]] ||
        fail 'apply requires the full --expect and --expect-tree hashes printed by --check'
fi
cd "$(dirname "$0")/../.."
root="$(git rev-parse --show-toplevel)"
cd "$root"
if [[ "$xanmod" == auto ]]; then
    xanmod="$(git config --type=bool --default=false --get xray.verifyXanmod)" ||
        fail 'invalid xray.verifyXanmod setting'
fi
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
# Fetch into a disposable ref. An upstream rewind must not become the
# accepted baseline for the next run (Git allows rewrites in refs/remotes).
scratch="refs/xray-preview/$$"
git show-ref --verify --quiet "$scratch" && fail 'stale fetch ref, inspect it first'
trap 'git update-ref -d "$scratch"' EXIT
git fetch --no-tags --no-recurse-submodules --refmap= upstream "refs/heads/main:$scratch"
tip="$(git rev-parse --verify "$scratch^{commit}")"
printf 'server   %s\nupstream %s\n' "$base" "$tip"
[[ -z "$expect" || "$expect" == "$tip" ]] || fail 'upstream advanced, review the new commit first'
if [[ -n "$previous" ]]; then
    git merge-base --is-ancestor "$previous" "$tip" || fail 'upstream history was rewritten'
fi
git merge-base "$base" "$tip" >/dev/null || fail 'unrelated histories'
git update-ref refs/remotes/upstream/main "$tip" "$previous"
git update-ref -d "$scratch" "$tip"
trap - EXIT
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
    if ! candidate -c rerere.enabled=false merge --no-ff --no-commit "$tip"; then
        # A failed merge is recoverable only for these fork-owned paths.
        [[ "$(candidate rev-parse --verify -q MERGE_HEAD)" == "$tip" &&
           -n "$(candidate ls-files -u)" ]] || fail 'could not prepare candidate merge'
        if [[ -n "$(candidate ls-files -u -- . ':(exclude)README.md' \
                  ':(exclude)AGENTS.md' ':(exclude).github/FUNDING.yml')" ]]; then
            fail 'merge conflict in candidate, server is untouched'
        fi
    fi
    # Also handle clean upstream edits to the fork's landing page and
    # instructions. Only the disposable worktree is changed here.
    candidate restore --source="$base" --staged --worktree -- README.md AGENTS.md
    candidate rm --quiet --force --ignore-unmatch -- .github/FUNDING.yml
    [[ -z "$(candidate ls-files -u)" ]] || fail 'merge conflict in candidate, server is untouched'
    candidate diff --quiet "$base" -- README.md AGENTS.md .github/FUNDING.yml ||
        fail 'fork documentation drift'
    if [[ "$refresh" == yes ]]; then
        (cd "$tree" && cargo metadata --format-version 1 --manifest-path server/Cargo.toml >/dev/null)
        candidate diff -- server/Cargo.lock
        candidate add -- server/Cargo.lock
    fi
    candidate diff --cached --check
    candidate commit -m "Merge upstream/main $tip into server"
fi
head="$(candidate rev-parse HEAD)"
tree_hash="$(candidate rev-parse 'HEAD^{tree}')"
[[ -z "$expected_tree" || "$expected_tree" == "$tree_hash" ]] || fail 'previewed tree changed, run --check again'
git merge-base --is-ancestor "$base" "$head" || fail 'candidate discarded server history'
git merge-base --is-ancestor "$tip" "$head" || fail 'candidate discarded upstream history'
verify=(bash server/tools/verify.sh)
if [[ "$xanmod" == true ]]; then verify+=(--xanmod); fi
if [[ -n "${XRAY_VERIFY_WRAPPER:-}" ]]; then
    # A local runner can provide an isolated build namespace and toolchain.
    "$XRAY_VERIFY_WRAPPER" "$tree" "${verify[@]}"
else
    (cd "$tree" && "${verify[@]}")
fi
[[ "$(candidate rev-parse HEAD)" == "$head" ]] || fail 'verification changed candidate HEAD'
[[ -z "$(candidate status --porcelain --untracked-files=normal)" ]] || fail 'verification modified the candidate'
clean_server
[[ "$(git rev-parse refs/remotes/upstream/main)" == "$tip" ]] || fail 'upstream ref changed during verification'
if [[ "$mode" == apply ]]; then
    git merge --ff-only --no-overwrite-ignore "$head"
    printf 'Verified server at %s. Previous commit %s. No push performed.\n' "$head" "$base"
else
    printf 'Verified preview. To apply, run server/tools/sync-upstream.sh --apply --expect %s --expect-tree %s' "$tip" "$tree_hash"
    if [[ "$refresh" == yes ]]; then printf ' --refresh-lock'; fi
    if [[ "$xanmod" == true ]]; then printf ' --xanmod'; fi
    printf '\n'
fi
