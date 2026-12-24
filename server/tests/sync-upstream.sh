#!/usr/bin/env bash
# No network or user repo writes. The fetch transport is replaced by a bare
# repository. All merges, commits, checks and worktree operations are real.
set -euo pipefail
umask 077
script="$(realpath "$(dirname "$0")/../tools/sync-upstream.sh")"
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
export HOME="$tmp/home" GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_EMAIL=test@example.invalid GIT_AUTHOR_NAME=fixture
export GIT_COMMITTER_EMAIL="$GIT_AUTHOR_EMAIL" GIT_COMMITTER_NAME=fixture
unset GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE XRAY_VERIFY_WRAPPER
mkdir -p "$HOME" "$tmp/bin"
export REAL_GIT="$(command -v git)"
export SIMULATED_UPSTREAM="$tmp/source"
cat > "$tmp/bin/git" <<'GIT'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == fetch ]]; then
    [[ "$*" == "fetch --no-tags --no-recurse-submodules upstream refs/heads/main:refs/remotes/upstream/main" ]] || exit 99
    exec "$REAL_GIT" fetch --no-tags "$SIMULATED_UPSTREAM" refs/heads/main:refs/remotes/upstream/main
fi
if [[ "$1" == push ]]; then exit 99; fi
exec "$REAL_GIT" "$@"
GIT
chmod +x "$tmp/bin/git"
export PATH="$tmp/bin:$PATH"
git init -q -b main "$tmp/source"
cd "$tmp/source"
echo original > client
git add client
git commit -qm base
base="$(git rev-parse HEAD)"
git clone -q "$tmp/source" "$tmp/fork"
cd "$tmp/fork"
git switch -qc server
mkdir -p server/tools
cp "$script" server/tools/
cat > server/tools/verify.sh <<'CHECK'
#!/usr/bin/env bash
set -euo pipefail
[[ -f server/feature ]]
[[ "$(cat client)" != broken ]]
CHECK
echo feature > server/feature
git add server
git commit -qm fork
current="$(git rev-parse HEAD)"
update() {
    echo "$1" > "$tmp/source/client"
    git -C "$tmp/source" commit -qam "$1"
    tip="$(git -C "$tmp/source" rev-parse HEAD)"
}
unchanged() {
    [[ "$(git rev-parse HEAD)" == "$current" ]]
    [[ "$(git rev-parse main)" == "$base" ]]
    [[ "$(git branch --show-current)" == server ]]
    [[ "$(git worktree list --porcelain | grep -c '^worktree ')" == 1 ]]
    [[ -f server/feature ]]
}
sync_test() { bash server/tools/sync-upstream.sh "$@" >"$tmp/output" 2>&1 || { cat "$tmp/output"; return 1; }; }
reject() {
    if bash server/tools/sync-upstream.sh "$@" >"$tmp/output" 2>&1; then
        echo "unexpected successful update" >&2
        exit 1
    fi
    unchanged
}
update safe
sync_test --check
unchanged
reject --apply --expect "$base"
touch dirty
reject --apply
rm dirty
sync_test --apply --expect "$tip"
[[ "$(git rev-parse HEAD^1)" == "$current" && "$(git rev-parse HEAD^2)" == "$tip" ]]
current="$(git rev-parse HEAD)"
unchanged
[[ "$(cat client)" == safe ]]
sync_test --apply
unchanged
update broken
reject --apply
[[ "$(cat client)" == safe ]]
echo local > client
git commit -qam local
current="$(git rev-parse HEAD)"
update divergent
reject --apply
grep -q 'merge conflict' "$tmp/output"
mkdir "$tmp/source/server"
echo collision > "$tmp/source/server/new"
git -C "$tmp/source" add server
git -C "$tmp/source" commit -qm collision
reject --apply
grep -q 'server directory' "$tmp/output"
git remote set-url upstream https://example.invalid/untrusted.git
reject --apply
grep -q 'unexpected upstream' "$tmp/output"
echo "PASS preview, clean apply, repeat, SHA drift, dirty tree, broken tests, merge conflict, collision, remote"
