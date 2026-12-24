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
unset GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE XRAY_VERIFY_WRAPPER REQUIRE_KERNEL
mkdir -p "$HOME" "$tmp/bin"
export REAL_GIT="$(command -v git)"
export SIMULATED_UPSTREAM="$tmp/source"
cat > "$tmp/bin/git" <<'GIT'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == fetch ]]; then
    [[ "$*" == "fetch --no-tags --no-recurse-submodules --refmap= upstream refs/heads/main:refs/xray-preview/"* ]] || exit 99
    exec "$REAL_GIT" fetch --no-tags "$SIMULATED_UPSTREAM" "$6"
fi
if [[ "$1" == push ]]; then exit 99; fi
exec "$REAL_GIT" "$@"
GIT
chmod +x "$tmp/bin/git"
export PATH="$tmp/bin:$PATH"
git init -q -b main "$tmp/source"
cd "$tmp/source"
echo original > client
echo original > README.md
echo original > AGENTS.md
mkdir .github
echo original > .github/FUNDING.yml
git add client README.md AGENTS.md .github/FUNDING.yml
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
[[ "$(cat README.md)" == fork && "$(cat AGENTS.md)" == fork && ! -e .github/FUNDING.yml ]]
[[ "$(cat client)" != broken ]]
if [[ -n "${REQUIRE_KERNEL:-}" ]]; then
    [[ "$*" == --xanmod ]]
    [[ "$REQUIRE_KERNEL" == pass ]]
fi
CHECK
echo feature > server/feature
echo fork > README.md
echo fork > AGENTS.md
git rm -q .github/FUNDING.yml
git add server README.md AGENTS.md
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
    [[ "$(cat README.md)" == fork && "$(cat AGENTS.md)" == fork && ! -e .github/FUNDING.yml ]]
    [[ -z "$(git for-each-ref refs/xray-preview)" ]]
}
sync_test() { bash server/tools/sync-upstream.sh "$@" >"$tmp/output" 2>&1 || { cat "$tmp/output"; return 1; }; }
reject() {
    if bash server/tools/sync-upstream.sh "$@" >"$tmp/output" 2>&1; then
        echo "unexpected successful update" >&2
        exit 1
    fi
    unchanged
}
preview() {
    sync_test --check
    unchanged
    tree="$(sed -n 's/^Verified preview.*--expect-tree \([0-9a-f]*\).*$/\1/p' "$tmp/output")"
    [[ "${#tree}" == 40 ]]
}
echo updated > "$tmp/source/README.md"
echo updated > "$tmp/source/AGENTS.md"
echo updated > "$tmp/source/.github/FUNDING.yml"
update safe
preview
export REQUIRE_KERNEL=pass
sync_test --check --xanmod
grep -q -- '--xanmod$' "$tmp/output"
unchanged
git config --local xray.verifyXanmod true
preview
grep -q -- '--xanmod$' "$tmp/output"
export REQUIRE_KERNEL=fail
reject --apply --expect "$tip" --expect-tree "$tree"
export REQUIRE_KERNEL=pass
reject --apply
grep -q 'apply requires' "$tmp/output"
reject --apply --expect "$base" --expect-tree "$tree"
grep -q 'upstream advanced' "$tmp/output"
reject --apply --expect "$tip" --expect-tree "$base"
grep -q 'previewed tree changed' "$tmp/output"
touch dirty
reject --apply --expect "$tip" --expect-tree "$tree"
grep -q 'stash local changes' "$tmp/output"
rm dirty
sync_test --apply --expect "$tip" --expect-tree "$tree"
[[ "$(git rev-parse HEAD^1)" == "$current" && "$(git rev-parse HEAD^2)" == "$tip" ]]
current="$(git rev-parse HEAD)"
unchanged
[[ "$(cat client)" == safe ]]
preview
sync_test --apply --expect "$tip" --expect-tree "$tree"
unchanged
git -C "$tmp/source" reset --hard -q "$base"
reject --check
grep -q 'history was rewritten' "$tmp/output"
[[ "$(git rev-parse upstream/main)" == "$tip" ]]
git -C "$tmp/source" reset --hard -q "$tip"
update broken
reject --check
[[ "$(cat client)" == safe ]]
echo local > client
git commit -qam local
current="$(git rev-parse HEAD)"
update divergent
reject --check
grep -q 'merge conflict' "$tmp/output"
mkdir "$tmp/source/server"
echo collision > "$tmp/source/server/new"
git -C "$tmp/source" add server
git -C "$tmp/source" commit -qm collision
reject --check
grep -q 'server directory' "$tmp/output"
git remote set-url upstream https://example.invalid/untrusted.git
reject --check
grep -q 'unexpected upstream' "$tmp/output"
echo "PASS fork docs, funding removal, preview, XanMod gate, clean apply, repeat, SHA and tree drift, history rewind, dirty tree, broken tests, merge conflict, collision, remote"
