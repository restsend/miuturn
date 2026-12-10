#!/bin/bash
# Exercise the real build script with Cargo's cached build artifacts.
set -euo pipefail
PROJECT_DIR=$(cd "$(dirname "$0")/.." && pwd)
TEST_ROOT=$(mktemp -d)
trap 'rm -rf "$TEST_ROOT"' EXIT
mkdir -p "$TEST_ROOT/project/src"
cp "$PROJECT_DIR/build.rs" "$TEST_ROOT/project/build.rs"
cd "$TEST_ROOT/project"
export CARGO_TARGET_DIR="$TEST_ROOT/target"
cat > Cargo.toml <<'TOML'
[package]
name = "build-metadata-fixture"
version = "0.1.0"
edition = "2021"
TOML
cat > src/main.rs <<'RS'
fn main() {
    println!("{} {} {}", env!("MIUTURN_BUILD_GIT"), env!("MIUTURN_BUILD_TIME"), 1);
}
RS
printf '/target\n' > .gitignore
git init -q
git config user.name 'Build metadata test'
git config user.email 'build-test@example.invalid'
cargo generate-lockfile --offline --quiet
git add .
git commit -qm initial
build() { cargo run --offline --quiet; }
assert_eq() {
    if [ "$1" != "$2" ]; then
        echo "FAIL: $3: expected '$2', got '$1'" >&2
        exit 1
    fi
}
assert_new_time() {
    if [ "$(echo "$1" | cut -d ' ' -f 2)" = "$(echo "$2" | cut -d ' ' -f 2)" ]; then
        echo "FAIL: $3 retained the previous build timestamp" >&2
        exit 1
    fi
}
INITIAL=$(build)
HASH=$(git rev-parse --short HEAD)
assert_eq "${INITIAL%% *}" "$HASH" 'initial commit identity'
sleep 1
assert_eq "$(build)" "$INITIAL" 'unchanged build reuses metadata'
sleep 1
# A source edit must update metadata while reusing the same target directory.
sed 's/), 1/), 2/' src/main.rs > src/next.rs
mv src/next.rs src/main.rs
DIRTY=$(build)
assert_eq "${DIRTY%% *}" "$HASH-dirty" 'dirty source identity'
assert_eq "${DIRTY##* }" 2 'updated source was compiled'
assert_new_time "$DIRTY" "$INITIAL" 'source edit'
sleep 1
git add src/main.rs
git commit -qm 'source update'
COMMITTED=$(build)
assert_eq "${COMMITTED%% *}" "$(git rev-parse --short HEAD)" 'commit after source build'
assert_new_time "$COMMITTED" "$DIRTY" 'Git commit'
sleep 1
printf '\ndescription = "updated manifest"\n' >> Cargo.toml
MANIFEST=$(build)
assert_eq "${MANIFEST%% *}" "$(git rev-parse --short HEAD)-dirty" 'manifest edit identity'
assert_new_time "$MANIFEST" "$COMMITTED" 'manifest edit'
git add Cargo.toml
git commit -qm 'manifest update'
build > /dev/null
# A .git file must resolve to the real metadata directory without a worktree.
mv .git "$TEST_ROOT/git-metadata"
printf 'gitdir: %s\n' "$TEST_ROOT/git-metadata" > .git
build > /dev/null
git pack-refs --all
PACKED=$(build)
assert_eq "${PACKED%% *}" "$(git rev-parse --short HEAD)" 'packed reference identity'
git commit --allow-empty -qm 'new reference'
# Remove the loose ref again so only packed-refs records the new commit.
git pack-refs --all
PACKED_UPDATED=$(build)
assert_eq "${PACKED_UPDATED%% *}" "$(git rev-parse --short HEAD)" 'packed reference update'
git checkout -q --detach HEAD~1
DETACHED=$(build)
assert_eq "${DETACHED%% *}" "$(git rev-parse --short HEAD)" 'detached HEAD identity'
# Source archives without Git metadata must remain buildable.
rm .git
printf '\n// archive build\n' >> src/main.rs
ARCHIVE=$(build)
assert_eq "${ARCHIVE%% *}" unknown 'archive identity'
echo 'PASS: build metadata tracks source, manifest, commits, packed refs, .git files, and archives'
