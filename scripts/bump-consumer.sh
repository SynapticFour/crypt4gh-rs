#!/usr/bin/env bash
# Move a consumer workspace's crypt4gh-rs pin to the newest release tag.
#
# Run from the consumer's workspace root.
#   bump-consumer.sh plan          print current rev, newest tag and its commit
#   bump-consumer.sh apply <rev>   rewrite the pin to <rev> and update Cargo.lock
#
# Environment:
#   TAG_PATTERN   tags considered releases (default: v*-s4.*)
#   REPO_URL      default https://github.com/SynapticFour/crypt4gh-rs
#   GITHUB_OUTPUT if set, `plan` writes current/tag/rev/update there
set -euo pipefail

REPO_URL="${REPO_URL:-https://github.com/SynapticFour/crypt4gh-rs}"
TAG_PATTERN="${TAG_PATTERN:-v*-s4.*}"
PIN_RE='github\.com/SynapticFour/crypt4gh-rs", rev = "[0-9a-f]{40}"'

out() { echo "$1=$2"; if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "$1=$2" >> "$GITHUB_OUTPUT"; fi; }

# Cargo.toml files in this repository that pin crypt4gh-rs.
pinned_manifests() { git grep -lE "$PIN_RE" -- 'Cargo.toml' '*/Cargo.toml' || true; }

current_rev() {
	local revs
	revs=$(pinned_manifests | xargs -r grep -ohE "$PIN_RE" | grep -oE '[0-9a-f]{40}' | sort -u)
	if [ -z "$revs" ]; then echo "no crypt4gh-rs pin found in Cargo.toml" >&2; exit 1; fi
	if [ "$(echo "$revs" | wc -l)" -ne 1 ]; then echo "several crypt4gh-rs revisions pinned: $revs" >&2; exit 1; fi
	echo "$revs"
}

newest_tag() {
	git ls-remote --tags --refs "$REPO_URL" "refs/tags/$TAG_PATTERN" | awk '{print $2}' | sed 's#^refs/tags/##' | sort -V | tail -1
}

tag_commit() {
	local tag=$1 rev
	# Annotated tags list a peeled ^{} entry with the commit; lightweight tags do not.
	rev=$(git ls-remote --tags "$REPO_URL" "refs/tags/$tag^{}" | awk '{print $1}')
	[ -n "$rev" ] || rev=$(git ls-remote --tags "$REPO_URL" "refs/tags/$tag" | awk '{print $1}')
	echo "$rev"
}

case "${1:-}" in
plan)
	cur=$(current_rev)
	out current "$cur"
	tag=$(newest_tag)
	if [ -z "$tag" ]; then
		echo "no tag matching $TAG_PATTERN in $REPO_URL yet" >&2
		out update false
		exit 0
	fi
	rev=$(tag_commit "$tag")
	out tag "$tag"
	out rev "$rev"
	if [ "$rev" = "$cur" ]; then out update false; else out update true; fi
	;;
apply)
	rev="${2:?usage: bump-consumer.sh apply <40-hex rev>}"
	[[ "$rev" =~ ^[0-9a-f]{40}$ ]] || { echo "not a full commit id: $rev" >&2; exit 1; }
	cur=$(current_rev)
	pinned_manifests | xargs -r sed -i "s/crypt4gh-rs\", rev = \"$cur\"/crypt4gh-rs\", rev = \"$rev\"/"
	# Resolves the new git revision and changes nothing else in Cargo.lock.
	cargo fetch
	if ! grep -q "crypt4gh-rs?rev=$rev#$rev" Cargo.lock; then
		echo "Cargo.lock does not reference crypt4gh-rs $rev after the update" >&2
		exit 1
	fi
	echo "pinned crypt4gh-rs $rev (was $cur)"
	;;
*)
	echo "usage: $0 plan | apply <rev>" >&2
	exit 2
	;;
esac
