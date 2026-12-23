#!/usr/bin/env bash
# Appends every exported digest that isn't on the "changelog" branch yet to
# it, in upstream order: one commit per digest, reusing the exact tree that
# cmd/export already built under refs/raw/<digest>, chained chronologically
# (plain single parent) instead of left as disconnected orphan commits.
# Each commit's message carries an "Export-Commit: <sha>" trailer pointing
# at the refs/raw/<digest> commit it reused the tree from, so that link is
# still discoverable (grep the trailer, or `git log --grep`) without making
# it a real parent.
#
# A trailing commit overlays README.md and a thin .github/workflows/cron.yml
# on top so the branch stays browsable and, if it's ever made the repo's
# default branch, GitHub can still find a workflow here to run on schedule.
# That workflow (changelog-dispatcher.yml) just forwards to the real
# implementation on "generator" via a ref-pinned reusable workflow call, so
# this overlay only needs that one small, rarely-changing file - never a
# synced copy of every workflow. This is re-applied every run so it's always
# at the tip, not buried under newer digests. Its own "Export-Commit:"
# trailer points at the exact "generator" commit these files were read from.
#
# Deliberately kept to a plain single-parent chain, not a 2-parent merge
# into refs/raw/<digest>/generator (an earlier design here): every commit in
# this chain reuses its parent's *exact* tree for everything but the path(s)
# it actually changes, which makes it TREESAME to the previous commit for
# any path it didn't touch - but a merge's second parent here would be
# TREESAME to the *whole* tree (we deliberately reuse it unchanged), and
# that's enough to make git's default history simplification collapse
# `git log -- <path>` (even "--diff-filter=A") down to whichever orphan
# refs/raw/<digest> commit it last visited, rather than the real first
# appearance in the chain - confirmed by reproducing it directly. Only
# `git log --first-parent -- <path>` gave the right answer, which isn't
# something a browsing human would know to reach for. A linear chain has no
# such ambiguity: ordinary `git log -- <path>` just works.
#
# What to append is worked out here, from $UPSTREAM_TSV (every upstream
# digest as "<created_at>\t<digest>" lines, oldest first), the refs/raw/* refs
# that exist and the digests already on the branch - never from the list of
# digests one cron run set out to export. Runs overlap and exports fail, so
# that list says nothing about what's on the branch by the time this runs:
# appending it blindly is how three overlapping runs on 2026-12-21 chained 4
# digests twice and put 2026-11-29 builds after 2026-12-20 ones. The rules:
#
#   - A digest already on the branch is never chained again.
#   - Nothing is chained past a gap: if a digest hasn't been exported yet,
#     every later one is held back (with a warning) until it has been. The
#     next cron run retries the export, and whichever run fills the gap then
#     chains everything that was waiting.
#   - A digest older than the newest one on the branch is never appended. It
#     would show up as a revert to old data followed by a re-revert, and
#     putting it where it belongs takes a rewrite of the branch, which is
#     left to a human (reexport.sh rebuild). It's reported on every run.
#
# Deliberately avoids fetching trees or blobs it doesn't need: only the
# changelog branch's commits (no trees - a few MB for the whole history) and
# each new digest's commit+tree (no blobs) are pulled.
#
# CHANGELOG_REF overrides the ref to append to (default
# refs/heads/changelog), for trying this out on a disposable ref.
#
# Run from the repository root (e.g. $GITHUB_WORKSPACE); creates and removes
# a "work" subdirectory there to build the branch in.
set -euo pipefail

# Belt-and-suspenders: if a git command ever ends up needing credentials
# this script didn't supply, fail fast with a clear error instead of
# blocking on an interactive prompt that can never be answered here - which
# is what silently ate a full 6-hour job timeout before this was caught.
export GIT_TERMINAL_PROMPT=0

: "${GITHUB_REPOSITORY:?}"
: "${GITHUB_TOKEN:?}"
: "${UPSTREAM_TSV:?}"
CHANGELOG_REF="${CHANGELOG_REF:-refs/heads/changelog}"
upstream="$(cd "$(dirname "$UPSTREAM_TSV")" && pwd)/$(basename "$UPSTREAM_TSV")"
[ -s "$upstream" ] || { echo "$UPSTREAM_TSV is missing or empty" >&2; exit 1; }

BOT_NAME="trivy-db-changelog"
BOT_EMAIL="41898282+github-actions[bot]@users.noreply.github.com"

# actions/checkout's injected credentials are scoped (via includeIf.gitdir:)
# to the outer checkout's own .git dir and its worktrees - "work" below is a
# separate, independent `git init`, so it never inherits them. Without this,
# the final push has no auth at all: over HTTPS that doesn't fail fast, it
# hangs indefinitely waiting on a credential prompt that never arrives,
# until the job's default 6-hour timeout kills it (confirmed: this is
# exactly what happened on both real runs that ever exercised this script -
# zero log output after the env dump, cancelled at the 6h mark each time).
remote="https://x-access-token:${GITHUB_TOKEN}@github.com/${GITHUB_REPOSITORY}"
scripts_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readme="$scripts_dir/../README.md"
dispatcher="$scripts_dir/../changelog-dispatcher.yml"
# The commit actually checked out here (not $GITHUB_SHA, which the runner
# sets from the triggering event and - now that "changelog" is the repo's
# default branch - points there, not at generator, for schedule/dispatch
# runs regardless of this job's own `ref: generator` checkout).
generator_sha="$(git -C "$scripts_dir" rev-parse HEAD)"

for attempt in 1 2 3; do
  rm -rf work && git init -q work
  # Not `( ... ) && exit 0`: that would disable `set -e` inside the subshell.
  set +e
  (
    set -e
    cd work

    # One listing for both, so the tip and the exported digests are consistent.
    git ls-remote "$remote" "$CHANGELOG_REF" 'refs/raw/*' > refs.txt
    tip=$(awk -v ref="$CHANGELOG_REF" '$2 == ref {print $1}' refs.txt)
    sed -n 's#^.*refs/raw/sha256-#sha256:#p' refs.txt > exported.txt

    # The digests on the branch, from its commits' subjects.
    parent=""
    : > chained.txt
    if [ -n "$tip" ]; then
      git fetch -q --filter=tree:0 "$remote" "$CHANGELOG_REF:refs/heads/changelog"
      parent=$(git rev-parse --verify refs/heads/changelog)
      git log --format=%s "$parent" | sed -n 's/^.*@\(sha256:[0-9a-f]*\)$/\1/p' > chained.txt
    fi

    # Sorts the upstream digests into "chain", "held" (exported, but behind
    # the "gap" digest) and "late" (exported, but older than the newest
    # digest on the branch).
    awk '
      FILENAME == ARGV[1] { exported[$1]; next }
      FILENAME == ARGV[2] { chained[$1]; onbranch++; next }
      { digest[++n] = $2; if ($2 in chained) newest = n }
      END {
        for (i = 1; i <= n; i++) {
          d = digest[i]
          if (d in chained) continue
          if (!(d in exported)) { if (i > newest && !gap) gap = d; continue }
          if (i < newest) print "late", d
          else if (gap) { if (!held++) print "gap", gap; print "held", d }
          else print "chain", d
        }
        # A branch none of whose digests are known upstream has no position
        # to append at; everything would look new.
        if (!newest && onbranch) exit 3
      }' exported.txt chained.txt "$upstream" > plan.txt \
      || { echo "can't place $CHANGELOG_REF in the upstream order; not touching it" >&2; exit 1; }

    late=$(awk '$1 == "late" {print $2}' plan.txt)
    if [ -n "$late" ]; then
      echo "::warning::not chained, older than the newest digest on the changelog (needs reexport.sh rebuild):" $late
    fi
    gap=$(awk '$1 == "gap" {print $2}' plan.txt)
    if [ -n "$gap" ]; then
      echo "::warning::holding back $(grep -c '^held ' plan.txt) exported digest(s) until $gap, which comes before them, is exported"
    fi

    digests=()
    refspecs=()
    while read -r digest; do
      digests+=("$digest")
      refspecs+=("refs/raw/${digest/:/-}:refs/raw/${digest/:/-}")
    done < <(awk '$1 == "chain" {print $2}' plan.txt)
    if [ "${#digests[@]}" -eq 0 ]; then
      echo "nothing to chain"
      exit 0
    fi
    echo "chaining ${#digests[@]} digest(s)"

    # noop negotiation: don't offer the changelog commits as "have"s. We don't
    # have their trees, but the server would assume we do and leave out every
    # subtree a new digest shares with them (e.g. an unchanged data-source/);
    # the overlay's mktree below then fails with "entry 'data-source' object
    # ... is unavailable".
    git -c fetch.negotiationAlgorithm=noop fetch -q --filter=blob:none "$remote" "${refspecs[@]}"

    for digest in "${digests[@]}"; do
      ref="refs/raw/${digest/:/-}"
      tree=$(git rev-parse "$ref^{tree}")
      ref_sha=$(git rev-parse "$ref")
      message=$(git log -1 --format=%B "$ref")
      date=$(git log -1 --format=%cI "$ref")
      commit=$(GIT_AUTHOR_NAME="$BOT_NAME" GIT_AUTHOR_EMAIL="$BOT_EMAIL" GIT_AUTHOR_DATE="$date" \
               GIT_COMMITTER_NAME="$BOT_NAME" GIT_COMMITTER_EMAIL="$BOT_EMAIL" GIT_COMMITTER_DATE="$date" \
               git commit-tree "$tree" ${parent:+-p "$parent"} -m "$message" -m "Export-Commit: $ref_sha")
      parent="$commit"
    done

    # Overlay README.md and the dispatcher workflow on top of the last
    # digest's tree: the README for human browsing, the dispatcher so
    # GitHub can still find a workflow here if this branch is ever made
    # the repo's default (see the file header for why one small file is
    # enough).
    #
    # Built via ls-tree/mktree (pure SHA-reference plumbing), not
    # read-tree/update-index/write-tree: the latter, on this branch's
    # blob:none-fetched digest trees, was observed triggering git's
    # promisor remote to lazily re-fetch the *entire* snapshot's blob
    # content on demand (a single-digest run turning into a multi-hundred-
    # thousand-object fetch) - confirmed to be what silently ate the full
    # 6-hour job timeout on every run that ever exercised this script.
    # ls-tree/mktree never touch blob content, so this can't recur.
    blob_readme=$(git hash-object -w "$readme")
    blob_dispatcher=$(git hash-object -w "$dispatcher")
    workflows_tree=$(printf '100644 blob %s\tcron.yml\n' "$blob_dispatcher" | git mktree)
    github_tree=$(printf '040000 tree %s\tworkflows\n' "$workflows_tree" | git mktree)
    tree=$(
      { git ls-tree "$(git rev-parse "$parent^{tree}")"
        printf '100644 blob %s\tREADME.md\n' "$blob_readme"
        printf '040000 tree %s\t.github\n' "$github_tree"
      } | git mktree
    )
    tip=$(GIT_AUTHOR_NAME="$BOT_NAME" GIT_AUTHOR_EMAIL="$BOT_EMAIL" \
          GIT_COMMITTER_NAME="$BOT_NAME" GIT_COMMITTER_EMAIL="$BOT_EMAIL" \
          git commit-tree "$tree" -p "$parent" -m "docs: update changelog README and workflows" -m "Export-Commit: $generator_sha")

    # An empty $tip would make this push a branch *delete*.
    [ -n "$tip" ] || { echo "failed to build the changelog tip" >&2; exit 1; }
    # No --force: if another run pushed first this is rejected, and the next
    # attempt works out what's left to chain from the new tip.
    git push "$remote" "$tip:$CHANGELOG_REF"
  )
  status=$?
  set -e
  [ "$status" -ne 0 ] || exit 0

  echo "attempt $attempt failed, retrying from the current tip..." >&2
done

echo "failed to update the changelog branch after 3 attempts" >&2
exit 1
