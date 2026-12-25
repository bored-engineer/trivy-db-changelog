# trivy-db-changelog

A readable, diffable history of
[`aquasecurity/trivy-db`](https://github.com/aquasecurity/trivy-db), the
vulnerability database behind the [Trivy](https://github.com/aquasecurity/trivy)
scanner.

See also [`grype-db-changelog`](https://github.com/bored-engineer/grype-db-changelog),
the same treatment for [Grype](https://github.com/anchore/grype)'s vulnerability
database.

## Why

Trivy pulls its database as a single OCI image,
`ghcr.io/aquasecurity/trivy-db`, rebuilt every 6 hours. Each build overwrites
the last: there's no history, and the on-disk format is a [bbolt](https://github.com/etcd-io/bbolt)
database with several space-saving encodings (enum ints instead of names,
index lookups instead of inlined strings) that make it awkward to read or
diff directly. So there's no way to answer ordinary questions like "when did
this CVE's severity change", "what did Trivy know about this advisory last
week", or "did a scan result change because the vulnerability data changed
underneath it" — all useful when debugging a scanner finding or auditing
upstream's data quality, and all invisible once the next build lands.

This repo re-exports every build of that database, decoded into one
human-readable YAML file per vulnerability record, as real git history: one
commit per historical build, that you can `git log`, `git diff`, and `git
blame` like any other codebase.

## Example: tracing Java4Shell (CVE-2026-114938)

[Java4Shell](https://calif.io/java4shell) — a pre-auth memory-corruption bug
in OpenJDK's Base64 decoder — is a good illustration of what that actually
buys you: a timeline of who shipped a fix and when, straight from real
history instead of cross-referencing a dozen separate trackers.

```console
$ git log --first-parent --diff-filter=A --format='%cI' changelog -- vulnerability/CVE-2026-114938.yaml
2026-11-18T07:15:21Z
$ git log --first-parent -S'FixedVersion' --format='%cI' changelog -- 'os/debian 12/openjdk-17/CVE-2026-114938.yaml'
2026-11-19T19:04:59Z
```

The second command searches for `FixedVersion` rather than for the file being
added, because the two can differ: Debian and Ubuntu were first listed with an
empty record (`{}`: affected, no fix yet) and only gained a fixed version in a
later build.

| First build (UTC)     | What changed in trivy-db |
|-----------------------|------|
| 2026-11-17            | *Disclosed publicly by [Calif](https://calif.io/java4shell); [CVE-2026-114938](https://www.tenable.com/blog/java4shell-cve-2026-114938-frequently-asked-questions-about-openjdk-rce-vulnerability) assigned* |
| 2026-11-18T07:15:21Z  | CVE added with severity `UNKNOWN`; Debian 11–14 listed as affected, no fix |
| 2026-11-18T19:07:09Z  | Severity raised to `CRITICAL` (Red Hat CVSS 9.8); **Alpine** 3.24 and edge fixed; Red Hat Enterprise Linux 8 and 9 listed as affected, no fix |
| 2026-11-19T01:05:40Z  | **Alpine** 3.23 fixed; Ubuntu listed as affected, no fix |
| 2026-11-19T07:06:49Z  | **Ubuntu** (18.04 ESM through 26.10), **Wolfi**, **Chainguard** and **Amazon Linux 2023** fixed; **Red Hat**'s first advisory, for `java-25-openjdk` (RHSA-2026:100571) |
| 2026-11-19T13:02:29Z  | **Debian 13** (DSA-6639-1, DSA-6640-1), **Amazon Linux 2** and **openSUSE Tumbleweed** fixed |
| 2026-11-19T19:04:59Z  | **Debian 12** (DLA-4917-1) fixed; **Red Hat** `java-17-openjdk` (RHSA-2026:100563, RHSA-2026:100564) and `java-21-openjdk` (RHSA-2026:100567) fixed |
| 2026-11-20T01:04:07Z  | **AlmaLinux** 8, 9 and 10 and **Oracle Linux** 8 and 9 fixed |
| 2026-11-20T13:11:33Z  | **Rocky Linux 8** fixed |
| 2026-11-20T18:59:53Z  | **Oracle Linux 10** fixed |
| 2026-11-21T13:02:47Z  | **SUSE Linux Enterprise** 15.4 through 15.7 fixed |
| 2026-11-23T13:07:53Z  | First **openSUSE Leap** 16.0 and 16.1 fixes (`java-17-openjdk`) |
| 2026-11-26T13:14:47Z  | **SUSE Linux Enterprise 16.1** fixed; 16.0 followed over the next two days |
| 2026-12-02T19:16:36Z  | **Photon OS 5.0** `openjdk21` fixed |
| 2026-12-06T01:12:45Z  | **Debian 14** `openjdk-21` fixed |

As of the 2026-12-23T07:13:21Z build, Debian 11's `openjdk-17` and Debian 14's
`openjdk-25` were still listed without a fix, and Rocky Linux 9 and 10 had no
entry for this CVE at all.

Not every vendor's records are filed under the CVE ID. Red Hat's are renamed
once a fix ships: `os/Red Hat/java-17-openjdk/CVE-2026-114938.yaml` was deleted
in the same build that added the `RHSA-*.yaml` files listing the CVE inside
them. SUSE's and openSUSE's are filed under the advisory ID from the start, with
the CVE named in the matching `vulnerability/SUSE-SU-*.yaml` or
`vulnerability/openSUSE-SU-*.yaml` record. For those, look at the package's
directory instead of a single file:

```console
$ git log --first-parent --name-status changelog -- 'os/Red Hat/java-17-openjdk/'
```

## How it works

- **[`cmd/export`](../cmd/export)** downloads one digest of the trivy-db
  image, opens the bbolt database inside it, and walks every bucket,
  resolving the space-saving encodings back into plain values (severity
  names instead of enum ints, inlined CPE strings instead of index lookups,
  etc.) so the output reads the same as the advisory data it came from. It
  prints a [`git fast-import`](https://git-scm.com/docs/git-fast-import)
  stream rather than writing files directly, resetting `refs/raw/<digest>`
  to a fresh orphan commit with one YAML file per record.
  The changelog has to check out cleanly on case-insensitive filesystems
  (the macOS and Windows defaults), so path segments are case-normalized
  (CVE IDs uppercased, package names lowercased) and any two leaves that
  still differ only by case are merged into one file instead of silently
  overwriting each other on checkout. The stream ends with `done`, so a
  failed export never commits a truncated snapshot.
- **[`cron.yml`](workflows/cron.yml)** runs every 6 hours (offset to land
  after upstream's own build), diffs the digests upstream has published
  against the `refs/raw/*` refs already exported, and runs
  **[`export.yml`](workflows/export.yml)** for whatever's missing, in
  parallel, up to a per-run cap. `workflow_dispatch` inputs let you widen
  that cap or restrict it to a date range, which is how the initial backfill
  of upstream's history was done.
- **[`update-changelog.sh`](scripts/update-changelog.sh)** then chains each
  newly-exported digest onto the **`changelog`** branch: a linear history
  that reuses the exact snapshot tree from each `refs/raw/<digest>` commit
  (no re-fetching or re-parsing), just re-parented in chronological order.
  That's what turns a pile of disconnected per-digest snapshots into an
  actual changelog you can run `git log -p` or `git diff HEAD~5` against.

## Branches

- **`changelog`** — **the repository's default branch.** The same snapshots
  as `refs/raw/<digest>`, chained into one browsable history. This README
  and a thin `.github/workflows/cron.yml` are overlaid onto its tip on every
  update (see that file's header) so the branch stays self-explanatory, and
  so GitHub can still find a workflow here now that this is the default
  branch — that workflow just forwards to the real one on `generator` via a
  ref-pinned reusable workflow call
  ([`changelog-dispatcher.yml`](changelog-dispatcher.yml)), so it never
  needs to be kept in sync with actual job logic changes.
- **`generator`** — this code: the exporter, the cron automation, and this
  README. Not the default branch, but everything above actually lives here.
- **`refs/raw/<digest>`** — one orphan commit per exported digest, exactly
  as `cmd/export` produced it. The source of truth; `changelog` is derived
  from these and can always be rebuilt from them.
