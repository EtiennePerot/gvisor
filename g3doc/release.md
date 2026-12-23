# gVisor Releases

This document has two parts:

-   [Release policy](#release-policy), for users: versions, cadence, where to
    get a release, and the backport policy.
-   [Release process](#release-process), for maintainers: how to make a release,
    and the playbooks to follow.

## Release policy

### Versions

A release has a name of the form `release-<yyyymmdd>.<N>`, for example
`release-20261005.0`.

-   `<yyyymmdd>` is the date (UTC) on which the release was built from the
    `master` branch.
-   `<N>` is the point release number. The first release for a date is `.0`. A
    point release (`.1`, `.2`, ...) adds backported security fixes to the
    release of that date.

Versions are ordered by date, then by point number: `20261005.0` is newer than
`20260928.1`, even if `20260928.1` was published later.

### Cadence

gVisor publishes a new release daily from `master`.

gVisor does not offer long-term support (LTS) releases. Users are expected to
track the newest release, and upgrade promptly. Bug fixes land on `master` and roll out with the next daily release.

### Where to get a release

The Google Cloud Storage release bucket (`gs://gvisor/releases/`) and the apt
repository are the canonical channels. The
[GitHub releases](https://github.com/gvisor/gvisor/releases) page mirrors these
artifacts. See [Installation](./user_guide/install.md) for the channels (latest,
specific release, point release, nightly, and HEAD) and the install commands.

`latest`, the apt `release` suite, and the "Latest" label on GitHub always point
to the highest version. A backport to an older release branch does not affect
them.

Each artifact is accompanied by a `.sha512` file. The GitHub release also
provides `SHA256SUMS` and `SHA512SUMS`. Verify the digest before installing.

### Backport policy

A backport applies a security fix to a published release, producing a point
release (for example `20261005.1`). gVisor backports only security fixes:

-   To the newest release: any security fix. Most users install the latest
    release, so the newest release is always fixed.
-   To an older release: only a fix for an issue that crosses the sandbox
    boundary (see [SECURITY.md][security]), and only for a release date that
    users pin.

gVisor does not backport other bug fixes or new features; these roll out with
the next daily release.

If you pin a release date, use the specific release channel for that date to
receive its backports. A pinned point release (for example `20260928.0`) never
receives backports.

### Security issues and embargoes

Report a vulnerability as described in [SECURITY.md][security].

If a fix is under embargo, it stays private until the disclosure time that the
[embargo policy][embargo-policy] specifies. At that time, the fix merges to
`master`, and point releases are published shortly thereafter, once the builds
complete. The security advisory is published concurrently with the release.

## Release process

This part is for gVisor maintainers.

### Core principles

Daily releases are tagged `release-<yyyymmdd>.0`. Further "point releases" (e.g. `YYYYMMDD.1`, `YYYYMMDD.2`, ...) come from a release branch named `release/<yyyymmdd>`. These branches are cut when a backport is necessary (see [Backports](#backports)).

### Daily release

<!-- mdformat off(no multiline table support in Kramdown) -->

| Step | Who | Result |
| --- | --- | --- |
| 1. Start | Buildkite schedule | A nightly build of the head of `master` in the `release` pipeline |
| 2. Stage | Buildkite, in the **Release** job of the nightly build | Tag `release-<yyyymmdd>.0-staging` on the commit of the nightly build |
| 3. Publish | Buildkite, in the build of the staging tag | Artifacts in `gs://gvisor/releases/`, then tag `release-<yyyymmdd>.0` |
| 4. Mirror | GitHub workflow | GitHub release with the artifacts and release notes |

<!-- mdformat on -->

The schedule is in the settings of the Buildkite `release` pipeline, setting `RELEASE_NIGHTLY=true`.

The **Release** job of the nightly build publishes the nightly channel. Then it
stages the release `release-<yyyymmdd>.0` for the current date (UTC). If the job
fails before that, nothing gets staged.

### Point release

<!-- mdformat off(no multiline table support in Kramdown) -->

| Step | Who | Result |
| --- | --- | --- |
| 1. Cut | A maintainer, with a GitHub workflow | `release/<yyyymmdd>` at the newest release of that date |
| 2. Cherry-pick | A maintainer | Cherry-picks from master, merged to the branch by pull request |
| 3. Stage | A maintainer, with a GitHub workflow | Tag `release-<yyyymmdd>.<N>-staging` on the branch head |
| 4. Publish | Buildkite | Artifacts in `gs://gvisor/releases/`, then tag `release-<yyyymmdd>.<N>` |
| 5. Mirror | GitHub workflow | GitHub release with the artifacts and release notes |

<!-- mdformat on -->

All cherry-picks go to the branch before step 3. After step 3, the branch
changes only for the next point release.

### Backports

A backport applies a fix to a published release to produce a point release, for
example `20260928.1`. Create one only if the [backport policy](#backport-policy)
allows it; otherwise, merge the fix to `master` and let it roll out in the next
daily release.

1.  Always merge the fix to master first. The cherry-pick workflow refuses a
    commit that is not on master.
2.  Backport to the newest release if it does not have the fix.
3.  Backport to an older release only for an issue that crosses the sandbox
    boundary, and only if users pin that date.
4.  For a vulnerability, obey the [embargo](#embargo) rules.

### Embargo

During an embargo, the fix stays private until the disclosure time. The
[embargo policy][embargo-policy] specifies which issues are under embargo, the
time limits, and who gets the fix before the disclosure time. GitHub supplies
the private workspace (a draft security advisory and its temporary private
fork), and gVisor uses it.

Before the disclosure time:

-   Do the work only in the private fork of the advisory.
-   Do not push a branch, open a pull request, or run a release workflow in
    `gvisor/gvisor`. All of these are public.

At the disclosure time:

1.  Merge the fix from the advisory to master.
2.  Backport the fix and stage the releases
    ([Playbook C](#playbook-c-security-backport)).
3.  Publish the advisory when the release is published.

The fix becomes public immediately upon merging to `master`. The release follows
several hours later because artifact builds take time. Be sure to notify the
reporter about this gap when coordinating disclosure timing.

Only repository admins and security managers can create advisories. Ensure
release maintainers are granted the security manager role.

### Playbook A: GitHub Actions

Start each workflow from **Actions → *workflow name* → Run workflow**. Each
procedure gives the **Use workflow from** branch.

#### A1. Cut

Do this step only if `release/<yyyymmdd>` does not yet exist.

1.  Open **Cut Release Branch**.
2.  Set **Use workflow from** to `master`.
3.  In `date`, enter the `<yyyymmdd>` of the release.
4.  Click **Run workflow**.
5.  Make sure that the run summary shows `Cut release/<yyyymmdd> at
    release-<yyyymmdd>.<N>`.

#### A2. Cherry-pick

1.  Merge each fix to master first.
2.  Open **Cherry-pick to Release Branch**.
3.  Set **Use workflow from** to `master`. A run from another branch fails.
4.  In `branch`, enter `release/<yyyymmdd>`.
5.  In `commits`, enter the master commits, oldest first, separated by spaces.
6.  Click **Run workflow**. Open the pull request link in the run summary.
7.  Review the pull request and merge it. Use "Create a merge commit" or "Rebase
    and merge", not "Squash and merge".
8.  If a commit has conflicts, the run stops and lists the files. Do that
    cherry-pick by hand ([B2](#b2-cherry-pick)).

#### A3. Stage

1.  Make sure that all cherry-pick pull requests are merged.
2.  Open **Stage Release**.
3.  Set **Use workflow from** to `release/<yyyymmdd>`.
4.  In `version`, enter the next point version, for example `<yyyymmdd>.1`.
5.  Click **Run workflow**.

#### A4. Verify the publish

1.  Open
    `https://buildkite.com/gvisor/release/builds?branch=release-<version>-staging`.
    Make sure that the build started. If it did not, see
    [Troubleshooting](#troubleshooting).
2.  When the build passes, make sure that:
    -   The tag `release-<version>` exists, and the staging tag does not.
    -   `https://storage.googleapis.com/gvisor/releases/release/<version>/x86_64/gvisor.tar.zstd`
        exists. Do the same check for `aarch64`.
    -   The **Release Mirror** run passed, and the GitHub release exists.
    -   If this is the highest version, the GitHub release has the "Latest"
        label.

### Playbook B: Command line

Use this playbook only if GitHub Actions is not available. You must have push
access to `gvisor/gvisor`, and `origin` must point to it. These steps do not run
the workflow checks, so do each check yourself.

```bash
git fetch origin --tags
date=20261005            # The date of the release.
version="${date}.1"      # The next point version.
```

#### B1. Cut

Do this step only if `release/${date}` does not exist.

```bash
tag="$(git tag -l "release-${date}.*" --sort=-v:refname |
  awk '/^release-[0-9]+\.[0-9]+$/ && !n++')"
git push origin "refs/tags/${tag}^{commit}:refs/heads/release/${date}"
```

#### B2. Cherry-pick

You can push the cherry-pick branch to your fork.

```bash
git switch -c "cherry-pick/${date}-<topic>" "origin/release/${date}"
git cherry-pick -x <sha>                      # Add "-m 1" for a merge commit.
git push <your-remote> HEAD
gh pr create --repo gvisor/gvisor --base "release/${date}" \
  --head "<you>:cherry-pick/${date}-<topic>"
```

Get a review, then merge the pull request.

#### B3. Stage

```bash
git fetch origin --tags
commit="$(git rev-parse "origin/release/${date}")"

# Check. It prints STOP if it fails.
released="$(git tag --points-at "${commit}" -l 'release-*' |
  grep -v -- '-staging$')"
[[ -z "${released}" ]] ||
  echo "STOP: ${commit} is already released."
```

Run the next commands only if the check did not print `STOP`:

```bash
echo "Release ${version}" >/tmp/msg
tools/tag_release.sh "${commit}" "${version}" /tmp/msg
```

This is the same as `make tag RELEASE_COMMIT="${commit}"
RELEASE_NAME="${version}" RELEASE_NOTES=/tmp/msg`.

#### B4. Verify

Do the steps in [A4](#a4-verify-the-publish).

### Playbook C: Security backport

Follow this playbook only when the [backport policy](#backport-policy) allows
it. For an embargoed fix, start at the disclosure time.

1.  Merge the fix to master.
2.  If the **Release** job of the nightly build is in progress, wait until it
    ends. If a daily release has a staging tag, wait until that release is
    published or the tag is deleted.
3.  Find the releases that need the fix:
    -   The newest release.
    -   Older releases, only for an issue that crosses the sandbox boundary, and
        only if users pin them.
4.  For each release, do [A1](#a1-cut) if it has no branch. Then do
    [A2](#a2-cherry-pick) and merge the pull request. If the branch already has
    the fix, the cherry-pick run stops with "already on release/...".
5.  For each branch, do [A3](#a3-stage) with the next point version, for example
    `20261005.1`. You can stage the branches in any order.
6.  For each release, do [A4](#a4-verify-the-publish). Only the highest version
    gets `latest` and the "Latest" label.
7.  Publish the security advisory.

### Troubleshooting

<!-- mdformat off(no multiline table support in Kramdown) -->

| Symptom | Cause | Action |
| --- | --- | --- |
| Daily release: the nightly build staged no release | The **Release** job failed, or a release tag contains the commit or has the date | Read the log of the **Release** job of the nightly build. If the job failed, start a nightly build. |
| Daily release: the staging tag has no build | The webhook did not start a build for the tag | Delete the staging tag (`git push --delete origin release-<yyyymmdd>.0-staging`); it prevents another release of its commit and of its date. Then start a nightly build. |
| Daily release: the build of the staging tag failed, and the release tag does not exist | A build or upload error | If the build failed after its upload to the bucket, or because of an infrastructure error, retry its failed job. If not, make sure that no job of the build is in progress (cancel the build if necessary), then do the action of the row above. |
| "Workflow does not exist or does not have a `workflow_dispatch` trigger in this branch" | The selected branch does not contain the workflow | Add the release workflow files to the branch, or use [Playbook B](#playbook-b-command-line). |
| Cherry-pick: the form has no `branch` field, or the run fails with `Branch "..." is not allowed to deploy to release-bot` or `The GVISOR_BOT_TOKEN secret is not set` | The run started from a release branch, or the `release-bot` environment does not have the secret | Set **Use workflow from** to `master`, and enter the release branch in `branch`. Do not add a repository secret. |
| Stage: `already released as ...` | There is no new commit since the last release | Merge the cherry-pick pull request first. |
| Point release: no Buildkite build after stage | The webhook did not start a build for the tag | Examine the Buildkite webhook. As a fallback, do [B3](#b3-stage). |
| Point release: the Buildkite build failed | A build or upload error | Fix the problem. Then stage again with the same version. This replaces the staging tag. |
| Release Mirror failed | The artifacts were late, or a network error occurred | Run **Release Mirror** again with the tag. |

<!-- mdformat on -->

### Restrictions

-   Do not delete or move a published `release-*` tag.
-   Do not use `gh release delete --cleanup-tag`.
-   Do not run a release workflow or open a public pull request for an embargoed
    fix before the disclosure time.
-   Do not backport a fix that is not a security fix.
-   Do not use another release process at the same time as this one.

[security]: https://github.com/gvisor/gvisor/blob/master/SECURITY.md
[embargo-policy]: https://github.com/gvisor/gvisor/blob/master/SECURITY.md#embargo-policy
