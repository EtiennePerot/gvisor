#!/bin/bash

# Copyright 2026 The gVisor Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Makes the release tag appear on GitHub only after the artifacts are uploaded.
#
# In the build of a staging tag (BUILDKITE_TAG):
#   stage    adds release-<name> to the local checkout, before the build.
#   publish  pushes release-<name> to GitHub, after the upload.
#
# In the build of a branch:
#   stage    removes the tags at HEAD from the local checkout.
#   publish  does nothing, except in the nightly build (RELEASE_NIGHTLY=true):
#            it pushes the staging tag of release-<UTC date>.0 at HEAD, which
#            starts the build of that release.

set -euo pipefail

# The digits of the patterns are ASCII digits only.
export LC_ALL=C

declare -r repo_url='https://github.com/gvisor/gvisor.git'

# Holds the tag object between the two modes. Outside refs/tags, so it reaches
# neither `git describe` nor tools/make_release.sh.
declare -r staged_ref='refs/gvisor/staged-release-tag'

declare -r date_file="$(git rev-parse --git-path gvisor-daily-release-date)"

usage() {
  echo "usage: $0 <stage|publish>" >&2
  exit 1
}

if [[ "$#" -ne 1 || ! "$1" =~ ^(stage|publish)$ ]]; then
  usage
fi

github_login() {
  gh auth login --with-token <"${HOME}/.github-token"
  gh auth setup-git
}

# Pushes the staging tag of release-<UTC date>.0 at HEAD.
stage_daily_release() {
  local -r fetched='refs/gvisor/fetched'
  git fetch --no-tags --prune "${repo_url}" \
    "+refs/heads/master:${fetched}/master" \
    "+refs/tags/release-*:${fetched}/tags/release-*"
  if ! git merge-base --is-ancestor HEAD "${fetched}/master"; then
    echo "error: the commit being built is not on master." >&2
    exit 1
  fi
  local date names malformed containing dated later
  date="$(<"${date_file}")"
  names="$(git for-each-ref --format='%(refname:lstrip=4)' "${fetched}/tags")"
  malformed="$(sed -E '/^release-20[0-9]{6}\.[0-9]+(-staging)?$/d' \
    <<<"${names}")"
  if [[ -n "${malformed}" ]]; then
    echo "error: these tags do not have the name of a release:" >&2
    echo "${malformed}" >&2
    exit 1
  fi
  containing="$(git for-each-ref --format='%(refname:lstrip=4)' \
    --contains HEAD "${fetched}/tags")"
  dated="$(awk -F '[-.]' -v date="${date}" '$2 == date' <<<"${names}")"
  later="$(awk -F '[-.]' -v date="${date}" '$2 > date' <<<"${names}")"
  if [[ -n "${later}" ]]; then
    echo "error: these release tags have a date after today:" >&2
    echo "${later}" >&2
    exit 1
  fi
  if [[ -n "${containing}${dated}" ]]; then
    echo "Nothing to release. Release tags that contain the commit:" >&2
    echo "${containing:-(none)}" >&2
    echo "Release tags with the date of today:" >&2
    echo "${dated:-(none)}" >&2
    return
  fi
  local -r tag="release-${date}.0"
  github_login
  git -c user.name='gVisor bot' -c user.email='gvisor-bot@google.com' \
    tag -a -m "Release ${date}.0" "${tag}"
  # Fail if another build pushed the staging tag first.
  git push --no-follow-tags "${repo_url}" \
    "refs/tags/${tag}:refs/tags/${tag}-staging"
  git tag -d "${tag}"
  echo "Staged ${tag}; its build is at" \
    "https://buildkite.com/gvisor/release/builds?branch=${tag}-staging" >&2
}

if ! [[ "${RELEASE_NIGHTLY:-}" =~ ^(true|false)?$ ]]; then
  echo "error: RELEASE_NIGHTLY is not true or false: ${RELEASE_NIGHTLY}" >&2
  exit 1
fi
declare -r staging_tag="${BUILDKITE_TAG:-}"
if [[ -z "${staging_tag}" ]]; then
  if [[ "$1" == "stage" ]]; then
    git tag --points-at HEAD | xargs -r -d '\n' git tag -d --
    date -u +%Y%m%d >"${date_file}"
  elif [[ "${RELEASE_NIGHTLY:-}" == "true" ]]; then
    stage_daily_release
  else
    echo "Not a staged release build; nothing to do." >&2
  fi
  exit 0
fi
if ! [[ "${staging_tag}" =~ ^release-20[0-9]{6}\.[0-9]+-staging$ ]]; then
  echo "error: ${staging_tag} is not a staging tag." >&2
  exit 1
fi
if [[ "${RELEASE_NIGHTLY:-}" == "true" ]]; then
  echo "error: the build of a staging tag cannot be a nightly build." >&2
  exit 1
fi
declare -r tag="${staging_tag%-staging}"

# The object "${tag}" names in the remote; empty if it does not exist.
published_object() {
  git ls-remote "${repo_url}" "refs/tags/${tag}" | head -n 1 | cut -f1
}

# Keeps `git describe` unambiguous on later builds.
delete_staging_tag() {
  if git ls-remote --exit-code "${repo_url}" \
      "refs/tags/${staging_tag}" >/dev/null; then
    git push --delete "${repo_url}" "refs/tags/${staging_tag}"
  fi
}

case "$1" in
  stage)
    git fetch --no-tags --force "${repo_url}" \
      "refs/tags/${staging_tag}:${staged_ref}"
    git tag -d "${staging_tag}" || true
    if [[ "$(git rev-parse "${staged_ref}^{}")" != "$(git rev-parse HEAD)" ]]; then
      echo "error: ${staging_tag} does not name the commit being built." >&2
      exit 1
    fi
    git tag -f "${tag}" "${staged_ref}^{}"
    # Fail now rather than after the build. The same object means a retry.
    declare -r published="$(published_object)"
    if [[ -n "${published}" && "${published}" != "$(git rev-parse "${staged_ref}")" ]]; then
      echo "error: ${tag} already exists and names something else." >&2
      # Nothing will ever publish this staging tag, so don't leave it behind.
      github_login
      delete_staging_tag
      exit 1
    fi
    ;;

  publish)
    github_login
    # Pushes the tag unless it is already published.
    if [[ "$(published_object)" != "$(git rev-parse "${staged_ref}")" ]]; then
      git push "${repo_url}" "${staged_ref}:refs/tags/${tag}"
    fi
    delete_staging_tag
    ;;

  *)
    usage
    ;;
esac
