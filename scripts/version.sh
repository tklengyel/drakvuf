#!/bin/sh
# Same format as the version string in meson.build:
# <project version>-<main height>-<commit hash>, with "unknown" for what can't be found
version=$(head -n2 meson.build | tail -1 | awk '{ print $3 }' | awk -F"'" '{ print $2 }')
main_height=unknown
commit_hash=unknown

# Only a repository of this source tree, not one that a tarball was unpacked into
if [ "$(git rev-parse --show-prefix 2>/dev/null)" = "" ] && git rev-parse --git-dir >/dev/null 2>&1
then
    commit_hash=$(git rev-parse --short HEAD 2>/dev/null) || commit_hash=unknown
    # Number of main commits up to the merge-base of HEAD with origin/main (not known in a shallow clone)
    if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = "false" ] &&
        merge_base=$(git merge-base HEAD origin/main 2>/dev/null)
    then
        main_height=$(git rev-list --count "$merge_base" 2>/dev/null) || main_height=unknown
    fi
fi

echo "$version-$main_height-$commit_hash"
