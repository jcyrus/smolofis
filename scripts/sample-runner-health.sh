#!/bin/sh
set -eu

# Publish only a fixed state word. The unprivileged panel cannot access Docker.
sample_dir=/run/smolofis-runner-health
state=unknown
if result=$(/usr/bin/docker --host unix:///var/run/docker.sock container ls --all \
    --filter 'name=^/smolofis-gitea-runner$' --format '{{.State}}' 2>/dev/null); then
    case "$result" in
        '') state=absent ;;
        running|created|exited|dead|paused|removing|restarting) state=$result ;;
    esac
fi

sample=$(mktemp "$sample_dir/.state.XXXXXX")
trap 'rm -f "$sample"' EXIT
printf '%s\n' "$state" > "$sample"
chmod 0644 "$sample"
mv -f "$sample" "$sample_dir/state"
