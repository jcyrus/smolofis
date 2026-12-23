#!/usr/bin/env bash
# Fails when the images config/docker/docker-compose.yml runs differ from the
# ones scripts/build-image.sh preloads into the image. Dependabot updates only
# the compose file, so this keeps the preload list in step.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
compose="${root}/config/docker/docker-compose.yml"
build="${root}/scripts/build-image.sh"

running="$(sed -nE 's/^[[:space:]]+image:[[:space:]]*"?([^"[:space:]]+)"?.*/\1/p' "${compose}" | sort -u)"
preloaded="$(sed -n '/DOCKER_STACK_IMAGES=(/,/)/p' "${build}" | sed -nE 's/^[[:space:]]+"([^"]+)".*/\1/p' | sort -u)"

if [[ -z ${running} || -z ${preloaded} ]]; then
    echo "check-image-pins: could not read the image lists" >&2
    exit 1
fi

missing="$(comm -23 <(printf '%s\n' "${running}") <(printf '%s\n' "${preloaded}"))"
if [[ -n ${missing} ]]; then
    while IFS= read -r image; do
        echo "check-image-pins: ${image} runs in docker-compose.yml but build-image.sh does not preload it" >&2
    done <<< "${missing}"
    echo "check-image-pins: update DOCKER_STACK_IMAGES in scripts/build-image.sh to match" >&2
    exit 1
fi
echo "check-image-pins: $(wc -l <<< "${running}" | tr -d ' ') stack images match the preload list"
