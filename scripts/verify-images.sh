#!/usr/bin/env bash
# Check the locally built ARTEX images for the known implant indicators.
#
# Usage:
#   scripts/verify-images.sh [--source-only] [--allow-missing]
#
#   --source-only    only check the compose files and Dockerfiles, not images
#   --allow-missing  skip an image that is not built instead of failing
#   -h, --help       show this help
#
# In November 2026 prebuilt images published under two Docker Hub accounts
# carried a login backdoor that the GitHub source did not contain (see
# failsafe-security/artex, UPSTREAM.md). This script complements
# scripts/verify.sh, which checks the source: it copies each image's binary out
# with `docker create` + `docker cp` (the image is never run), searches it for
# the indicators, and prints its SHA-256 and the image ID so a build can be
# recorded. Image names follow the compose defaults and their env overrides.
#
# Adapted from the `make verify` target of FailSafe ARTEX (AGPL-3.0).
set -euo pipefail
cd "$(dirname "$0")/.."

usage() { sed -n '2,9p' "$0" | sed 's/^# \?//'; }

SOURCE_ONLY=0
ALLOW_MISSING=0
while [ $# -gt 0 ]; do
  case "$1" in
    --source-only) SOURCE_ONLY=1; shift ;;
    --allow-missing) ALLOW_MISSING=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done

# Indicators of the image-only implant: its function name and the two
# publishing accounts. Kept split so this file does not match itself.
MARKERS=("verify""Captcha" "tomic""dd" "congdong""linux")

FAILED=0
fail() { printf 'FAIL: %s\n' "$*" >&2; FAILED=1; }

printf '==> compose files and Dockerfiles\n'
mapfile -t deploy_files < <(git ls-files 'docker-compose*.yml' 'Dockerfile*' 'install.sh' 'update.sh' 'start.sh')
for m in "${MARKERS[@]}"; do
  if hits=$(grep -n -i -F -- "$m" "${deploy_files[@]}"); then
    fail "indicator '$m' referenced in deployment files:"
    printf '%s\n' "$hits" >&2
  fi
done
# Every ARTEX service must build from this checkout: an `image:` without a
# `build:` would pull whatever that name holds on the registry. Upstream's
# registry overlay is kept for syncs and only warned about; verify those images
# with ARTEX_IMAGE=ghcr.io/... (and the other *_IMAGE variables) after a pull.
PREBUILT_WARN_ONLY=" docker-compose.ghcr.yml "
for f in $(git ls-files 'docker-compose*.yml'); do
  if ! out=$(awk '
    /^  [A-Za-z0-9_.-]+:[[:space:]]*$/ { flush(); svc=$1; sub(":", "", svc); img=""; built=0; next }
    /^[^ #]/ { flush(); svc="" ; next }
    svc != "" && /^    image:/ { img=$2 }
    svc != "" && /^    build:/ { built=1 }
    function flush() {
      if (svc ~ /^artex/ && img != "" && !built) { printf "%s: service %s uses image %s without build\n", FILENAME, svc, img; bad=1 }
      svc=""; img=""; built=0
    }
    END { flush(); exit bad }
  ' "$f"); then
    printf '%s\n' "$out" >&2
    case "$PREBUILT_WARN_ONLY" in
      *" $f "*) printf 'warning: %s pulls prebuilt images; check them before use\n' "$f" >&2 ;;
      *) fail "$f pulls a prebuilt ARTEX image" ;;
    esac
  fi
done
[ "$FAILED" -eq 0 ] && printf 'ok\n'

if [ "$SOURCE_ONLY" -eq 1 ]; then
  [ "$FAILED" -eq 0 ] || exit 1
  exit 0
fi

command -v docker >/dev/null 2>&1 || { echo "missing prerequisite: docker" >&2; exit 127; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

# image|binary path inside the image
IMAGES=(
  "${ARTEX_IMAGE:-artex:local}|/app/artex"
  "${ARTEX_WORKER_IMAGE:-artex-worker:local}|/usr/local/bin/artex-exec-wrap"
  "${ARTEX_RUNNER_IMAGE:-artex-runner:local}|/usr/local/bin/artex-runner"
  "${ARTEX_EGRESS_PROXY_IMAGE:-artex-egress-proxy:local}|/usr/local/bin/artex-egress-proxy"
)

for entry in "${IMAGES[@]}"; do
  image=${entry%%|*}
  binary=${entry#*|}
  printf '\n==> %s (%s)\n' "$image" "$binary"
  if ! image_id=$(docker image inspect "$image" --format '{{.Id}}' 2>/dev/null); then
    if [ "$ALLOW_MISSING" -eq 1 ]; then
      printf 'skipped: image not built\n'
      continue
    fi
    fail "$image is not built (build it, or pass --allow-missing)"
    continue
  fi
  cid=$(docker create --network none "$image" /bin/true)
  out="$tmp/$(printf '%s' "$image" | tr -c 'A-Za-z0-9._-' '_')"
  if ! docker cp "$cid:$binary" "$out" >/dev/null; then
    docker rm -f "$cid" >/dev/null
    fail "$image: $binary not found"
    continue
  fi
  docker rm -f "$cid" >/dev/null
  for m in "${MARKERS[@]}"; do
    status=0
    grep -a -q -i -F -- "$m" "$out" || status=$?
    case "$status" in
      0) fail "$image: indicator '$m' found in $binary" ;;
      1) printf 'absent: %s\n' "$m" ;;
      *) fail "$image: could not search $binary (grep exit $status)" ;;
    esac
  done
  printf 'sha256: %s\n' "$(sha256sum "$out" | awk '{print $1}')"
  printf 'image id: %s\n' "$image_id"
done

printf '\n'
if [ "$FAILED" -ne 0 ]; then
  printf 'image verification FAILED\n' >&2
  exit 1
fi
printf 'image verification passed\n'
