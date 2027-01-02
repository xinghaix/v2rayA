#!/usr/bin/env bash

set -euo pipefail

root_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
version="${1:-$(git -C "$root_dir" describe --tags --always --dirty)}"
web_dir="$root_dir/service/server/router/web"

resolve_repo_url() {
  if [[ -n "${VITE_REPO_URL:-}" ]]; then
    printf '%s' "$VITE_REPO_URL"
    return
  fi
  local remote
  remote="$(git -C "$root_dir" remote get-url origin 2>/dev/null || true)"
  case "$remote" in
    https://*|http://*)
      local scheme="${remote%%://*}"
      local rest="${remote#*://}"
      rest="${rest#*@}"
      rest="${rest%.git}"
      printf '%s://%s' "$scheme" "${rest%/}"
      ;;
    git@*:*/*)
      local host="${remote#git@}"
      host="${host%%:*}"
      local repo_path="${remote#*:}"
      repo_path="${repo_path%.git}"
      printf 'https://%s/%s' "$host" "${repo_path#/}"
      ;;
    ssh://*/*)
      local rest="${remote#ssh://}"
      rest="${rest#*@}"
      rest="${rest%.git}"
      printf 'https://%s' "${rest%/}"
      ;;
  esac
}

repo_url="$(resolve_repo_url)"

yarn --cwd "$root_dir/gui" --check-files
if [[ -n "$repo_url" ]]; then
  VITE_REPO_URL="$repo_url" yarn --cwd "$root_dir/gui" build
else
  yarn --cwd "$root_dir/gui" build
fi

rm -rf "$web_dir"
mkdir -p "$web_dir"
cp -a "$root_dir/web/." "$web_dir/"
if [[ -d "$web_dir/static" ]]; then
  find "$web_dir/static" -type f -name '*.gz' -exec sh -c 'for gz; do rm -f "${gz%.gz}"; done' _ {} +
fi

(
  cd "$root_dir/core"
  CGO_ENABLED=0 go build -trimpath \
    -o "$root_dir/v2raya_core" \
    -ldflags="-X main.Version=$version -s -w" \
    ./main
)

(
  cd "$root_dir/service"
  CGO_ENABLED=0 go build -trimpath \
    -o "$root_dir/v2raya" \
    -ldflags="-X github.com/v2rayA/v2rayA/conf.Version=$version -s -w"
)
