#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

# One command for L2 / L3 verification (see the Verification levels in the global conventions).
#
#   scripts/verify.sh        L2: go vet, go test, web type check and lint, community build
#   scripts/verify.sh full   L3: L2 plus the community tests, the web build and, when SMOKE_URL is set, scripts/smoke.mjs
#
# For L1 run only the related tests yourself, e.g. `go test ./server/service/`.
set -euo pipefail
cd "$(dirname "$0")/.."

level="${1:-}"
step() { printf '\n== %s\n' "$*"; }

# TestExec is an upstream next-terminal test that needs Linux (/etc/resolv.conf, /tmp).
# It runs as usual on Linux and in Docker.
skip=()
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) skip=(-skip '^TestExec$') ;; esac

# main_ee.go only exists in the enterprise source tree
tags=(); [ -f main_ee.go ] && tags=(-tags ee)

step "go vet";          go vet "${tags[@]}" ./...
# -p 1: license tests count rows in the shared test database, and other
# packages write to it when they run in parallel.
step "go test";         go test "${tags[@]}" -p 1 "${skip[@]}" ./...
step "web type check";  (cd web-next && npx tsc -b)
step "web lint";        (cd web-next && npm run lint --silent)

if [ -f main_ee.go ]; then
  step "community";     if [ "$level" = "full" ]; then scripts/check-ce.sh; else scripts/check-ce.sh build; fi
fi

if [ "$level" = "full" ]; then
  step "web build";     (cd web-next && npx vite build)
  if [ -n "${SMOKE_URL:-}" ]; then
    step "smoke $SMOKE_URL"; node scripts/smoke.mjs
  else
    echo "skipped smoke: set SMOKE_URL and SMOKE_PASSWORD to run it against a running instance"
  fi
fi

printf '\nverify %s: ok\n' "${level:-L2}"
