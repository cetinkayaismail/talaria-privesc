#!/usr/bin/env bash
# ==============================================================================
# Talaria — Decision D4 Tier-2 / Tier-3 Scripted Lab E2E Runner (T0.7.5, T0.7.6)
# ==============================================================================
# Single command that builds the isolated Docker lab image (`Dockerfile.lab`),
# executes full root (T0.7.1) and unprivileged user (T0.7.2) scans across two
# consecutive runs (T0.7.3), checks 0600 report permissions (T0.7.4) and 3-run
# median scan wall time (T0.6.4), normalizes outputs via `internal/testutil`,
# and diffs against `testdata/lab_e2e/`.
#
# Usage:
#   ./scripts/lab_e2e.sh            # Run E2E lab diff against stored baselines
#   ./scripts/lab_e2e.sh --update   # Record/refresh stored baselines

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

UPDATE_FLAG=""
if [[ "${1:-}" == "--update" || "${1:-}" == "-update" ]]; then
    UPDATE_FLAG="-update"
fi

if ! command -v docker >/dev/null 2>&1; then
    echo "[-] Error: docker is required to run scripts/lab_e2e.sh (D4 Tier 2)" >&2
    exit 1
fi

IMAGE_TAG="${TALARIA_LAB_IMAGE:-talaria-lab:e2e}"
if [[ "${TALARIA_LAB_SKIP_BUILD:-0}" != "1" ]]; then
    echo "[*] Building Docker lab image ($IMAGE_TAG) from Dockerfile.lab..."
    docker build -f Dockerfile.lab -t "$IMAGE_TAG" .
fi

CAPTURE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/talaria-lab-e2e.XXXXXX")"
trap 'rm -rf "$CAPTURE_DIR"' EXIT
chmod 0777 "$CAPTURE_DIR"

echo "[*] Running consecutive root & non-root E2E scans inside isolated container..."
docker run --rm \
    --entrypoint /bin/bash \
    --hostname talaria-lab \
    -v "${CAPTURE_DIR}:/var/cache/talaria-e2e" \
    "$IMAGE_TAG" -c '
set -e
sed "/^# Execute command as unprivileged user/,\$d" /usr/local/bin/entrypoint.sh | bash >/dev/null 2>&1
OUT=/var/cache/talaria-e2e
chmod 1777 "$OUT"

# T0.6.4: 3-run full scan wall-time measurement
: > "$OUT/walltimes.txt"
for i in 1 2 3; do
  rm -f "$OUT/work.out"
  python3 -c "
import subprocess, time
t0 = time.monotonic()
subprocess.run([\"/usr/local/bin/talaria\", \"--scan\", \"all\", \"--format\", \"json\", \"-o\", \"/var/cache/talaria-e2e/work.out\"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
print(f\"{time.monotonic() - t0:.4f}\")
" >> "$OUT/walltimes.txt"
done

# T0.7.1, T0.7.2, T0.7.3, T0.7.4: two consecutive root + two consecutive non-root (tester) scans
: > "$OUT/perms.txt"
for role in root user; do
  for fmt in json sarif text; do
    ext="$fmt"
    [ "$fmt" = "text" ] && ext="txt"
    for run in 1 2; do
      rm -f "$OUT/work.out"
      if [ "$role" = "root" ]; then
        /usr/local/bin/talaria --scan all --format "$fmt" -o "$OUT/work.out" >/dev/null 2>&1
      else
        runuser -u tester -- /usr/local/bin/talaria --scan all --format "$fmt" -o "$OUT/work.out" >/dev/null 2>&1
      fi
      perm=$(stat -c "%a" "$OUT/work.out")
      echo "${role}_${ext}_run${run}:${perm}" >> "$OUT/perms.txt"
      mv "$OUT/work.out" "$OUT/${role}_run${run}.${ext}"
    done
  done
done
chmod 644 "$OUT"/*
'

echo "[*] Normalizing and diffing lab outputs against testdata/lab_e2e/..."
GO_BIN=""
if command -v go >/dev/null 2>&1; then
    GO_BIN="$(command -v go)"
elif [[ -x /usr/local/go/bin/go ]]; then
    GO_BIN="/usr/local/go/bin/go"
fi

if [[ -n "$GO_BIN" ]]; then
    TALARIA_LAB_E2E=1 TALARIA_LAB_OUT_DIR="$CAPTURE_DIR" \
        "$GO_BIN" test -v -count=1 ./internal/testutil -run '^TestLabE2EDockerSuite$' $UPDATE_FLAG
else
    # T0.7.6 fallback: developer has only Docker installed on host (no local Go toolchain)
    docker run --rm \
        -v "${REPO_ROOT}:/app" \
        -v "${CAPTURE_DIR}:/capture:ro" \
        -w /app \
        -e TALARIA_LAB_E2E=1 \
        -e TALARIA_LAB_OUT_DIR=/capture \
        golang:1.22-bookworm \
        go test -v -count=1 ./internal/testutil -run '^TestLabE2EDockerSuite$' $UPDATE_FLAG
fi

echo "[+] Lab E2E verification passed (T0.6.4, T0.7.1-T0.7.6)."
