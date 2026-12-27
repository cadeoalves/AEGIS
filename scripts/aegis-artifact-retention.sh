#!/bin/sh
# AEGIS Automatic Artifact Retention Policy (safe, dry-run supported, auditable)
# Usage: scripts/aegis-artifact-retention.sh [--dry-run] [--keep-n 2]
set -eu

DRY_RUN=0
KEEP_N=2
DIST_DIR="/opt/projects/aegis/dist"
AUDIT_LOG="${DIST_DIR}/retention-history.log"

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --keep-n) shift; KEEP_N="${1:-2}" ;;
    esac
    shift
done

echo "=== AEGIS Artifact Retention (dry_run=${DRY_RUN}, keep_n=${KEEP_N}) ==="
TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
FREED=0

# Protect non-versioned support ISOs always
for pat in "AEGIS-*-amd64.iso" "aegis-v*-update-media.iso"; do
    # shellcheck disable=SC2086
    FILES="$(ls -1t ${DIST_DIR}/${pat} 2>/dev/null || true)"
    COUNT=0
    for f in $FILES; do
        [ -f "$f" ] || continue
        COUNT=$((COUNT + 1))
        if [ "$COUNT" -le "$KEEP_N" ]; then
            echo "KEEP  $f (within keep_n=${KEEP_N})"
        else
            SZ="$(stat -c%s "$f" 2>/dev/null || echo 0)"
            if [ "$DRY_RUN" = "1" ]; then
                echo "WOULD_DELETE $f (${SZ} bytes)"
            else
                rm -f "$f" "${f}.sha256"
                FREED=$((FREED + SZ))
                echo "$TS DELETE $f bytes=$SZ" >> "$AUDIT_LOG"
                echo "DELETED $f (${SZ} bytes)"
            fi
        fi
    done
done
echo "TOTAL_FREED_BYTES=${FREED}"
