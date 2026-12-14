#!/usr/bin/env bash
# Backup qc21_rl_f2 (JUARA BARU: chaining 97.5% + custom + flag 58.3%) ke Wasabi.
# Aman: cuma BACA model; tar lokal dihapus HANYA setelah verifikasi ukuran remote==lokal.
set -euo pipefail

RCLONE="$HOME/bin/rclone"
SRC_DIR="$HOME/llama_ft"
REMOTE="wasabi:b200/havoc0x-qc21-rl-f2"
TS="$(date +%Y%m%d_%H%M%S)"
MERGED_TAR="$HOME/qc21_rl_f2_merged_${TS}.tar.gz"
ADAPTER_TAR="$HOME/qc21_rl_f2_adapter_${TS}.tar.gz"

log(){ echo "[$(date +%H:%M:%S)] $*"; }
log "=== Backup qc21_rl_f2 ke Wasabi dimulai ==="

[ -x "$RCLONE" ] || { echo "ERROR: rclone tidak ada di $RCLONE"; exit 1; }
[ -d "$SRC_DIR/merged_qc21_rl_f2" ] || { echo "ERROR: $SRC_DIR/merged_qc21_rl_f2 tidak ada"; exit 1; }
[ -d "$SRC_DIR/qc21_rl_f2" ] || { echo "ERROR: $SRC_DIR/qc21_rl_f2 tidak ada"; exit 1; }

log "Tar merged (15G, bisa lama)..."
tar -czf "$MERGED_TAR" -C "$SRC_DIR" merged_qc21_rl_f2
log "Tar adapter (309M)..."
tar -czf "$ADAPTER_TAR" -C "$SRC_DIR" qc21_rl_f2

log "Upload merged ke $REMOTE ..."
"$RCLONE" copy "$MERGED_TAR" "$REMOTE/" -P --s3-no-check-bucket --retries 5
log "Upload adapter ke $REMOTE ..."
"$RCLONE" copy "$ADAPTER_TAR" "$REMOTE/" -P --s3-no-check-bucket --retries 5

log "Verifikasi di remote:"
"$RCLONE" ls "$REMOTE/"
MERGED_BASE="$(basename "$MERGED_TAR")"
ADAPTER_BASE="$(basename "$ADAPTER_TAR")"
RSIZE_M="$("$RCLONE" size "$REMOTE/$MERGED_BASE"  --json 2>/dev/null | grep -o '"bytes":[0-9]*' | cut -d: -f2 || echo 0)"
RSIZE_A="$("$RCLONE" size "$REMOTE/$ADAPTER_BASE" --json 2>/dev/null | grep -o '"bytes":[0-9]*' | cut -d: -f2 || echo 0)"
LSIZE_M="$(stat -c%s "$MERGED_TAR")"
LSIZE_A="$(stat -c%s "$ADAPTER_TAR")"
log "merged  lokal=$LSIZE_M  remote=$RSIZE_M"
log "adapter lokal=$LSIZE_A  remote=$RSIZE_A"

if [ "$RSIZE_M" = "$LSIZE_M" ] && [ "$RSIZE_A" = "$LSIZE_A" ] && [ "$RSIZE_M" -gt 0 ]; then
    log "VERIFIKASI OK — ukuran remote == lokal."
    rm -f "$MERGED_TAR" "$ADAPTER_TAR"
    log "Tar lokal dihapus (model asli tetap utuh)."
    log "=== BACKUP qc21_rl_f2 SELESAI & TERVERIFIKASI ✅  ($REMOTE) ==="
else
    echo "WARNING: ukuran remote != lokal. Tar lokal TIDAK dihapus. Cek manual."
    exit 2
fi
