#!/usr/bin/env bash
# Auto-backup fine-tuned model to Wasabi (S3-compatible).
# Runs fully unattended: archive -> upload (with MD5 verify + resume) -> verify -> cleanup.
# Safe: only READS the model dirs; never deletes/modifies ~/llama_ft/merged or adapter.
#
# Usage on the B200 server:
#   bash ~/backup_to_wasabi.sh
# To survive SSH disconnects, launch in background:
#   nohup bash ~/backup_to_wasabi.sh > ~/backup.log 2>&1 &
#   tail -f ~/backup.log      # watch progress
#
# Requires: ~/bin/rclone configured with remote "wasabi" (endpoint us-west-2),
# bucket "b200" reachable (already verified with: ~/bin/rclone lsd wasabi:).

set -euo pipefail

RCLONE="$HOME/bin/rclone"
SRC_DIR="$HOME/llama_ft"
REMOTE="wasabi:b200/havoc0x"
TS="$(date +%Y%m%d_%H%M%S)"
MERGED_TAR="$HOME/llama_ft_merged_${TS}.tar.gz"
ADAPTER_TAR="$HOME/llama_ft_adapter_${TS}.tar.gz"

log(){ echo "[$(date +%H:%M:%S)] $*"; }

log "=== Backup model ke Wasabi dimulai ==="

# sanity checks
[ -x "$RCLONE" ] || { echo "ERROR: rclone tidak ada di $RCLONE"; exit 1; }
[ -d "$SRC_DIR/merged" ]  || { echo "ERROR: $SRC_DIR/merged tidak ada"; exit 1; }
[ -d "$SRC_DIR/adapter" ] || { echo "ERROR: $SRC_DIR/adapter tidak ada"; exit 1; }

# verify remote access before doing heavy work
log "Cek akses bucket..."
"$RCLONE" lsd wasabi: >/dev/null || { echo "ERROR: tidak bisa akses remote wasabi (cek kredensial/config)"; exit 1; }

# 1. archive (read-only on the model dirs)
log "Arsip merged (15G, bisa beberapa menit)..."
tar czf "$MERGED_TAR" -C "$SRC_DIR" merged
log "Arsip adapter (4.5G)..."
tar czf "$ADAPTER_TAR" -C "$SRC_DIR" adapter
log "Ukuran arsip:"
ls -lh "$MERGED_TAR" "$ADAPTER_TAR"

# 2. upload (rclone verifies MD5 after transfer; --retries for transient errors)
log "Upload merged ke $REMOTE ..."
"$RCLONE" copy "$MERGED_TAR"  "$REMOTE/" -P --s3-no-check-bucket --retries 5
log "Upload adapter ke $REMOTE ..."
"$RCLONE" copy "$ADAPTER_TAR" "$REMOTE/" -P --s3-no-check-bucket --retries 5

# 3. verify both files exist remotely with non-zero size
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
    log "VERIFIKASI OK — ukuran remote == lokal untuk kedua file."
    # 4. cleanup local tars only after verified
    rm -f "$MERGED_TAR" "$ADAPTER_TAR"
    log "Tar lokal dihapus (model asli di $SRC_DIR tetap utuh)."
    log "=== BACKUP SELESAI & TERVERIFIKASI ✅  ($REMOTE) ==="
else
    echo "WARNING: ukuran remote != lokal. Tar lokal TIDAK dihapus. Cek manual sebelum lanjut."
    exit 2
fi
