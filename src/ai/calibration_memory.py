"""CalibrationMemory — memori antar-scan untuk ThinkingLoop.

Idenya sederhana: tiap kali sebuah hipotesis vuln benar-benar diverifikasi
(confirmed atau dismissed oleh verifier), kita catat hasilnya per kelas vuln.
Dari sejarah itu kita bisa hitung "hit rate" (seberapa sering tebakan model
untuk vuln itu akhirnya terbukti) dan dipakai buat ngalibrasi keyakinan model
di scan-scan berikutnya — kalau sebuah kelas kebanyakan jadi false positive,
kita turunin confidence-nya; kalau selama ini reliable, kita naikin dikit.

Stdlib-only (json + os), jadi aman di-import tanpa dependency berat.
"""

import json
import os
from typing import Dict, Optional, Tuple

# Path default tempat statistik kalibrasi dipersist.
_DEFAULT_PATH = "datasets/calibration_memory.json"

# Ambang keputusan kalibrasi.
_MIN_SAMPLES = 3       # butuh minimal segini sampel sebelum berani ngalibrasi
_LOW_HIT_RATE = 0.3    # di bawah ini dianggap sering false positive
_HIGH_HIT_RATE = 0.7   # di atas ini dianggap historically reliable
_DOWN_FACTOR = 0.6     # pengali kalau mau nurunin confidence
_UP_FACTOR = 1.15      # pengali kalau mau naikin confidence
_MAX_CONF = 0.99       # clamp atas biar nggak overclaim 100%


class CalibrationMemory:
    """Nyimpen & pakai statistik confirmed/dismissed per kelas vuln."""

    def __init__(self, path: str = _DEFAULT_PATH):
        self.path = path or _DEFAULT_PATH
        # Struktur: {vuln: {"confirmed": int, "dismissed": int}}
        self.stats: Dict[str, Dict[str, int]] = {}
        self._load()

    # ----- persistence -----------------------------------------------------

    def _load(self) -> None:
        """Muat dari disk; aman kalau file belum ada atau korup."""
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError):
            # File korup / nggak kebaca — mulai dari kosong aja, jangan crash.
            self.stats = {}
            return
        if not isinstance(data, dict):
            self.stats = {}
            return
        clean: Dict[str, Dict[str, int]] = {}
        for vuln, rec in data.items():
            if not isinstance(rec, dict):
                continue
            clean[vuln] = {
                "confirmed": int(rec.get("confirmed", 0) or 0),
                "dismissed": int(rec.get("dismissed", 0) or 0),
            }
        self.stats = clean

    def _save(self) -> None:
        """Tulis ke disk; bikin folder dulu kalau belum ada."""
        folder = os.path.dirname(self.path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(self.stats, f, indent=2, sort_keys=True)

    # ----- recording -------------------------------------------------------

    def _bucket(self, vuln: str) -> Dict[str, int]:
        rec = self.stats.get(vuln)
        if rec is None:
            rec = {"confirmed": 0, "dismissed": 0}
            self.stats[vuln] = rec
        return rec

    def record(self, vuln: str, confirmed: bool) -> None:
        """Tambah 1 ke confirmed atau dismissed untuk vuln ini, lalu simpan."""
        rec = self._bucket(vuln)
        if confirmed:
            rec["confirmed"] += 1
        else:
            rec["dismissed"] += 1
        self._save()

    def record_state(self, state) -> None:
        """Belajar dari satu ThinkingState: catat tiap hipotesis yang sudah
        benar-benar diverifikasi (confirmed/dismissed). Yang masih "suspected"
        kita abaikan karena belum terbukti maupun terbantah."""
        hyps = getattr(state, "hypotheses", None) or []
        changed = False
        for h in hyps:
            status = getattr(h, "status", None)
            vuln = getattr(h, "vuln", None)
            if not vuln:
                continue
            if status == "confirmed":
                rec = self._bucket(vuln)
                rec["confirmed"] += 1
                changed = True
            elif status == "dismissed":
                rec = self._bucket(vuln)
                rec["dismissed"] += 1
                changed = True
        if changed:
            self._save()

    # ----- querying --------------------------------------------------------

    def hit_rate(self, vuln: str) -> Optional[float]:
        """Rasio confirmed / (confirmed + dismissed). None kalau belum ada data."""
        rec = self.stats.get(vuln)
        if not rec:
            return None
        total = rec["confirmed"] + rec["dismissed"]
        if total == 0:
            return None
        return rec["confirmed"] / total

    def adjust(self, vuln: str, confidence: float) -> Tuple[float, str]:
        """Kalibrasi confidence model berdasar sejarah verifikasi.

        Mengembalikan (confidence_baru, alasan_singkat). Hasil selalu di-clamp
        ke [0, 1]."""
        conf = float(confidence)
        conf = max(0.0, min(1.0, conf))

        rec = self.stats.get(vuln)
        total = (rec["confirmed"] + rec["dismissed"]) if rec else 0

        if total < _MIN_SAMPLES:
            return conf, "belum cukup sejarah (not enough history)"

        rate = rec["confirmed"] / total  # aman, total >= _MIN_SAMPLES > 0

        if rate < _LOW_HIT_RATE:
            fp_pct = (1.0 - rate) * 100.0
            new_conf = max(0.0, min(1.0, conf * _DOWN_FACTOR))
            return new_conf, (
                f"diturunkan: historically {fp_pct:.0f}% false positive buat '{vuln}'"
            )

        if rate > _HIGH_HIT_RATE:
            new_conf = conf * _UP_FACTOR
            new_conf = max(0.0, min(_MAX_CONF, new_conf))
            return new_conf, (
                f"dinaikkan: historically reliable ({rate * 100:.0f}% confirmed)"
            )

        return conf, f"sejarah netral ({rate * 100:.0f}% confirmed), confidence dibiarkan"

    def summary(self) -> Dict[str, Dict[str, object]]:
        """Ringkasan {vuln: {confirmed, dismissed, hit_rate}} untuk semua vuln tercatat."""
        out: Dict[str, Dict[str, object]] = {}
        for vuln, rec in self.stats.items():
            out[vuln] = {
                "confirmed": rec["confirmed"],
                "dismissed": rec["dismissed"],
                "hit_rate": self.hit_rate(vuln),
            }
        return out
