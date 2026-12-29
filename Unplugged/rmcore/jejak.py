"""Examination trail: a chained record that cannot be edited unnoticed.

Every entry carries the hash of the one before it, so a single line that is
changed or removed breaks the chain and shows up when the trail is re-checked.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

AWAL = "0" * 64


def _ringkas(obj) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


class Jejak:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def baca(self) -> list[dict]:
        if not self.path.is_file():
            return []
        keluar = []
        for baris in self.path.read_text(encoding="utf-8").splitlines():
            baris = baris.strip()
            if baris:
                try:
                    keluar.append(json.loads(baris))
                except ValueError:
                    keluar.append({"rusak": baris[:200]})
        return keluar

    def terakhir(self) -> str:
        entri = self.baca()
        return entri[-1].get("hash", AWAL) if entri else AWAL

    def tambah(self, tahap: str, perbuatan: str, masukan=None, keluaran=None, catatan="") -> dict:
        entri = {
            "entri": len(self.baca()) + 1,
            "waktu": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tahap": tahap, "perbuatan": perbuatan,
            "masukan": masukan or [], "keluaran": keluaran or [],
            "catatan": catatan, "sebelum": self.terakhir(),
        }
        entri["hash"] = hashlib.sha256(
            (entri["sebelum"] + _ringkas({k: v for k, v in entri.items() if k != "hash"}))
            .encode("utf-8")).hexdigest()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entri, ensure_ascii=False) + "\n")
        return entri

    def periksa(self) -> dict:
        entri = self.baca()
        sebelum = AWAL
        for i, e in enumerate(entri, 1):
            if "hash" not in e or e.get("sebelum") != sebelum:
                return {"utuh": False, "entri": len(entri), "rusak_di": i}
            diharap = hashlib.sha256(
                (e["sebelum"] + _ringkas({k: v for k, v in e.items() if k != "hash"}))
                .encode("utf-8")).hexdigest()
            if diharap != e["hash"]:
                return {"utuh": False, "entri": len(entri), "rusak_di": i}
            sebelum = e["hash"]
        return {"utuh": True, "entri": len(entri), "rusak_di": None}
