"""Satu kasus: direktori yang dipilih pemeriksa, beserta seluruh keadaannya.

Sebelum pernyataan akses diberikan, alat ini hanya membaca. Direktori keluaran
baru dibuat pada langkah pertama yang dijalankan.
"""
from __future__ import annotations

import json
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

from . import langkah as L
from . import mesin as M
from . import rencana as R
from . import temuan as T
from .jejak import Jejak
from .pindai import pindai

KEADAAN = "keadaan.json"


class Kasus:
    def __init__(self, folder: str | Path, nama_keluaran: str = "_rm_out"):
        self.kasus = Path(folder).expanduser().resolve()
        self.nama_keluaran = nama_keluaran
        self.keluar = self.kasus / nama_keluaran
        self.jejak = Jejak(self.keluar / "jejak.jsonl")
        self.pindai: dict | None = None
        self.tujuan: str | None = None
        self.izin = False
        self.atur: dict = {"zona_media": 0, "zona_komputer": 0, "serial": {}, "utuh": {}}
        self.hasil: dict = {}
        self.status: dict[str, dict] = {}
        self.perkakas: dict = {}
        self.sedang: str | None = None
        self._mesin: M.Mesin | None = None
        self._kunci = threading.Lock()
        self.muat()

    # ------------------------------------------------------------ keadaan
    @property
    def berkas_keadaan(self) -> Path:
        return self.keluar / KEADAAN

    def muat(self) -> None:
        p = self.berkas_keadaan
        if not p.is_file():
            return
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return
        self.pindai = d.get("pindai")
        self.tujuan = d.get("tujuan")
        self.izin = bool(d.get("izin"))
        self.atur.update(d.get("atur") or {})
        self.hasil = d.get("hasil") or {}
        self.status = d.get("status") or {}

    def simpan(self) -> None:
        if not self.izin:
            return
        self.keluar.mkdir(parents=True, exist_ok=True)
        self.berkas_keadaan.write_text(json.dumps({
            "versi": 1, "kasus": str(self.kasus), "keluaran": self.nama_keluaran,
            "disimpan": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "pindai": self.pindai, "tujuan": self.tujuan, "izin": self.izin,
            "atur": self.atur, "hasil": self.hasil, "status": self.status,
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # ------------------------------------------------------------- pindai
    def lakukan_pindai(self) -> dict:
        self.pindai = pindai(self.kasus, self.nama_keluaran)
        self.perkakas = R.cari_perkakas(self.atur.get("perkakas"))
        if self.izin:
            self.jejak.tambah("pindai", "memindai direktori kasus",
                              masukan=[str(self.kasus)],
                              catatan=f"{self.pindai['diperiksa']} berkas diperiksa")
            self.simpan()
        return self.pindai

    def perbarui_peran(self) -> None:
        """Peran yang ditetapkan pemeriksa menimpa usulan hasil pindai."""
        pilih = self.atur.get("peran") or {}
        for c in (self.pindai or {}).get("citra", []):
            if c["media_id"] in pilih:
                c["peran"] = pilih[c["media_id"]]

    # ------------------------------------------------------------ rencana
    def pilihan_tujuan(self) -> list[dict]:
        if not self.pindai:
            return []
        keluar = []
        for t in R.TUJUAN:
            kurang = R.cukup_bahan(t, self.pindai)
            keluar.append({"id": t["id"], "nama": t["nama"], "tanya": t["tanya"],
                           "bisa": not kurang, "kurang": kurang})
        return keluar

    def rencana(self) -> dict | None:
        if not (self.pindai and self.tujuan):
            return None
        if not self.perkakas:
            self.perkakas = R.cari_perkakas(self.atur.get("perkakas"))
        r = R.susun(self.tujuan, self.pindai, self.perkakas)
        for l in r["langkah"]:
            s = self.status.get(l["id"]) or {}
            l["status"] = s.get("status", "belum")
            l["ringkas"] = s.get("ringkas", "")
            l["durasi"] = s.get("durasi", "")
            l["maju"] = s.get("maju")
            if l["status"] == "belum":
                belum = [b for b in l["butuh"]
                         if (self.status.get(b) or {}).get("status") != "selesai"]
                if belum:
                    l["status"] = "terkunci"
                    l["menunggu"] = belum
                elif not l["siap"]:
                    l["status"] = "terkunci"
                    l["menunggu"] = []
        r["selesai"] = sum(1 for l in r["langkah"] if l["status"] == "selesai")
        return r

    # ----------------------------------------------------------- pelaksana
    def butuh_mesin(self) -> M.Mesin:
        if self._mesin is None:
            self._mesin, galat = M.muat(self.atur.get("mesin"), Path(__file__).parent.parent)
            if self._mesin is None:
                raise RuntimeError(galat)
        return self._mesin

    def _catat(self, lid: str, **nilai) -> None:
        self.status.setdefault(lid, {}).update(nilai)

    def jalankan_langkah(self, lid: str) -> dict:
        """Jalankan satu langkah. Mengembalikan ringkasan; log tersimpan di status."""
        if not self.izin:
            raise PermissionError("Pernyataan akses belum diberikan")
        if lid not in L.PELAKSANA:
            raise KeyError(f"Langkah tidak dikenal: {lid}")
        with self._kunci:
            if self.sedang:
                raise RuntimeError(f"Langkah {self.sedang} masih berjalan")
            self.sedang = lid
        baris: list[str] = []

        def lapor(pesan: str, maju: float | None = None) -> None:
            baris.append(pesan)
            self._catat(lid, log="\n".join(baris[-400:]), maju=maju)

        mulai = time.monotonic()
        self._catat(lid, status="jalan", log="", maju=None, ringkas="")
        self.keluar.mkdir(parents=True, exist_ok=True)
        try:
            hasil = L.PELAKSANA[lid](self, lapor)
            lama = time.monotonic() - mulai
            status = "selesai" if hasil.get("ok") else "gagal"
            self._catat(lid, status=status, ringkas=hasil.get("ringkas", ""),
                        durasi=_lama(lama), log="\n".join(baris[-400:]), maju=None,
                        keluaran=hasil.get("keluaran", []),
                        waktu=datetime.now(timezone.utc).isoformat(timespec="seconds"))
            self.jejak.tambah(lid, hasil.get("ringkas", ""),
                              masukan=[str(self.kasus)], keluaran=hasil.get("keluaran", []),
                              catatan=status)
            return {"ok": hasil.get("ok", False), "ringkas": hasil.get("ringkas", "")}
        except Exception as e:                                   # noqa: BLE001
            lapor("GAGAL: " + str(e))
            lapor(traceback.format_exc().strip().splitlines()[-1])
            self._catat(lid, status="gagal", ringkas=str(e), durasi=_lama(time.monotonic() - mulai),
                        log="\n".join(baris[-400:]), maju=None)
            self.jejak.tambah(lid, "langkah gagal", catatan=str(e))
            return {"ok": False, "ringkas": str(e)}
        finally:
            self.sedang = None
            self.simpan()

    def jalankan_semua(self) -> dict:
        """Jalankan prosedur berurutan, berhenti pada kegagalan pertama."""
        r = self.rencana()
        if not r:
            return {"ok": False, "ringkas": "prosedur belum tersusun"}
        for l in r["langkah"]:
            if (self.status.get(l["id"]) or {}).get("status") == "selesai":
                continue
            if not l["siap"]:
                return {"ok": False, "berhenti": l["id"],
                        "ringkas": f"{l['nama']} memerlukan "
                                   + ", ".join(self.perkakas[a]["nama"] for a in l["alat_kurang"])}
            h = self.jalankan_langkah(l["id"])
            if not h["ok"]:
                return {"ok": False, "berhenti": l["id"], "ringkas": h["ringkas"]}
        return {"ok": True, "ringkas": "seluruh langkah selesai"}

    # -------------------------------------------------------------- hasil
    def korelasi(self) -> dict | None:
        p = self.hasil.get("korelasi")
        if p and Path(p).is_file():
            try:
                return json.loads(Path(p).read_text(encoding="utf-8"))
            except (ValueError, OSError):
                return None
        return None

    def temuan(self) -> dict:
        return T.temuan(self.korelasi(), self.pindai, self.tujuan)

    def kronologi(self) -> dict:
        return T.kronologi(self.korelasi(), self.pindai)

    def ringkas(self) -> dict:
        r = self.rencana()
        return {
            "kasus": str(self.kasus), "nama": self.kasus.name,
            "keluaran": str(self.keluar), "tulis": self.nama_keluaran,
            "pindai": self.pindai, "tujuan": self.tujuan, "izin": self.izin,
            "atur": self.atur, "rencana": r, "sedang": self.sedang,
            "jejak": self.jejak.periksa(),
            "mesin": (self._mesin.info() if self._mesin else None),
        }


def _lama(detik: float) -> str:
    if detik < 60:
        return f"{detik:.0f}s"
    if detik < 3600:
        return f"{int(detik // 60)}m {int(detik % 60):02d}s"
    return f"{int(detik // 3600)}j {int(detik % 3600 // 60):02d}m"
