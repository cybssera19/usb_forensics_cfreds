"""One case: the directory the examiner picked, and all of its state.

Until the access statement is given, this tool only reads. The output directory
is created when the first step runs.
"""
from __future__ import annotations

import json
import re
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
VERSI_KEADAAN = 3

# Settings that change a result, and the first step whose output they change.
# Every step that depends on that step has to run again as well.
DAMPAK_ATURAN = {"zona_media": "normalisasi", "zona_komputer": "normalisasi",
                 "serial": "korelasi", "utuh": "inventaris", "peran": "ekspor"}


def _pindah_jalur(nilai, lama: str, baru: str):
    """Rewrite absolute paths under the old case directory to the new one.

    keadaan.json stores absolute paths. When the case directory is moved
    (another drive letter, another folder) every stored path would point to a
    place that no longer exists, so they are rebased on load.
    """
    akar_lama = lama.rstrip("\\/")
    panjang = len(akar_lama)

    def satu(t: str) -> str:
        if (len(t) >= panjang and t[:panjang].lower() == akar_lama.lower()
                and (len(t) == panjang or t[panjang] in "\\/")):
            sisa = [x for x in re.split(r"[\\/]+", t[panjang:]) if x]
            return str(Path(baru, *sisa))
        return t

    if isinstance(nilai, str):
        return satu(nilai)
    if isinstance(nilai, list):
        return [_pindah_jalur(x, lama, baru) for x in nilai]
    if isinstance(nilai, dict):
        return {(satu(k) if isinstance(k, str) else k): _pindah_jalur(v, lama, baru)
                for k, v in nilai.items()}
    return nilai


def _turunan_langkah(lid: str) -> list[str]:
    """lid and every step that depends on it, directly or indirectly."""
    hasil = [lid]
    for l in R.LANGKAH:
        if l["id"] not in hasil and any(b in hasil for b in l["butuh"]):
            hasil.append(l["id"])
    # one more pass catches chains declared out of order
    for l in R.LANGKAH:
        if l["id"] not in hasil and any(b in hasil for b in l["butuh"]):
            hasil.append(l["id"])
    return hasil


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
        self.catatan_muat: list[str] = []
        self.muat()

    # ------------------------------------------------------------- state
    @property
    def berkas_keadaan(self) -> Path:
        return self.keluar / KEADAAN

    def muat(self) -> None:
        p = self.berkas_keadaan
        if not p.is_file():
            self._muat_bawaan()
            return
        try:
            d = json.loads(p.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            self._muat_bawaan()
            return
        lama = d.get("kasus")
        if lama and lama != str(self.kasus):
            d = _pindah_jalur(d, lama, str(self.kasus))
            self.catatan_muat.append(f"case directory moved from {lama}; stored paths rebased")
        self.pindai = d.get("pindai")
        if self.pindai:
            self.pindai["folder"] = str(self.kasus)
            self.pindai["keluaran"] = str(self.keluar)
        self.tujuan = d.get("tujuan")
        self.izin = bool(d.get("izin"))
        self.atur.update(d.get("atur") or {})
        self.atur.setdefault("diatur", [])
        self.hasil = d.get("hasil") or {}
        self.status = d.get("status") or {}
        for s_ in self.status.values():            # the server stopped mid-step
            if s_.get("status") == "jalan":
                s_.update(status="terputus", ringkas="interrupted, run again", maju=None)
        if d.get("versi", 0) < VERSI_KEADAAN and self.pindai and "korelasi" not in self.hasil:
            self.pindai = None
            self.batalkan([lid for lid in self.status if lid != "hash"], "scan again, then run")
            self.catatan_muat.append("saved by an earlier version, the directory has to be scanned again")
        self._periksa_keluaran()
        sebelum = (self.atur.get("zona_media"), self.atur.get("zona_komputer"))
        self._muat_bawaan(hanya_bawaan=True)
        if sebelum != (self.atur.get("zona_media"), self.atur.get("zona_komputer")):
            self.catatan_muat.append("time zones taken from rm_settings.json")
            self.batalkan(["normalisasi"], "time zone changed, run again")

    def _periksa_keluaran(self) -> None:
        """A finished step whose output files are gone has to run again."""
        hilang = []
        for lid, s_ in self.status.items():
            if s_.get("status") != "selesai":
                continue
            if any(not Path(x).exists() for x in s_.get("keluaran", [])):
                hilang.append(lid)
        if hilang:
            self.catatan_muat.append("output missing for " + ", ".join(hilang))
            self.batalkan(hilang, "output files missing, run again")

    def _muat_bawaan(self, hanya_bawaan: bool = False) -> None:
        """Defaults that travel with the case directory (rm_settings.json), if any.

        Only time zone offsets and serial numbers are taken. They show up in the
        settings like any other value, and the examiner can change them. A value
        the examiner set (listed in atur["diatur"]) is never overwritten.
        """
        p = self.kasus / "rm_settings.json"
        if not p.is_file():
            return
        try:
            d = json.loads(p.read_text(encoding="utf-8-sig"))
        except (ValueError, OSError):
            return
        diatur = set(self.atur.get("diatur") or []) if hanya_bawaan else set()
        for kunci in ("zona_media", "zona_komputer"):
            if kunci in diatur:
                continue
            nilai = d.get(kunci)
            if isinstance(nilai, (int, float)) and not isinstance(nilai, bool):
                self.atur[kunci] = int(nilai)
        if isinstance(d.get("serial"), dict) and "serial" not in diatur:
            for a, b in d["serial"].items():
                self.atur.setdefault("serial", {}).setdefault(str(a), str(b))

    def simpan(self) -> None:
        if not self.izin:
            return
        self.keluar.mkdir(parents=True, exist_ok=True)
        self.berkas_keadaan.write_text(json.dumps({
            "versi": VERSI_KEADAAN, "kasus": str(self.kasus), "keluaran": self.nama_keluaran,
            "disimpan": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "pindai": self.pindai, "tujuan": self.tujuan, "izin": self.izin,
            "atur": self.atur, "hasil": self.hasil, "status": self.status,
        }, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # -------------------------------------------------------------- scan
    def lakukan_pindai(self) -> dict:
        lama = self.pindai or {}
        baru = pindai(self.kasus, self.nama_keluaran)
        # Images extracted from archives live in the output directory, which the
        # scan skips on purpose. Keep them, or a rescan would drop them.
        sudah = {c["path"] for c in baru["citra"]}
        for c in lama.get("citra", []):
            p = Path(c.get("path", ""))
            if c["path"] not in sudah and p.is_file() and self.keluar in p.parents:
                baru["citra"].append(c)
        # Traces a step already collected (e.g. Dissect output in _rm_out) stay available.
        for peran, daftar in (self.hasil.get("artefak") or {}).items():
            ada = [x for x in daftar if Path(x).is_file()]
            info = baru["artefak"].get(peran)
            if ada and info is not None and info.get("status") != "ada":
                baru["artefak"][peran] = {
                    "status": "ada", "det": L.jml(len(ada), "source"),
                    "sumber": [_relatif(x, self.kasus) for x in ada], "sumber_penuh": ada}
        self.pindai = baru
        self._zona_dari_info()
        self._hash_kurang()
        R.lupakan_perkakas()
        self.perkakas = R.cari_perkakas(self.atur.get("perkakas"))
        if self.izin:
            self.jejak.tambah("pindai", "scanned the case directory",
                              masukan=[str(self.kasus)],
                              catatan=f"{self.pindai['diperiksa']} files examined")
            self.simpan()
        return self.pindai

    def _zona_dari_info(self) -> None:
        """Take the time zone from a system information file, unless one was set."""
        info = self.pindai.get("turunan", {}).get("info_sistem", [])
        zona = {b.get("zona") for b in info}
        if len(zona) != 1 or (self.kasus / "rm_settings.json").is_file():
            return
        nilai, diatur = zona.pop(), set(self.atur.get("diatur") or [])
        berubah = [k for k in ("zona_media", "zona_komputer")
                   if k not in diatur and self.atur.get(k) != nilai]
        for k in berubah:
            self.atur[k] = nilai
        if berubah:
            self.batalkan(["normalisasi"], "time zone changed, run again")
        if not diatur & {"zona_media", "zona_komputer"}:
            self.pindai["peringatan"].append(
                f"Time zone UTC{nilai:+d} was taken from {info[0]['relatif']}. "
                "Change it in the settings if the medium was written elsewhere.")

    def _hash_kurang(self) -> None:
        s_ = self.status.get("hash")
        sidik = self.hasil.get("hash") or {}
        if s_ and s_.get("status") == "selesai" and any(
                str(p) not in sidik for _, p in L.daftar_bukti(self)):
            s_.update(status="belum", ringkas="new exhibits found, run again", maju=None)

    def ubah_atur(self, b: dict) -> list[str]:
        """Apply settings from the examiner. Returns the steps that must run again."""
        dampak = []
        diatur = set(self.atur.get("diatur") or [])
        for kunci in ("zona_media", "zona_komputer", "mesin"):
            if kunci in b:
                nilai = b[kunci]
                if kunci != "mesin":
                    try:
                        nilai = int(nilai)
                    except (TypeError, ValueError):
                        raise ValueError(f"{kunci} must be a whole number of hours") from None
                    if not -14 <= nilai <= 14:
                        raise ValueError(f"{kunci} must be between -14 and +14")
                if self.atur.get(kunci) != nilai and kunci in DAMPAK_ATURAN:
                    dampak.append(DAMPAK_ATURAN[kunci])
                self.atur[kunci] = nilai
                diatur.add(kunci)
        for kunci in ("serial", "utuh", "peran", "perkakas"):
            if kunci in b and isinstance(b[kunci], dict):
                sekarang = self.atur.setdefault(kunci, {})
                berubah = any(sekarang.get(a) != v for a, v in b[kunci].items())
                sekarang.update(b[kunci])
                if berubah and kunci in DAMPAK_ATURAN:
                    dampak.append(DAMPAK_ATURAN[kunci])
                diatur.add(kunci)
        self.atur["diatur"] = sorted(diatur)
        ulang = self.batalkan(dampak, "a setting changed, run again") if dampak else []
        if ulang and self.izin:
            self.jejak.tambah("atur", "settings changed", catatan="to run again: " + ", ".join(ulang))
        return ulang

    def batalkan(self, lids: list[str], alasan: str) -> list[str]:
        """Mark finished steps, and everything after them, as needing to run again."""
        kena = []
        for lid in lids:
            for t in _turunan_langkah(lid):
                if t not in kena:
                    kena.append(t)
        ulang = []
        for t in kena:
            s_ = self.status.get(t)
            if s_ and s_.get("status") in ("selesai", "gagal", "terputus"):
                s_.update(status="belum", ringkas=alasan, maju=None)
                ulang.append(t)
        if "korelasi" in kena:
            self.hasil.pop("korelasi", None)   # findings would no longer match the settings
        return ulang

    def ulang(self) -> None:
        """Start the procedure over: results are dropped, settings and the trail stay."""
        if self.sedang:
            raise RuntimeError(f"Step {self.sedang} is still running")
        self.status, self.hasil = {}, {}
        if self.izin:
            self.jejak.tambah("ulang", "procedure reset by the examiner",
                              catatan="previous results set aside; files in the output directory are kept")
        self.simpan()

    def perbarui_peran(self) -> None:
        """A role set by the examiner overrides the scan's proposal."""
        pilih = self.atur.get("peran") or {}
        for c in (self.pindai or {}).get("citra", []):
            if c["media_id"] in pilih:
                c["peran"] = pilih[c["media_id"]]

    # ------------------------------------------------------------- plan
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

    # ----------------------------------------------------------- execution
    def butuh_mesin(self) -> M.Mesin:
        if self._mesin is None:
            self._mesin, galat = M.muat(self.atur.get("mesin"), Path(__file__).parent.parent)
            if self._mesin is None:
                raise RuntimeError(galat)
        return self._mesin

    def _catat(self, lid: str, **nilai) -> None:
        self.status.setdefault(lid, {}).update(nilai)

    def jalankan_langkah(self, lid: str) -> dict:
        """Run one step. Returns a summary; the log is kept in status."""
        if not self.izin:
            raise PermissionError("The access statement has not been given")
        if lid not in L.PELAKSANA:
            raise KeyError(f"Unknown step: {lid}")
        with self._kunci:
            if self.sedang:
                raise RuntimeError(f"Step {self.sedang} is still running")
            self.sedang = lid
        baris: list[str] = []

        def lapor(pesan: str, maju: float | None = None) -> None:
            baris.append(pesan)
            self._catat(lid, log="\n".join(baris[-400:]), maju=maju)

        mulai = time.perf_counter()
        self._catat(lid, status="jalan", log="", maju=None, ringkas="")
        self.keluar.mkdir(parents=True, exist_ok=True)
        try:
            hasil = L.PELAKSANA[lid](self, lapor)
            lama = time.perf_counter() - mulai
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
            lapor("FAILED: " + str(e))
            lapor(traceback.format_exc().strip().splitlines()[-1])
            self._catat(lid, status="gagal", ringkas=str(e), durasi=_lama(time.perf_counter() - mulai),
                        log="\n".join(baris[-400:]), maju=None)
            self.jejak.tambah(lid, "step failed", catatan=str(e))
            return {"ok": False, "ringkas": str(e)}
        finally:
            self.sedang = None
            self.simpan()

    def jalankan_semua(self) -> dict:
        """Run the procedure in order, stopping at the first failure."""
        r = self.rencana()
        if not r:
            return {"ok": False, "ringkas": "the procedure has not been derived yet"}
        for l in r["langkah"]:
            if (self.status.get(l["id"]) or {}).get("status") == "selesai":
                continue
            if not l["siap"]:
                pesan = (f"stopped here, {l['nama'].lower()} requires "
                         + ", ".join(self.perkakas[a]["nama"] for a in l["alat_kurang"]))
                self._catat(l["id"], status="gagal", ringkas=pesan, log=pesan, maju=None)
                self.jejak.tambah(l["id"], "step not run", catatan=pesan)
                self.simpan()
                return {"ok": False, "berhenti": l["id"], "ringkas": pesan}
            h = self.jalankan_langkah(l["id"])
            if not h["ok"]:
                return {"ok": False, "berhenti": l["id"], "ringkas": h["ringkas"]}
        return {"ok": True, "ringkas": "every step finished"}

    # ------------------------------------------------------------ results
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
            "tujuan_pilihan": self.pilihan_tujuan(),
            "catatan_muat": self.catatan_muat,
        }


def _relatif(jalur: str, akar: Path) -> str:
    try:
        return str(Path(jalur).relative_to(akar))
    except ValueError:
        return str(jalur)


def _lama(detik: float) -> str:
    ms = round(detik * 1000)
    if ms < 1:
        return "<1 ms"
    if ms < 1000:
        return f"{ms} ms"
    menit, sisa = divmod(ms, 60_000)
    jam, menit = divmod(menit, 60)
    if jam:
        return f"{jam}h {menit:02d}m {sisa / 1000:06.3f}s"
    if menit:
        return f"{menit}m {sisa / 1000:06.3f}s"
    return f"{sisa / 1000:.3f}s"
