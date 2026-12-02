"""Penghubung ke mesin korelasi.

Mesin korelasi adalah kode penelitian yang sudah ada (usb_forensics.py,
tahap_b_adapter.py, tahap_d_korelasi.py). Alat ini tidak menyalin maupun
mengubahnya: ia mencari foldernya, mengimpornya apa adanya, lalu memutuskan
sendiri masukan mana yang tersedia untuk diberikan kepadanya.
"""
from __future__ import annotations

import importlib
import os
import sys
from pathlib import Path

BERKAS_WAJIB = ("usb_forensics.py", "tahap_b_adapter.py", "tahap_d_korelasi.py")


def _cocok(p: Path) -> bool:
    try:
        return p.is_dir() and all((p / n).is_file() for n in BERKAS_WAJIB)
    except OSError:
        return False


def cari(petunjuk: str | None = None, mulai: Path | None = None) -> Path | None:
    """Temukan folder mesin korelasi. petunjuk = jalur yang diatur pemeriksa."""
    calon: list[Path] = []
    if petunjuk:
        calon.append(Path(petunjuk).expanduser())
    if os.environ.get("RM_MESIN"):
        calon.append(Path(os.environ["RM_MESIN"]).expanduser())

    akar = (mulai or Path(__file__).resolve().parent.parent).resolve()
    for naik in [akar, *akar.parents][:5]:
        calon.append(naik / "mesin")
        calon.append(naik / "usb-forensics-starter" / "usb-forensics-starter")
        calon.append(naik / "usb-forensics-starter")
        calon.append(naik / "src")
    for c in calon:
        if _cocok(c):
            return c.resolve()
    return None


class Mesin:
    """Pembungkus tipis. Modul diimpor sekali, lalu dipakai lewat atribut."""

    def __init__(self, folder: Path):
        self.folder = Path(folder).resolve()
        if not _cocok(self.folder):
            raise FileNotFoundError(
                "Folder mesin korelasi tidak lengkap, perlu " + ", ".join(BERKAS_WAJIB))
        if str(self.folder) not in sys.path:
            sys.path.insert(0, str(self.folder))
        self.inti = importlib.import_module("usb_forensics")
        self.adapter = importlib.import_module("tahap_b_adapter")
        self.korelasi = importlib.import_module("tahap_d_korelasi")

    @property
    def versi(self) -> str:
        return getattr(self.inti, "__version__", "tanpa nomor versi")

    def info(self) -> dict:
        return {"folder": str(self.folder),
                "berkas": {n: (self.folder / n).stat().st_size for n in BERKAS_WAJIB}}


def muat(petunjuk: str | None = None, mulai: Path | None = None) -> tuple[Mesin | None, str]:
    folder = cari(petunjuk, mulai)
    if folder is None:
        return None, ("Folder mesin korelasi belum ditemukan. Tunjukkan folder yang memuat "
                      + ", ".join(BERKAS_WAJIB) + " pada pengaturan.")
    try:
        return Mesin(folder), ""
    except Exception as e:                                   # noqa: BLE001
        return None, f"Mesin korelasi ada di {folder} tetapi gagal dimuat: {e}"
