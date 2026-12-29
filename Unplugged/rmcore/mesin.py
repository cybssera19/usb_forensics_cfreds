"""Link to the correlation engine.

The correlation engine is the existing research code (usb_forensics.py,
tahap_b_adapter.py, tahap_d_korelasi.py). This tool neither copies nor changes
it: it locates the folder, imports it as it is, and decides for itself which of
the available inputs to hand over.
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
    """Locate the correlation engine folder. petunjuk = a path set by the examiner."""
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
        calon.append(naik / "1_kode" / "src")
        try:                                    # a repository folder beside this tool
            calon.extend(sorted(naik.glob("*/1_kode/src")))
        except OSError:
            pass
    for c in calon:
        if _cocok(c):
            return c.resolve()
    return None


class Mesin:
    """A thin wrapper. The modules are imported once, then used as attributes."""

    def __init__(self, folder: Path):
        self.folder = Path(folder).resolve()
        if not _cocok(self.folder):
            raise FileNotFoundError(
                "The correlation engine folder is incomplete, it needs "
                + ", ".join(BERKAS_WAJIB))
        if str(self.folder) not in sys.path:
            sys.path.insert(0, str(self.folder))
        self.inti = importlib.import_module("usb_forensics")
        self.adapter = importlib.import_module("tahap_b_adapter")
        self.korelasi = importlib.import_module("tahap_d_korelasi")

    @property
    def versi(self) -> str:
        return getattr(self.inti, "__version__", "no version number")

    def info(self) -> dict:
        return {"folder": str(self.folder),
                "berkas": {n: (self.folder / n).stat().st_size for n in BERKAS_WAJIB}}


def muat(petunjuk: str | None = None, mulai: Path | None = None) -> tuple[Mesin | None, str]:
    folder = cari(petunjuk, mulai)
    if folder is None:
        return None, ("Correlation engine folder not found. Point the settings at the "
                      "folder holding " + ", ".join(BERKAS_WAJIB) + ".")
    try:
        return Mesin(folder), ""
    except Exception as e:                                   # noqa: BLE001
        return None, f"The correlation engine is at {folder} but failed to load: {e}"
