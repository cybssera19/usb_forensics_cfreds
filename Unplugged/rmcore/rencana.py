"""Deriving the procedure: the examination objective crossed with the scan.

There is no fixed list of steps. What decides is what was actually found in the
case directory and which question the examiner wants answered. A step with no
material is left out, and the reason is recorded.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


# ------------------------------------------------------------------- tools
PERKAKAS = {
    "7z": {"nama": "7-Zip", "perintah": ["7z", "7za", "7zz"],
           "guna": "extracting archives", "pasang": "https://www.7-zip.org"},
    "tsk": {"nama": "Sleuth Kit", "perintah": ["tsk_recover", "fls", "mmls"],
            "guna": "exporting files and reading file times from an image",
            "pasang": "https://www.sleuthkit.org/sleuthkit/download.php"},
    "dissect": {"nama": "Dissect", "perintah": ["target-query"],
                "guna": "extracting Windows traces from inside an image",
                "pasang": 'pip install "dissect.target[full]"'},
    "mesin": {"nama": "Correlation engine", "perintah": [],
              "guna": "inventorying media, normalising traces, and drawing conclusions",
              "pasang": "point to the folder holding usb_forensics.py, "
                        "tahap_b_adapter.py, and tahap_d_korelasi.py"},
}


_LEWATI = {"winsxs", "$recycle.bin", "system volume information", "windows.old",
           "node_modules", ".git", "__pycache__", ".cache", "temp", "tmp"}

UJI = {"tsk": ["-V"], "dissect": ["--version"]}

_TEMUAN: dict[str, str | None] = {}


def lupakan_perkakas() -> None:
    """Drop the cache so the next check scans again."""
    _TEMUAN.clear()


def _berjalan(kunci: str, jalur: str) -> bool:
    """Confirm the executable really runs; tools without a probe are trusted."""
    if kunci not in UJI:
        return True
    try:
        return subprocess.run([jalur, *UJI[kunci]], capture_output=True,
                              timeout=60, stdin=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _nama_berkas(perintah: list[str]) -> set[str]:
    """Executable file names to look for, with Windows extensions added."""
    if os.name == "nt":
        eks = [e.lower() for e in os.environ.get(
            "PATHEXT", ".EXE;.BAT;.CMD").split(";") if e] or [".exe"]
    else:
        eks = [""]
    nama: set[str] = set()
    for p in perintah:
        nama.add(p.lower())
        if Path(p).suffix.lower() not in eks:
            for e in eks:
                nama.add((p + e).lower())
    return nama


def _drive_tetap() -> list[Path]:
    """Every fixed drive root on Windows, else '/'."""
    if os.name != "nt":
        return [Path("/")]
    return [Path(f"{c}:/") for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            if Path(f"{c}:/").exists()]


def _akar_pencarian() -> list[Path]:
    """Folders to scan, ordered cheap-first so hits come quickly."""
    drive = _drive_tetap()
    kandidat: list[Path] = []
    for d in drive:
        kandidat += [d / "tools", d / "sleuthkit"]
    exe = Path(sys.executable)
    kandidat += [exe.parent / "Scripts", exe.parent / "bin", exe.parent]
    proyek = Path(__file__).resolve().parent.parent
    kandidat += [proyek, *list(proyek.parents)[:3]]
    env = os.environ
    for v in ("ProgramW6432", "ProgramFiles", "ProgramFiles(x86)",
              "ProgramData", "LOCALAPPDATA", "APPDATA"):
        if env.get(v):
            kandidat.append(Path(env[v]))
    rumah = env.get("USERPROFILE") or env.get("HOME")
    if rumah:
        kandidat += [Path(rumah) / "scoop",
                     Path(rumah) / "AppData" / "Local" / "Programs",
                     Path(rumah) / "Downloads"]
    kandidat += [Path("/usr/local/bin"), Path("/usr/bin")]
    for d in drive:
        kandidat += [d / "Program Files", d / "Program Files (x86)", d / "ProgramData"]
    kandidat += drive
    terlihat: set[Path] = set()
    hasil: list[Path] = []
    for p in kandidat:
        try:
            rp = p.resolve()
        except OSError:
            continue
        if rp not in terlihat and rp.exists():
            terlihat.add(rp)
            hasil.append(rp)
    return hasil


def _pindai(peta: dict[str, str], perlu: set[str], akar: Path, tenggat: float,
            batas_dalam: int = 7) -> dict[str, str]:
    """Walk one root once for many tools; keep a candidate only if it runs."""
    temu: dict[str, str] = {}
    dasar = len(akar.parts)
    try:
        for dirpath, dirnames, filenames in os.walk(akar):
            if time.monotonic() > tenggat:
                break
            if len(Path(dirpath).parts) - dasar >= batas_dalam:
                dirnames[:] = []
            dirnames[:] = [d for d in dirnames if d.lower() not in _LEWATI]
            for f in filenames:
                k = peta.get(f.lower())
                if k and k in perlu and k not in temu:
                    penuh = str(Path(dirpath) / f)
                    if _berjalan(k, penuh):
                        temu[k] = penuh
            if len(temu) >= len(perlu):
                break
    except OSError:
        pass
    return temu


def _cari_massal(butuh: dict[str, list[str]],
                 detik: float = 25.0, per_akar: float = 6.0) -> dict[str, str | None]:
    """Resolve several tools at once: PATH first, then one verified disk scan."""
    hasil: dict[str, str | None] = {}
    peta: dict[str, str] = {}
    perlu: set[str] = set()
    for kunci, perintah in butuh.items():
        if kunci in _TEMUAN and (_TEMUAN[kunci] is None
                                 or Path(_TEMUAN[kunci]).is_file()):
            hasil[kunci] = _TEMUAN[kunci]
            continue
        lewat = None
        for c in perintah:
            w = shutil.which(c)
            if w and _berjalan(kunci, w):
                lewat = w
                break
        if lewat:
            hasil[kunci] = lewat
        else:
            hasil[kunci] = None
            perlu.add(kunci)
            for n in _nama_berkas(perintah):
                peta.setdefault(n, kunci)
    if perlu:
        batas_global = time.monotonic() + detik
        for akar in _akar_pencarian():
            if not perlu or time.monotonic() >= batas_global:
                break
            tenggat = min(batas_global, time.monotonic() + per_akar)
            for k, p in _pindai(peta, perlu, akar, tenggat).items():
                hasil[k] = p
                perlu.discard(k)
    for kunci in butuh:
        _TEMUAN[kunci] = hasil.get(kunci)
    return hasil


def cari_perkakas(tambahan: dict[str, str] | None = None) -> dict[str, dict]:
    """Check which external tools are installed. tambahan = paths set by the examiner."""
    tambahan = tambahan or {}
    hasil = {}
    eksplisit: dict[str, str | None] = {}
    butuh: dict[str, list[str]] = {}
    for kunci, info in PERKAKAS.items():
        if kunci == "mesin":
            continue
        jalur = tambahan.get(kunci)
        if jalur:
            p = shutil.which(jalur) or (str(Path(jalur).expanduser())
                                        if Path(jalur).expanduser().exists() else None)
            eksplisit[kunci] = p if (p and _berjalan(kunci, p)) else None
        else:
            butuh[kunci] = info["perintah"]
    ketemu = _cari_massal(butuh)
    for kunci, info in PERKAKAS.items():
        if kunci == "mesin":
            from . import mesin as M
            folder = M.cari(tambahan.get("mesin"))
            hasil[kunci] = {"nama": info["nama"], "guna": info["guna"],
                            "pasang": info["pasang"], "ada": bool(folder),
                            "jalur": str(folder) if folder else None}
            continue
        ditemukan = eksplisit[kunci] if kunci in eksplisit else ketemu.get(kunci)
        hasil[kunci] = {"nama": info["nama"], "guna": info["guna"], "pasang": info["pasang"],
                        "ada": bool(ditemukan), "jalur": ditemukan}
    return hasil


# ------------------------------------------------------------------- steps
# butuh  : steps that must finish first
# alat   : external tools this step cannot run without
# syarat : whether it applies, computed from the scan result alone
LANGKAH = [
    {"id": "hash", "nama": "Record evidence fingerprints", "butuh": [], "alat": [],
     "guna": "Computes the SHA-256 of every exhibit so that any later change is detectable."},
    {"id": "arsip", "nama": "Extract archives", "butuh": ["hash"], "alat": ["7z"],
     "guna": "Unpacks media images out of archives into the output directory."},
    {"id": "partisi", "nama": "Read the partition table", "butuh": ["hash"], "alat": [],
     "guna": "Locates every volume inside each image and identifies its file system."},
    {"id": "ekspor", "nama": "Export files from the image", "butuh": ["partisi"], "alat": ["tsk"],
     "guna": "Copies every file on the media, deleted files included, and lists the computer "
             "files whose size matches one of them."},
    {"id": "inventaris", "nama": "Inventory the media", "butuh": ["ekspor"], "alat": ["mesin"],
     "guna": "Lists every file on the media, and the matching computer files, with SHA-256 and size."},
    {"id": "waktu_fs", "nama": "Read file times", "butuh": ["partisi", "ekspor"], "alat": ["tsk"],
     "guna": "Reads created, modified, and accessed times from file system metadata."},
    {"id": "jejak_windows", "nama": "Extract Windows traces", "butuh": ["hash"], "alat": ["dissect"],
     "guna": "Collects the change journal, shortcuts, jump lists, event logs, and device records."},
    {"id": "cocok_isi", "nama": "Match file contents across media", "butuh": ["inventaris"], "alat": [],
     "guna": "Finds files whose contents are identical on two different media."},
    # normalisasi reads what inventaris, waktu_fs, and jejak_windows produced. Without
    # these dependencies it could be run first and silently normalise less.
    {"id": "normalisasi", "nama": "Normalise traces to one format",
     "butuh": ["inventaris", "waktu_fs", "jejak_windows"], "alat": ["mesin"],
     "guna": "Puts every timestamp into one schema together with its original meaning."},
    {"id": "korelasi", "nama": "Determine direction and time", "butuh": ["normalisasi"], "alat": ["mesin"],
     "guna": "Assesses computer-side identity, device binding, direction, and the time interval."},
]
PETA_LANGKAH = {l["id"]: l for l in LANGKAH}


TUJUAN = [
    {"id": "salin",
     "nama": "Files copied from the computer to the media",
     "tanya": "Did the files on this medium come from the computer, and when",
     "langkah": ["hash", "arsip", "partisi", "ekspor", "inventaris", "waktu_fs",
                 "jejak_windows", "cocok_isi", "normalisasi", "korelasi"],
     "perlu": {"citra": 1, "artefak": ["usn", "lnk", "jumplist"]}},
    {"id": "perangkat",
     "nama": "Devices that were connected",
     "tanya": "Which media were ever connected to this computer",
     "langkah": ["hash", "arsip", "jejak_windows", "normalisasi", "korelasi"],
     "perlu": {"citra": 0, "artefak": ["setupapi", "registry", "evtx", "lnk", "jumplist", "shellbag"]}},
    {"id": "waktu",
     "nama": "File time history on the media",
     "tanya": "When were the files created, modified, and last accessed",
     "langkah": ["hash", "arsip", "partisi", "ekspor", "inventaris", "waktu_fs", "normalisasi"],
     "perlu": {"citra": 1, "artefak": []}},
]
PETA_TUJUAN = {t["id"]: t for t in TUJUAN}


def _ada(h: dict, peran: str) -> bool:
    return h["artefak"].get(peran, {}).get("status") == "ada"


def _mungkin(h: dict, peran: str) -> bool:
    return h["artefak"].get(peran, {}).get("status") in ("ada", "mungkin")


def _punya(h: dict, nama: str) -> bool:
    return bool(h.get("turunan", {}).get(nama))


def jumlah_media(h: dict) -> int:
    """Distinct media available: images plus media found in existing inventories.

    An inventory file holds one medium (PC, USB02, ...). Two inventories of the
    same medium (e.g. usb02.json and usb02_complete.json) still count as one.
    Older scan results carry no media list; the file is then read once.
    """
    media: set[str] = set()
    for b in h.get("turunan", {}).get("inventaris", []):
        if "media" not in b:
            b["media"] = _media_dalam(b.get("path", ""))
        media.update(b["media"])
    return len(h.get("citra", [])) + len(media)


def _media_dalam(jalur: str) -> list[str]:
    try:
        isi = json.loads(Path(jalur).read_text(encoding="utf-8-sig"))
    except (ValueError, OSError):
        return []
    if not isinstance(isi, list):
        return []
    return sorted({str(r["media_id"]) for r in isi if isinstance(r, dict) and r.get("media_id")})


SEMUA_JEJAK = ("usn", "lnk", "jumplist", "shellbag", "setupapi", "registry", "evtx")


def syarat(h: dict) -> dict[str, tuple[bool, str]]:
    """Whether each step has material. Computed from the scan result only."""
    n_citra = len(h["citra"])
    n_arsip = len(h["arsip"])
    ada_artefak = any(_ada(h, p) for p in SEMUA_JEJAK)
    mungkin_artefak = any(_mungkin(h, p) for p in SEMUA_JEJAK)
    terbaca = [c for c in h["citra"] if c.get("terbaca")]
    media_isi = jumlah_media(h)
    return {
        "hash": (True, ""),
        "arsip": (n_arsip > 0, "no archive present, the images are already raw"),
        "partisi": (len(terbaca) > 0, "no image whose partition table can be read"),
        "ekspor": (len(terbaca) > 0, "no image to export from"),
        "inventaris": (len(terbaca) > 0 or _punya(h, "inventaris"),
                       "nothing exported yet to inventory"),
        "waktu_fs": (len(terbaca) > 0 or _punya(h, "body_fls"),
                     "neither an image nor a file time metadata file"),
        "jejak_windows": (mungkin_artefak, "no Windows traces and no image that holds them"),
        "cocok_isi": (media_isi >= 2, "two media are needed for a comparison"),
        "normalisasi": (ada_artefak or mungkin_artefak or len(terbaca) > 0 or _punya(h, "body_fls"),
                        "nothing to normalise"),
        "korelasi": (ada_artefak or mungkin_artefak,
                     "no Windows traces, so direction and time cannot be assessed"),
    }


def alat_perlu(lid: str, h: dict, perkakas: dict | None = None) -> list[str]:
    """The tools a step really needs for this case.

    Sleuth Kit and Dissect only matter when there is an image to read. When the
    case directory already holds their output (an fls body file, Dissect JSON
    Lines), the step reads those files and needs neither tool.
    """
    alat = list(PETA_LANGKAH[lid]["alat"])
    terbaca = any(c.get("terbaca") for c in h["citra"])
    if lid == "waktu_fs" and not terbaca and _punya(h, "body_fls"):
        alat.remove("tsk")
    if lid == "arsip" and all(a.get("format") == "zip" for a in h["arsip"]):
        alat.remove("7z")
    if lid == "jejak_windows":
        ntfs = any((p.get("fs") or "") == "NTFS" for c in h["citra"] for p in c.get("partisi", []))
        if ntfs and not _ada(h, "usn") and (perkakas or {}).get("tsk", {}).get("ada"):
            alat = ["tsk"]
        elif any(_ada(h, p) for p in SEMUA_JEJAK):
            alat.remove("dissect")
    return alat


def cukup_bahan(tujuan: dict, h: dict) -> list[str]:
    """What is missing that makes this objective unreachable."""
    kurang = []
    perlu = tujuan["perlu"]
    tersedia_citra = jumlah_media(h)
    if tersedia_citra < perlu.get("citra", 0):
        kurang.append(f"{perlu['citra']} media image needed, {tersedia_citra} available")
    daftar = perlu.get("artefak") or []
    if daftar and not any(_mungkin(h, p) for p in daftar):
        from .pindai import NAMA_ARTEFAK
        kurang.append("needs " + " or ".join(NAMA_ARTEFAK[p] for p in daftar))
    return kurang


def susun(tujuan_id: str, h: dict, perkakas: dict | None = None) -> dict:
    """The procedure for one objective: steps used, steps dropped, tools required."""
    tujuan = PETA_TUJUAN.get(tujuan_id)
    if tujuan is None:
        raise KeyError(f"Unknown objective: {tujuan_id}")
    s = syarat(h)
    perkakas = perkakas if perkakas is not None else cari_perkakas()

    dipakai, gugur = [], []
    for lid in tujuan["langkah"]:
        berlaku, alasan = s.get(lid, (True, ""))
        if berlaku:
            dipakai.append(lid)
        else:
            gugur.append({"id": lid, "nama": PETA_LANGKAH[lid]["nama"], "alasan": alasan})

    urut = []
    for i, lid in enumerate(dipakai, 1):
        l = PETA_LANGKAH[lid]
        alat = alat_perlu(lid, h, perkakas)
        kurang = [k for k in alat if not perkakas.get(k, {}).get("ada")]
        urut.append({
            "nomor": i, "id": lid, "nama": l["nama"], "guna": l["guna"],
            "butuh": [b for b in l["butuh"] if b in dipakai],
            "alat": alat, "alat_kurang": kurang,
            "siap": not kurang,
        })

    perlu_alat = sorted({a for l in urut for a in l["alat"]})
    return {
        "tujuan": tujuan_id, "nama": tujuan["nama"], "tanya": tujuan["tanya"],
        "langkah": urut, "gugur": gugur,
        "perkakas": [dict(perkakas[a], kunci=a) for a in perlu_alat],
        "siap": all(l["siap"] for l in urut),
        "batas": batas_kesimpulan(tujuan_id, h),
    }


def batas_kesimpulan(tujuan_id: str, h: dict) -> list[dict]:
    """What the available evidence cannot establish. Computed, not listed."""
    b = []
    tersedia = lambda p: _mungkin(h, p)          # noqa: E731
    n_media = jumlah_media(h)

    if tujuan_id in ("salin", "waktu") and not tersedia("usn"):
        b.append({"hal": "Direction of copying", "sebab":
                  "Without a change journal, the presence of a file on the computer before it was "
                  "born on the medium cannot be established. Direction will be reported as unknown."})
    if not any(tersedia(p) for p in ("setupapi", "registry", "evtx")):
        b.append({"hal": "Device binding", "sebab":
                  "Without device install records, the time the medium was connected is unavailable, "
                  "which weakens the lower bound of the time interval."})
    if not tersedia("lnk") and not tersedia("jumplist"):
        b.append({"hal": "Links to the medium", "sebab":
                  "Without shortcuts or jump lists, nothing ties a file on the medium to any "
                  "activity on the computer."})
    if n_media < 2 and tujuan_id == "salin":
        b.append({"hal": "Content matching", "sebab":
                  "Only one medium is available, so file contents cannot be compared across media."})
    if not tersedia("shellbag"):
        b.append({"hal": "Folder browsing", "sebab":
                  "Without shellbags, the folder browsing history on the medium cannot be reconstructed."})
    for c in h["citra"]:
        if not c.get("terbaca"):
            b.append({"hal": f"Image {c['nama']}", "sebab":
                      c.get("catatan", "This image container cannot be read directly.")})
    return b
