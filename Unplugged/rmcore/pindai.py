"""Scanning of the case directory.

Every file is classified by its contents, never by its name. There is no list
of expected filenames: whatever the examiner puts in the case directory is
examined as it is, and the scan result is what later decides which procedure
applies.

The case directory is opened read only. The only place written to is the
output subdirectory inside it.
"""
from __future__ import annotations

import json
import os
import re
import struct
import zipfile
import zlib
from pathlib import Path

from .ewf import CitraEwf, nomor_segmen
from .mentah import teks_reg

SEKTOR = 512
CUPLIK = 1 << 16          # first 64 KiB, enough for every signature
MAKS_BERKAS = 200_000     # guard so a huge directory cannot hang the scan

# Common MBR partition types, used only as a first hint.
MBR_JENIS = {
    0x07: "NTFS/exFAT", 0x0B: "FAT32", 0x0C: "FAT32 LBA", 0x0E: "FAT16 LBA",
    0x06: "FAT16", 0x04: "FAT16 <32M", 0x01: "FAT12", 0x27: "NTFS recovery",
    0x83: "Linux", 0x82: "Linux swap", 0xEE: "GPT protective", 0xEF: "EFI",
}


# --------------------------------------------------------------- utilitas
def ukuran_manusia(n: int) -> str:
    for satuan, batas in (("TB", 1 << 40), ("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= batas:
            nilai = n / batas
            teks = f"{nilai:.1f}" if nilai < 100 else f"{nilai:.0f}"
            return teks + " " + satuan
    return f"{n} bytes"


def jml(n: int, tunggal: str, jamak: str | None = None) -> str:
    """Count with the right singular or plural noun."""
    return f"{n} {tunggal if n == 1 else (jamak or tunggal + 's')}"


def _baca(path: Path, panjang: int = CUPLIK, posisi: int = 0) -> bytes:
    try:
        with path.open("rb") as f:
            f.seek(posisi)
            return f.read(panjang)
    except OSError:
        return b""


def _teks(data: bytes) -> str:
    return data.decode("latin-1", "replace")


# --------------------------------------------------------- pembacaan citra
def _fs_dari_boot(boot: bytes) -> str | None:
    """Identify the file system from the partition boot sector."""
    if len(boot) < 512:
        return None
    if boot[3:11] == b"NTFS    ":
        return "NTFS"
    if boot[3:11] == b"EXFAT   ":
        return "exFAT"
    if boot[82:87] == b"FAT32":
        return "FAT32"
    if boot[54:59] in (b"FAT16", b"FAT12", b"FAT  "):
        return boot[54:59].decode().strip() or "FAT"
    return None


def _partisi_gpt(baca, ukuran: int) -> list[dict]:
    kepala = baca(512, SEKTOR)
    if kepala[:8] != b"EFI PART":
        return []
    awal_tabel = struct.unpack_from("<Q", kepala, 72)[0]
    jumlah = struct.unpack_from("<I", kepala, 80)[0]
    lebar = struct.unpack_from("<I", kepala, 84)[0]
    if not (0 < jumlah <= 256 and 0 < lebar <= 512):
        return []
    tabel = baca(jumlah * lebar, awal_tabel * SEKTOR)
    keluar = []
    for i in range(jumlah):
        baris = tabel[i * lebar:(i + 1) * lebar]
        if len(baris) < 56 or baris[:16] == b"\x00" * 16:
            continue
        mulai, akhir = struct.unpack_from("<QQ", baris, 32)
        if mulai == 0 or akhir < mulai:
            continue
        nama = baris[56:128].decode("utf-16-le", "ignore").rstrip("\x00") or None
        boot = baca(512, mulai * SEKTOR)
        keluar.append({
            "nomor": len(keluar) + 1, "mulai_sektor": mulai,
            "panjang_sektor": akhir - mulai + 1,
            "ukuran": (akhir - mulai + 1) * SEKTOR,
            "fs": _fs_dari_boot(boot), "jenis": nama or "GPT", "skema": "GPT",
        })
    return [p for p in keluar if p["mulai_sektor"] * SEKTOR < ukuran]


def _partisi_mbr(baca, ukuran: int) -> list[dict]:
    sektor0 = baca(512, 0)
    if len(sektor0) < 512 or sektor0[510:512] != b"\x55\xaa":
        return []
    keluar = []
    for i in range(4):
        e = sektor0[446 + i * 16: 462 + i * 16]
        jenis = e[4]
        mulai, panjang = struct.unpack_from("<II", e, 8)
        if jenis == 0 or panjang == 0:
            continue
        if jenis == 0xEE:                      # GPT pelindung
            return _partisi_gpt(baca, ukuran)
        boot = baca(512, mulai * SEKTOR)
        keluar.append({
            "nomor": len(keluar) + 1, "mulai_sektor": mulai, "panjang_sektor": panjang,
            "ukuran": panjang * SEKTOR, "fs": _fs_dari_boot(boot),
            "jenis": MBR_JENIS.get(jenis, f"0x{jenis:02X}"), "skema": "MBR",
        })
    return [p for p in keluar if p["mulai_sektor"] * SEKTOR < ukuran]


def baca_citra(path: Path, ukuran: int) -> dict | None:
    """Describe the image when this file really is a media image."""
    kepala = _baca(path, 4096)
    if len(kepala) < 512:
        return None

    if nomor_segmen(kepala):
        try:
            with CitraEwf(path) as c:
                u = _uraian(c.baca, c.ukuran)
                u.update(wadah="E01", ukuran_media=c.ukuran)
                if not u["terbaca"]:
                    u["catatan"] = "no partition or file system was recognised inside this E01 image"
                return u
        except (OSError, ValueError, struct.error, zlib.error) as e:
            return {"wadah": "E01", "partisi": [], "terbaca": False,
                    "catatan": f"this E01 image could not be read: {e}"}
    if kepala[:4] == b"EVF2" or kepala[:3] == b"LVF":
        return {"wadah": "EWF", "partisi": [], "terbaca": False,
                "catatan": "Ex01 and L01 images are not supported, export the image as E01 or raw"}
    if kepala[:8] == b"QFI\xfb" + b"\x00" * 4 or kepala[:4] == b"QFI\xfb":
        return {"wadah": "QCOW", "partisi": [], "terbaca": False,
                "catatan": "a QCOW image must be converted to raw before it can be examined"}
    if kepala[:7] == b"AFF\x00\x00\x00\x00":
        return {"wadah": "AFF", "partisi": [], "terbaca": False, "catatan": "AFF images are not supported yet"}

    u = _uraian(lambda panjang, posisi: _baca(path, panjang, posisi), ukuran)
    if not u["terbaca"]:
        return None
    u["wadah"] = "raw"
    return u


def _uraian(baca, ukuran: int) -> dict:
    """Partitions and disk signature, read through baca(length, offset)."""
    awal = baca(512, 0)
    fs = _fs_dari_boot(awal)                  # citra satu volume tanpa tabel partisi
    partisi = [] if fs else _partisi_mbr(baca, ukuran) or _partisi_gpt(baca, ukuran)
    if partisi:
        u = {"partisi": partisi, "terbaca": True}
        if partisi[0]["skema"] == "MBR" and awal[440:444] != bytes(4):
            u["tanda_disk"] = awal[440:444].hex()
        return u
    if fs:
        return {"terbaca": True, "tanpa_tabel": True, "partisi": [
            {"nomor": 1, "mulai_sektor": 0, "panjang_sektor": ukuran // SEKTOR,
             "ukuran": ukuran, "fs": fs, "jenis": fs, "skema": "no partition table"}]}
    return {"partisi": [], "terbaca": False}


def ringkas_citra(u: dict, ukuran: int) -> str:
    if not u.get("terbaca"):
        return f"{u['wadah']}, {ukuran_manusia(ukuran)}, {u.get('catatan', '')}".rstrip(", ")
    berisi = [p for p in u["partisi"] if p.get("fs")]
    utama = (max(berisi, key=lambda p: p["ukuran"])["fs"] if berisi
             else "unrecognised file system")
    n = len(u["partisi"])
    besar = ukuran_manusia(u.get("ukuran_media") or ukuran)
    wadah = f", {u['wadah']} file of {ukuran_manusia(ukuran)}" if u.get("ukuran_media") else ""
    if u.get("tanpa_tabel"):
        return f"{utama} {besar}, single volume, no partition table{wadah}"
    return f"{utama} {besar}, " + jml(n, "partition") + wadah


# ------------------------------------------------------ pengenalan artefak
def _baris_json(data: bytes, batas: int = 40):
    """Take the first few JSON objects from a JSON Lines file."""
    keluar = []
    teks = _teks(data)
    if teks.startswith("\xef\xbb\xbf"):          # UTF-8 byte order mark, read as latin-1
        teks = teks[3:]
    for baris in teks.splitlines()[:batas]:
        baris = baris.strip()
        if not baris.startswith("{"):
            continue
        try:
            keluar.append(json.loads(baris))
        except ValueError:
            continue
    return keluar


def _kenali_jsonl(data: bytes) -> tuple[str, str] | None:
    """Identify Dissect output from the shape of its records."""
    baris = [r for r in _baris_json(data) if r.get("_type") != "recorddescriptor"]
    deskriptor = " ".join(
        str(r.get("name", "")) + " " + " ".join(map(str, r.get("fields", []) or []))
        + " " + str(r.get("_data", ""))          # Dissect writes ["windows/shellbag", [...]]
        for r in _baris_json(data) if r.get("_type") == "recorddescriptor")
    kunci = set()
    for r in baris[:20]:
        kunci |= set(r)
    teks = deskriptor.lower()

    if "usn" in kunci and "reason" in kunci:
        return "usn", jml(len(baris), "change journal record")
    if "usnjrnl" in teks:
        return "usn", "usnjrnl output"
    if kunci & {"lnk_path", "local_base_path", "lnk_net_name"}:
        contoh = " ".join(str(r.get("lnk_path", "")) for r in baris[:20]).lower()
        if "automaticdestinations" in contoh or "customdestinations" in contoh or "jumplist" in teks:
            return "jumplist", jml(len(baris), "jump list entry", "jump list entries")
        return "lnk", jml(len(baris), "shortcut record")
    if kunci & {"serial", "vendor", "product"} and kunci & {"first_insert", "last_insert", "source"}:
        return "registry", jml(len(baris), "device") + " in the registry"
    if "shellbag" in teks or kunci & {"regf_mtime", "shellbag"} == {"shellbag"}:
        return "shellbag", jml(len(baris), "folder browsing entry", "folder browsing entries")
    if baris and {"path", "ts"} <= kunci:
        return "dissect_lain", jml(len(baris), "Dissect record")
    return None


def _kenali_body_fls(data: bytes) -> str | None:
    """An fls body file: 11 pipe separated fields, the last five numeric."""
    baris = [b for b in _teks(data).splitlines() if b.strip()][:200]
    if len(baris) < 2:
        return None
    sah = 0
    for b in baris:
        ruas = b.split("|")
        if len(ruas) < 11:
            continue
        if all(r.strip().lstrip("-").isdigit() for r in ruas[-5:]):
            sah += 1
    if sah >= max(2, len(baris) // 2):
        return jml(sah, "line") + " of file time metadata"
    return None


def _kenali_json_ternormalisasi(path: Path, data: bytes, ukuran: int) -> tuple | None:
    """JSON from the correlation engine: file inventory, evidence records, or results."""
    awal = _teks(data).removeprefix("\xef\xbb\xbf").lstrip()[:1]
    if awal not in ("[", "{"):
        return None
    if ukuran > 96 << 20:                      # too large to read whole
        cuplikan = _teks(data)
        if "artifact_correlation_v1" in cuplikan:
            return "korelasi", "correlation result, large file"
        if '"kind"' in cuplikan and "file_reference" in cuplikan:
            return "record_bukti", f"evidence records, {ukuran_manusia(ukuran)}"
        return None
    try:
        isi = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    except (ValueError, OSError):
        return None
    if isinstance(isi, dict):
        if isi.get("method") == "artifact_correlation_v1":
            return "korelasi", jml(len(isi.get("files", [])), "media file") + " already assessed"
        if isi.get("method"):
            return "hasil_mesin", str(isi.get("method"))
        zona = _zona_utc(isi.get("utc_offset"))
        if zona is not None:
            return ("info_sistem", f"computer time zone UTC{zona:+d}", {"zona": zona})
        if "registry_usbstor" in isi or "setupapi_first_install" in isi:
            return "inventaris_perangkat", "device inventory"
        nilai = [v for v in isi.values() if isinstance(v, dict)]
        if nilai and len(nilai) == len(isi) and all("serial" in v for v in nilai):
            return "peta_perangkat", jml(len(nilai), "medium", "media") + " mapped to a serial number"
        return None
    if isinstance(isi, list) and isi and isinstance(isi[0], dict):
        jenis = {r.get("kind") for r in isi[:200] if isinstance(r, dict)}
        if jenis <= {"file", "file_reference", "copy_operation"} and jenis:
            if jenis == {"file"}:
                media = sorted({str(r["media_id"]) for r in isi
                                if isinstance(r, dict) and r.get("media_id")})
                det = jml(len(isi), "exported file") + (f", medium {', '.join(media)}" if media else "")
                return "inventaris", det, {"media": media}
            return "record_bukti", jml(len(isi), "evidence record")
    return None


def _zona_utc(nilai) -> int | None:
    m = re.fullmatch(r"([+-]?)(\d{1,2}):?(\d{2})?(?::\d{2})?", str(nilai or "").strip())
    if not m or (m[3] or "00") != "00" or int(m[2]) > 14:
        return None
    return -int(m[2]) if m[1] == "-" else int(m[2])


def _dokumen_zip(path: Path) -> bool:
    """Office and OpenDocument files are zip containers, not evidence archives."""
    try:
        with zipfile.ZipFile(path) as z:
            nama = set(z.namelist())
    except (OSError, zipfile.BadZipFile):
        return False
    return "[Content_Types].xml" in nama or "mimetype" in nama


def _kenali_reg(data: bytes) -> str | None:
    teks = teks_reg(data[:len(data) - len(data) % 2])
    if not teks.startswith("Windows Registry Editor"):
        return None
    for kunci, uraian in (("\\Enum\\USBSTOR", "USB storage devices"), ("\\Enum\\USB", "USB devices"),
                          ("\\MountedDevices", "mounted devices"), ("\\MountPoints2", "mount points per user"),
                          ("\\DeviceClasses", "device classes")):
        if kunci.lower() in teks[:4000].lower():
            return "registry export, " + uraian
    return None


def kenali(path: Path, ukuran: int) -> tuple[str, str, dict] | None:
    """Return (role, description, extra), or None when this is not examination material."""
    if ukuran == 0:
        return None
    data = _baca(path)

    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "arsip", f"7z archive, {ukuran_manusia(ukuran)}", {"format": "7z"}
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        if _dokumen_zip(path):
            return None
        return "arsip", f"zip archive, {ukuran_manusia(ukuran)}", {"format": "zip"}
    if data[:6] in (b"Rar!\x1a\x07",):
        return "arsip", f"rar archive, {ukuran_manusia(ukuran)}", {"format": "rar"}
    if data[:6] == b"\xfd7zXZ\x00" or data[:2] == b"\x1f\x8b":
        return "arsip", f"compressed archive, {ukuran_manusia(ukuran)}", {"format": "gz/xz"}

    segmen = nomor_segmen(data)
    if segmen and segmen > 1:                  # .E02 and later are read through their .E01
        return None
    if ukuran >= 1 << 20 or segmen:
        uraian = baca_citra(path, ukuran)
        if uraian:
            return "citra", ringkas_citra(uraian, ukuran), uraian

    if data[:4] == b"regf":
        nama = path.name.lower()
        peran = "shellbag" if nama.startswith("ntuser") else "hive"
        ket = "NTUSER.DAT hive, source of folder browsing history" if peran == "shellbag" \
            else f"registry hive {path.name}"
        return peran, ket, {}
    if data[:8] == b"\x4c\x00\x00\x00\x01\x14\x02\x00":
        return "lnk", "Windows shortcut file", {}
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and "destinations-ms" in path.name.lower():
        return "jumplist", "jump list file", {}
    if path.name.lower().endswith(".customdestinations-ms") and b"\x4c\x00\x00\x00\x01\x14\x02\x00" in data:
        return "jumplist", "jump list file", {}
    if data[:8] == b"ElfFile\x00":
        return "evtx", "Windows event log", {}
    if data[:4] == b"MAM\x04" or data[4:8] == b"SCCA":
        return "prefetch", "prefetch file", {}
    reg = _kenali_reg(data)
    if reg:
        return "registry", reg, {}

    cuplikan = _teks(data[:CUPLIK])
    if "[Device Install" in cuplikan and "Section start" in cuplikan:
        n = cuplikan.count("[Device Install")
        return "setupapi", "device install log, at least " + jml(n, "entry", "entries"), {}

    jl = _kenali_jsonl(data)
    if jl:
        return jl[0], jl[1], {}

    jn = _kenali_json_ternormalisasi(path, data, ukuran)
    if jn:
        return jn[0], jn[1], (jn[2] if len(jn) > 2 else {})

    body = _kenali_body_fls(data)
    if body:
        return "body_fls", body, {}
    return None


# ------------------------------------------------------------- pemindaian
PERAN_ARTEFAK = ("usn", "lnk", "jumplist", "shellbag", "setupapi", "registry", "evtx", "prefetch")
DARI_CITRA = ("usn", "lnk", "jumplist", "setupapi", "evtx")   # Sleuth Kit is enough for these
NAMA_ARTEFAK = {
    "usn": "USN journal", "lnk": "LNK", "jumplist": "Jump list",
    "shellbag": "Shellbag", "setupapi": "setupapi", "registry": "USB registry",
    "evtx": "Event log", "prefetch": "Prefetch",
}


def pindai(folder: str | os.PathLike, nama_keluaran: str = "_rm_out") -> dict:
    akar = Path(folder).expanduser()
    if not akar.is_dir():
        raise FileNotFoundError(f"Case directory not found: {akar}")
    akar = akar.resolve()
    keluaran = akar / nama_keluaran

    citra, arsip, lepas, lain = [], [], [], 0
    artefak: dict[str, list] = {p: [] for p in PERAN_ARTEFAK}
    turunan: dict[str, list] = {}
    peringatan: list[str] = []
    dilihat = 0

    for induk, subdir, berkas in os.walk(akar):
        p_induk = Path(induk)
        if keluaran == p_induk or keluaran in p_induk.parents:
            subdir[:] = []
            continue
        if "keadaan.json" in berkas and "jejak.jsonl" in berkas:    # output of an earlier run
            subdir[:] = []
            continue
        subdir[:] = [d for d in subdir if not d.startswith(".")]
        for nama in berkas:
            if dilihat >= MAKS_BERKAS:
                peringatan.append(
                    f"Scanning stopped at {MAKS_BERKAS} files. Narrow the case directory.")
                break
            dilihat += 1
            jalur = p_induk / nama
            try:
                if jalur.is_symlink() or not jalur.is_file():
                    continue
                ukuran = jalur.stat().st_size
            except OSError:
                continue
            hasil = kenali(jalur, ukuran)
            if hasil is None:
                lain += 1
                continue
            peran, ket, tambahan = hasil
            baris = {"nama": nama, "relatif": str(jalur.relative_to(akar)),
                     "path": str(jalur), "ukuran": ukuran, "det": ket}
            if peran == "citra":
                baris.update(tambahan)
                citra.append(baris)
            elif peran == "arsip":
                baris.update(tambahan)
                arsip.append(baris)
            elif peran in artefak:
                artefak[peran].append(baris)
            else:
                baris.update(tambahan)
                turunan.setdefault(peran, []).append(baris)
        if dilihat >= MAKS_BERKAS:
            break

    # Shortcut and jump list files often run into the hundreds. Only the
    # description is condensed; the source list stays whole so later steps read
    # the real files rather than a summary.
    ringkasan_det = {}
    for peran in ("lnk", "jumplist", "evtx", "prefetch", "registry"):
        if len(artefak[peran]) > 3:
            induk_umum = os.path.commonpath([b["path"] for b in artefak[peran]])
            letak = os.path.relpath(induk_umum, akar)
            ringkasan_det[peran] = (jml(len(artefak[peran]), "file")
                                    + (f" under {letak}" if letak != "." else " in the case directory"))

    citra.sort(key=lambda b: -b["ukuran"])
    ntfs = [b for b in citra if any((p.get("fs") or "") == "NTFS" for p in b.get("partisi", []))]

    # A proposal, not a decision: the largest NTFS image is usually the
    # computer and the rest removable media. The examiner can change this
    # before the procedure is derived.
    for i, b in enumerate(citra):
        b["media_id"] = f"M{i + 1:02d}"
        b["peran"] = "komputer" if (ntfs and b is ntfs[0]) else "media"

    ringkas_artefak = {}
    for peran in PERAN_ARTEFAK:
        ada = artefak[peran]
        if ada:
            ringkas_artefak[peran] = {
                "status": "ada",
                "det": ringkasan_det.get(peran) or (ada[0]["det"] if len(ada) == 1
                       else jml(len(ada), "source") + f", including {ada[0]['nama']}"),
                "sumber": [b["relatif"] for b in ada],
                "sumber_penuh": [b["path"] for b in ada],
            }
        elif ntfs:
            ringkas_artefak[peran] = {
                "status": "mungkin",
                "det": f"not exported yet, likely inside {ntfs[0]['nama']}",
                "sumber": [], "sumber_penuh": [],
                "perlu": "Sleuth Kit" if peran in DARI_CITRA else "Dissect",
            }
        else:
            ringkas_artefak[peran] = {"status": "tidak", "det": "no source",
                                      "sumber": [], "sumber_penuh": []}

    if not citra and not arsip and not any(
            v["status"] == "ada" for v in ringkas_artefak.values()) and not turunan:
        peringatan.append("No examination material was recognised in this directory.")
    if arsip and not citra:
        peringatan.append("The media image is still inside an archive and must be extracted first.")

    return {
        "folder": str(akar), "tulis": nama_keluaran,
        "keluaran": str(keluaran), "diperiksa": dilihat,
        "citra": citra, "arsip": arsip, "artefak": ringkas_artefak,
        "turunan": turunan, "lain": lain, "peringatan": peringatan,
    }
