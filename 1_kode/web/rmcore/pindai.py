"""Pemindaian direktori kasus.

Setiap berkas diklasifikasikan dari isinya, bukan dari namanya. Tidak ada
daftar nama berkas yang diharapkan: apa pun yang dimasukkan pemeriksa ke
direktori kasus diperiksa apa adanya, dan hasil pindai inilah yang nanti
menentukan prosedur mana yang berlaku.

Direktori kasus hanya dibaca. Satu-satunya tempat tulis adalah subdirektori
keluaran di dalam direktori itu.
"""
from __future__ import annotations

import json
import os
import struct
from pathlib import Path

SEKTOR = 512
CUPLIK = 1 << 16          # 64 KiB pertama, cukup untuk semua tanda pengenal
MAKS_BERKAS = 200_000     # pagar supaya direktori raksasa tidak menggantung

# Jenis partisi MBR yang lazim, dipakai hanya sebagai petunjuk awal.
MBR_JENIS = {
    0x07: "NTFS/exFAT", 0x0B: "FAT32", 0x0C: "FAT32 LBA", 0x0E: "FAT16 LBA",
    0x06: "FAT16", 0x04: "FAT16 <32M", 0x01: "FAT12", 0x27: "NTFS pemulihan",
    0x83: "Linux", 0x82: "Linux swap", 0xEE: "GPT pelindung", 0xEF: "EFI",
}


# --------------------------------------------------------------- utilitas
def ukuran_manusia(n: int) -> str:
    for satuan, batas in (("TB", 1 << 40), ("GB", 1 << 30), ("MB", 1 << 20), ("KB", 1 << 10)):
        if n >= batas:
            nilai = n / batas
            teks = f"{nilai:.1f}" if nilai < 100 else f"{nilai:.0f}"
            return teks.replace(".", ",") + " " + satuan
    return f"{n} byte"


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
    """Kenali sistem berkas dari sektor boot partisi."""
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


def _partisi_gpt(path: Path, ukuran: int) -> list[dict]:
    kepala = _baca(path, 512, SEKTOR)
    if kepala[:8] != b"EFI PART":
        return []
    awal_tabel = struct.unpack_from("<Q", kepala, 72)[0]
    jumlah = struct.unpack_from("<I", kepala, 80)[0]
    lebar = struct.unpack_from("<I", kepala, 84)[0]
    if not (0 < jumlah <= 256 and 0 < lebar <= 512):
        return []
    tabel = _baca(path, jumlah * lebar, awal_tabel * SEKTOR)
    keluar = []
    for i in range(jumlah):
        baris = tabel[i * lebar:(i + 1) * lebar]
        if len(baris) < 56 or baris[:16] == b"\x00" * 16:
            continue
        mulai, akhir = struct.unpack_from("<QQ", baris, 32)
        if mulai == 0 or akhir < mulai:
            continue
        nama = baris[56:128].decode("utf-16-le", "ignore").rstrip("\x00") or None
        boot = _baca(path, 512, mulai * SEKTOR)
        keluar.append({
            "nomor": len(keluar) + 1, "mulai_sektor": mulai,
            "panjang_sektor": akhir - mulai + 1,
            "ukuran": (akhir - mulai + 1) * SEKTOR,
            "fs": _fs_dari_boot(boot), "jenis": nama or "GPT", "skema": "GPT",
        })
    return [p for p in keluar if p["mulai_sektor"] * SEKTOR < ukuran]


def _partisi_mbr(path: Path, ukuran: int) -> list[dict]:
    sektor0 = _baca(path, 512)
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
            return _partisi_gpt(path, ukuran)
        boot = _baca(path, 512, mulai * SEKTOR)
        keluar.append({
            "nomor": len(keluar) + 1, "mulai_sektor": mulai, "panjang_sektor": panjang,
            "ukuran": panjang * SEKTOR, "fs": _fs_dari_boot(boot),
            "jenis": MBR_JENIS.get(jenis, f"0x{jenis:02X}"), "skema": "MBR",
        })
    return [p for p in keluar if p["mulai_sektor"] * SEKTOR < ukuran]


def baca_citra(path: Path, ukuran: int) -> dict | None:
    """Kembalikan uraian citra bila berkas ini benar-benar citra media."""
    kepala = _baca(path, 4096)
    if len(kepala) < 512:
        return None

    if kepala[:3] == b"EVF" or kepala[:8] == b"EVF2\x0d\x0a\x81\x00":
        return {"wadah": "EWF (E01)", "partisi": [], "terbaca": False,
                "catatan": "Citra E01 perlu dibuka oleh Sleuth Kit atau libewf sebelum partisinya terbaca"}
    if kepala[:8] == b"QFI\xfb" + b"\x00" * 4 or kepala[:4] == b"QFI\xfb":
        return {"wadah": "QCOW", "partisi": [], "terbaca": False,
                "catatan": "Citra QCOW perlu dikonversi ke mentah sebelum diperiksa"}
    if kepala[:7] == b"AFF\x00\x00\x00\x00":
        return {"wadah": "AFF", "partisi": [], "terbaca": False, "catatan": "Citra AFF belum didukung"}

    partisi = _partisi_mbr(path, ukuran) or _partisi_gpt(path, ukuran)
    if partisi:
        return {"wadah": "mentah", "partisi": partisi, "terbaca": True}

    fs = _fs_dari_boot(kepala[:512])          # citra satu volume tanpa tabel partisi
    if fs:
        return {"wadah": "mentah", "terbaca": True, "tanpa_tabel": True, "partisi": [
            {"nomor": 1, "mulai_sektor": 0, "panjang_sektor": ukuran // SEKTOR,
             "ukuran": ukuran, "fs": fs, "jenis": fs, "skema": "tanpa tabel partisi"}]}
    return None


def ringkas_citra(u: dict, ukuran: int) -> str:
    if not u.get("terbaca"):
        return f"{u['wadah']}, {ukuran_manusia(ukuran)}, {u.get('catatan', '')}".rstrip(", ")
    berisi = [p for p in u["partisi"] if p.get("fs")]
    utama = (max(berisi, key=lambda p: p["ukuran"])["fs"] if berisi
             else "sistem berkas tidak dikenali")
    n = len(u["partisi"])
    if u.get("tanpa_tabel"):
        return f"{utama} {ukuran_manusia(ukuran)}, satu volume tanpa tabel partisi"
    return f"{utama} {ukuran_manusia(ukuran)}, {n} partisi"


# ------------------------------------------------------ pengenalan artefak
def _baris_json(data: bytes, batas: int = 40):
    """Ambil beberapa objek JSON pertama dari berkas JSON Lines."""
    keluar = []
    for baris in _teks(data).splitlines()[:batas]:
        baris = baris.strip()
        if not baris.startswith("{"):
            continue
        try:
            keluar.append(json.loads(baris))
        except ValueError:
            continue
    return keluar


def _kenali_jsonl(data: bytes) -> tuple[str, str] | None:
    """Kenali keluaran Dissect dari bentuk recordnya."""
    baris = [r for r in _baris_json(data) if r.get("_type") != "recorddescriptor"]
    deskriptor = " ".join(
        str(r.get("name", "")) + " " + " ".join(map(str, r.get("fields", []) or []))
        for r in _baris_json(data) if r.get("_type") == "recorddescriptor")
    kunci = set()
    for r in baris[:20]:
        kunci |= set(r)
    teks = deskriptor.lower()

    if "usn" in kunci and "reason" in kunci:
        return "usn", f"{len(baris)} record jurnal perubahan"
    if "usnjrnl" in teks:
        return "usn", "keluaran usnjrnl"
    if kunci & {"lnk_path", "local_base_path", "lnk_net_name"}:
        contoh = " ".join(str(r.get("lnk_path", "")) for r in baris[:20]).lower()
        if "automaticdestinations" in contoh or "customdestinations" in contoh or "jumplist" in teks:
            return "jumplist", f"{len(baris)} tautan daftar lompat"
        return "lnk", f"{len(baris)} berkas pintasan"
    if kunci & {"serial", "vendor", "product"} and kunci & {"first_insert", "last_insert", "source"}:
        return "registry", f"{len(baris)} perangkat pada registry"
    if "shellbag" in teks or kunci & {"regf_mtime", "shellbag"} == {"shellbag"}:
        return "shellbag", f"{len(baris)} entri penelusuran folder"
    if baris and {"path", "ts"} <= kunci:
        return "dissect_lain", f"{len(baris)} record Dissect"
    return None


def _kenali_body_fls(data: bytes) -> str | None:
    """Body file keluaran fls: 11 ruas dipisah tanda pipa, lima ruas terakhir angka."""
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
        return f"{sah} baris metadata waktu berkas"
    return None


def _kenali_json_ternormalisasi(path: Path, data: bytes, ukuran: int) -> tuple[str, str] | None:
    """JSON hasil mesin korelasi: inventaris berkas, record bukti, atau hasil korelasi."""
    awal = _teks(data).lstrip()[:1]
    if awal not in ("[", "{"):
        return None
    if ukuran > 96 << 20:                      # terlalu besar untuk dibaca utuh
        cuplikan = _teks(data)
        if "artifact_correlation_v1" in cuplikan:
            return "korelasi", "hasil korelasi, berkas besar"
        if '"kind"' in cuplikan and "file_reference" in cuplikan:
            return "record_bukti", f"record bukti, {ukuran_manusia(ukuran)}"
        return None
    try:
        isi = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (ValueError, OSError):
        return None
    if isinstance(isi, dict):
        if isi.get("method") == "artifact_correlation_v1":
            return "korelasi", f"{len(isi.get('files', []))} berkas media sudah dinilai"
        if isi.get("method"):
            return "hasil_mesin", str(isi.get("method"))
        if "registry_usbstor" in isi or "setupapi_first_install" in isi:
            return "inventaris_perangkat", "inventaris perangkat"
        return None
    if isinstance(isi, list) and isi and isinstance(isi[0], dict):
        jenis = {r.get("kind") for r in isi[:200] if isinstance(r, dict)}
        if jenis <= {"file", "file_reference", "copy_operation"} and jenis:
            if jenis == {"file"}:
                return "inventaris", f"{len(isi)} berkas hasil ekspor"
            return "record_bukti", f"{len(isi)} record bukti"
    return None


def kenali(path: Path, ukuran: int) -> tuple[str, str, dict] | None:
    """Kembalikan (peran, keterangan, tambahan) atau None bila bukan bahan pemeriksaan."""
    if ukuran == 0:
        return None
    data = _baca(path)

    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "arsip", f"arsip 7z, {ukuran_manusia(ukuran)}", {"format": "7z"}
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "arsip", f"arsip zip, {ukuran_manusia(ukuran)}", {"format": "zip"}
    if data[:6] in (b"Rar!\x1a\x07",):
        return "arsip", f"arsip rar, {ukuran_manusia(ukuran)}", {"format": "rar"}
    if data[:6] == b"\xfd7zXZ\x00" or data[:2] == b"\x1f\x8b":
        return "arsip", f"arsip terkompresi, {ukuran_manusia(ukuran)}", {"format": "gz/xz"}

    if ukuran >= 1 << 20:
        uraian = baca_citra(path, ukuran)
        if uraian:
            return "citra", ringkas_citra(uraian, ukuran), uraian

    if data[:4] == b"regf":
        nama = path.name.lower()
        peran = "shellbag" if nama.startswith("ntuser") else "hive"
        ket = "hive NTUSER.DAT, sumber riwayat penelusuran folder" if peran == "shellbag" \
            else f"hive registry {path.name}"
        return peran, ket, {}
    if data[:8] == b"\x4c\x00\x00\x00\x01\x14\x02\x00":
        return "lnk", "berkas pintasan Windows", {}
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" and "destinations-ms" in path.name.lower():
        return "jumplist", "berkas daftar lompat", {}

    cuplikan = _teks(data[:CUPLIK])
    if "[Device Install" in cuplikan and "Section start" in cuplikan:
        n = cuplikan.count("[Device Install")
        return "setupapi", f"log pemasangan perangkat, {n}+ catatan", {}

    jl = _kenali_jsonl(data)
    if jl:
        return jl[0], jl[1], {}

    jn = _kenali_json_ternormalisasi(path, data, ukuran)
    if jn:
        return jn[0], jn[1], {}

    body = _kenali_body_fls(data)
    if body:
        return "body_fls", body, {}
    return None


# ------------------------------------------------------------- pemindaian
PERAN_ARTEFAK = ("usn", "lnk", "jumplist", "shellbag", "setupapi", "registry")
NAMA_ARTEFAK = {
    "usn": "USN journal", "lnk": "LNK", "jumplist": "Jumplist",
    "shellbag": "Shellbag", "setupapi": "setupapi", "registry": "Registry USB",
}


def pindai(folder: str | os.PathLike, nama_keluaran: str = "_rm_out") -> dict:
    akar = Path(folder).expanduser()
    if not akar.is_dir():
        raise FileNotFoundError(f"Direktori kasus tidak ditemukan: {akar}")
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
        subdir[:] = [d for d in subdir if not d.startswith(".")]
        for nama in berkas:
            if dilihat >= MAKS_BERKAS:
                peringatan.append(
                    f"Pemindaian dihentikan pada {MAKS_BERKAS} berkas. Persempit direktori kasus.")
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
                turunan.setdefault(peran, []).append(baris)
        if dilihat >= MAKS_BERKAS:
            break

    # Berkas pintasan dan daftar lompat sering berjumlah ratusan. Yang diringkas
    # hanya keterangannya; daftar sumber tetap utuh supaya langkah berikutnya
    # membaca berkas yang sebenarnya, bukan ringkasan.
    ringkasan_det = {}
    for peran in ("lnk", "jumplist"):
        if len(artefak[peran]) > 3:
            induk_umum = os.path.commonpath([b["path"] for b in artefak[peran]])
            ringkasan_det[peran] = (f"{len(artefak[peran])} berkas pada "
                                    f"{os.path.relpath(induk_umum, akar)}")

    citra.sort(key=lambda b: -b["ukuran"])
    ntfs = [b for b in citra if any((p.get("fs") or "") == "NTFS" for p in b.get("partisi", []))]

    # Usulan peran, bukan keputusan: citra NTFS terbesar biasanya komputer,
    # sisanya media lepas. Pemeriksa dapat mengubahnya sebelum prosedur disusun.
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
                       else f"{len(ada)} sumber, termasuk {ada[0]['nama']}"),
                "sumber": [b["relatif"] for b in ada],
                "sumber_penuh": [b["path"] for b in ada],
            }
        elif ntfs:
            ringkas_artefak[peran] = {
                "status": "mungkin",
                "det": f"belum diekspor, kemungkinan berada di dalam {ntfs[0]['nama']}",
                "sumber": [], "sumber_penuh": [], "perlu": "Dissect",
            }
        else:
            ringkas_artefak[peran] = {"status": "tidak", "det": "tidak ada sumber",
                                      "sumber": [], "sumber_penuh": []}

    if not citra and not arsip and not any(
            v["status"] == "ada" for v in ringkas_artefak.values()) and not turunan:
        peringatan.append("Tidak ada bahan pemeriksaan yang dikenali pada direktori ini.")
    if arsip and not citra:
        peringatan.append("Citra media masih berada di dalam arsip dan perlu dibuka lebih dulu.")

    return {
        "folder": str(akar), "tulis": nama_keluaran,
        "keluaran": str(keluaran), "diperiksa": dilihat,
        "citra": citra, "arsip": arsip, "artefak": ringkas_artefak,
        "turunan": turunan, "lain": lain, "peringatan": peringatan,
    }
