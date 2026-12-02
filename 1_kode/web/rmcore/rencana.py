"""Penurunan prosedur: tujuan pemeriksaan disilangkan dengan hasil pindai.

Tidak ada daftar langkah tetap. Yang menentukan adalah apa yang benar-benar
ditemukan di direktori kasus dan pertanyaan apa yang ingin dijawab. Langkah
yang tidak punya bahan tidak dimasukkan, dan alasannya dicatat.
"""
from __future__ import annotations

import shutil


# --------------------------------------------------------------- perkakas
PERKAKAS = {
    "7z": {"nama": "7-Zip", "perintah": ["7z", "7za", "7zz"],
           "guna": "membuka arsip", "pasang": "https://www.7-zip.org"},
    "tsk": {"nama": "Sleuth Kit", "perintah": ["tsk_recover", "fls", "mmls"],
            "guna": "mengekspor berkas dan menyusun waktu dari citra",
            "pasang": "https://www.sleuthkit.org/sleuthkit/download.php"},
    "dissect": {"nama": "Dissect", "perintah": ["target-query"],
                "guna": "mengurai jejak Windows dari dalam citra",
                "pasang": "pip install dissect.target"},
    "mesin": {"nama": "Mesin korelasi", "perintah": [],
              "guna": "mendaftar isi media, menyeragamkan jejak, dan menyimpulkan",
              "pasang": "tunjukkan folder yang memuat usb_forensics.py, "
                        "tahap_b_adapter.py, dan tahap_d_korelasi.py"},
}


def cari_perkakas(tambahan: dict[str, str] | None = None) -> dict[str, dict]:
    """Periksa perkakas luar yang terpasang. tambahan = jalur yang diatur pemeriksa."""
    tambahan = tambahan or {}
    hasil = {}
    for kunci, info in PERKAKAS.items():
        if kunci == "mesin":
            from . import mesin as M
            folder = M.cari(tambahan.get("mesin"))
            hasil[kunci] = {"nama": info["nama"], "guna": info["guna"],
                            "pasang": info["pasang"], "ada": bool(folder),
                            "jalur": str(folder) if folder else None}
            continue
        jalur = tambahan.get(kunci)
        if jalur:
            ditemukan = shutil.which(jalur) or (jalur if shutil.which(jalur) else None)
        else:
            ditemukan = next((shutil.which(p) for p in info["perintah"] if shutil.which(p)), None)
        hasil[kunci] = {"nama": info["nama"], "guna": info["guna"], "pasang": info["pasang"],
                        "ada": bool(ditemukan), "jalur": ditemukan}
    return hasil


# ---------------------------------------------------------------- langkah
# butuh   : langkah yang harus selesai lebih dulu
# alat    : perkakas luar yang wajib ada
# syarat  : (apakah berlaku, alasan bila tidak) dihitung dari hasil pindai
LANGKAH = [
    {"id": "hash", "nama": "Rekam sidik jari bukti", "butuh": [], "alat": [],
     "guna": "Menghitung SHA-256 setiap barang bukti supaya perubahan apa pun terdeteksi."},
    {"id": "arsip", "nama": "Buka arsip", "butuh": ["hash"], "alat": ["7z"],
     "guna": "Mengeluarkan citra media dari arsip ke direktori keluaran."},
    {"id": "partisi", "nama": "Baca tabel partisi", "butuh": ["hash"], "alat": [],
     "guna": "Menentukan letak dan jenis setiap volume di dalam citra."},
    {"id": "ekspor", "nama": "Ekspor berkas dari citra", "butuh": ["partisi"], "alat": ["tsk"],
     "guna": "Menyalin isi volume ke direktori keluaran, termasuk berkas yang sudah dihapus."},
    {"id": "inventaris", "nama": "Catat isi media", "butuh": ["ekspor"], "alat": ["mesin"],
     "guna": "Mendaftar setiap berkas hasil ekspor beserta SHA-256 dan ukurannya."},
    {"id": "waktu_fs", "nama": "Susun waktu berkas", "butuh": ["partisi"], "alat": ["tsk"],
     "guna": "Membaca waktu buat, ubah, dan akses dari metadata sistem berkas."},
    {"id": "jejak_windows", "nama": "Urai jejak Windows", "butuh": ["hash"], "alat": ["dissect"],
     "guna": "Mengambil jurnal perubahan, pintasan, daftar lompat, dan catatan perangkat."},
    {"id": "cocok_isi", "nama": "Cocokkan isi berkas antar media", "butuh": ["inventaris"], "alat": [],
     "guna": "Mencari berkas beridentik isi di dua media berbeda."},
    {"id": "normalisasi", "nama": "Satukan jejak ke satu format", "butuh": [], "alat": ["mesin"],
     "guna": "Menyeragamkan setiap stempel waktu beserta arti aslinya."},
    {"id": "korelasi", "nama": "Simpulkan arah dan waktu", "butuh": ["normalisasi"], "alat": ["mesin"],
     "guna": "Menilai identitas sisi komputer, pengikatan perangkat, arah, dan selang waktu."},
]
PETA_LANGKAH = {l["id"]: l for l in LANGKAH}


TUJUAN = [
    {"id": "salin",
     "nama": "Berkas disalin dari komputer ke media",
     "tanya": "Apakah berkas di media ini berasal dari komputer, dan kapan",
     "langkah": ["hash", "arsip", "partisi", "ekspor", "inventaris", "waktu_fs",
                 "jejak_windows", "cocok_isi", "normalisasi", "korelasi"],
     "perlu": {"citra": 1, "artefak": ["usn", "lnk", "jumplist"]}},
    {"id": "perangkat",
     "nama": "Perangkat yang pernah terhubung",
     "tanya": "Media apa saja yang pernah terhubung ke komputer ini",
     "langkah": ["hash", "arsip", "jejak_windows", "normalisasi", "korelasi"],
     "perlu": {"citra": 0, "artefak": ["setupapi", "registry", "lnk", "jumplist", "shellbag"]}},
    {"id": "waktu",
     "nama": "Riwayat waktu berkas pada media",
     "tanya": "Kapan berkas dibuat, diubah, dan terakhir diakses",
     "langkah": ["hash", "arsip", "partisi", "ekspor", "inventaris", "waktu_fs", "normalisasi"],
     "perlu": {"citra": 1, "artefak": []},
     "turunan": True},
]
PETA_TUJUAN = {t["id"]: t for t in TUJUAN}


def _ada(h: dict, peran: str) -> bool:
    return h["artefak"].get(peran, {}).get("status") == "ada"


def _mungkin(h: dict, peran: str) -> bool:
    return h["artefak"].get(peran, {}).get("status") in ("ada", "mungkin")


def _punya(h: dict, nama: str) -> bool:
    return bool(h.get("turunan", {}).get(nama))


def syarat(h: dict) -> dict[str, tuple[bool, str]]:
    """Apakah setiap langkah punya bahan. Dihitung dari hasil pindai saja."""
    n_citra = len(h["citra"])
    n_arsip = len(h["arsip"])
    ada_artefak = any(_ada(h, p) for p in ("usn", "lnk", "jumplist", "shellbag", "setupapi", "registry"))
    mungkin_artefak = any(_mungkin(h, p) for p in ("usn", "lnk", "jumplist", "shellbag", "setupapi", "registry"))
    terbaca = [c for c in h["citra"] if c.get("terbaca")]
    media_isi = n_citra + (1 if _punya(h, "inventaris") else 0)
    return {
        "hash": (True, ""),
        "arsip": (n_arsip > 0, "tidak ada arsip, citra sudah berbentuk mentah"),
        "partisi": (len(terbaca) > 0, "tidak ada citra yang tabel partisinya terbaca"),
        "ekspor": (len(terbaca) > 0, "tidak ada citra untuk diekspor"),
        "inventaris": (len(terbaca) > 0 or _punya(h, "inventaris"),
                       "belum ada hasil ekspor untuk didaftar"),
        "waktu_fs": (len(terbaca) > 0 or _punya(h, "body_fls"),
                     "tidak ada citra maupun berkas metadata waktu"),
        "jejak_windows": (mungkin_artefak, "tidak ada jejak Windows maupun citra yang memuatnya"),
        "cocok_isi": (media_isi >= 2, "perlu dua media untuk dibandingkan"),
        "normalisasi": (ada_artefak or mungkin_artefak or len(terbaca) > 0 or _punya(h, "body_fls"),
                        "tidak ada bahan untuk diseragamkan"),
        "korelasi": (ada_artefak or mungkin_artefak,
                     "tidak ada jejak Windows, arah dan waktu tidak dapat dinilai"),
    }


def cukup_bahan(tujuan: dict, h: dict) -> list[str]:
    """Daftar kekurangan yang membuat tujuan ini tidak bisa dikejar."""
    kurang = []
    perlu = tujuan["perlu"]
    tersedia_citra = len(h["citra"]) + (1 if _punya(h, "inventaris") else 0)
    if tersedia_citra < perlu.get("citra", 0):
        kurang.append(f"perlu {perlu['citra']} citra media, tersedia {tersedia_citra}")
    daftar = perlu.get("artefak") or []
    if daftar and not any(_mungkin(h, p) for p in daftar):
        from .pindai import NAMA_ARTEFAK
        kurang.append("perlu " + " atau ".join(NAMA_ARTEFAK[p] for p in daftar))
    return kurang


def susun(tujuan_id: str, h: dict, perkakas: dict | None = None) -> dict:
    """Prosedur untuk satu tujuan: langkah yang dipakai, yang gugur, dan perkakas yang perlu."""
    tujuan = PETA_TUJUAN.get(tujuan_id)
    if tujuan is None:
        raise KeyError(f"Tujuan tidak dikenal: {tujuan_id}")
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
        kurang = [k for k in l["alat"] if not perkakas.get(k, {}).get("ada")]
        urut.append({
            "nomor": i, "id": lid, "nama": l["nama"], "guna": l["guna"],
            "butuh": [b for b in l["butuh"] if b in dipakai],
            "alat": l["alat"], "alat_kurang": kurang,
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
    """Apa yang tidak dapat ditegakkan dengan bukti yang ada. Dihitung, bukan didaftar."""
    b = []
    tersedia = lambda p: _mungkin(h, p)          # noqa: E731
    n_media = len(h["citra"]) + (1 if _punya(h, "inventaris") else 0)

    if tujuan_id in ("salin", "waktu") and not tersedia("usn"):
        b.append({"hal": "Arah penyalinan", "sebab":
                  "Tanpa jurnal perubahan, keberadaan berkas di sisi komputer sebelum berkas lahir "
                  "di media tidak dapat ditegakkan. Arah akan dilaporkan tidak diketahui."})
    if not tersedia("setupapi") and not tersedia("registry"):
        b.append({"hal": "Pengikatan perangkat", "sebab":
                  "Tanpa catatan pemasangan perangkat, waktu media terhubung tidak tersedia, "
                  "sehingga batas bawah selang waktu melemah."})
    if not tersedia("lnk") and not tersedia("jumplist"):
        b.append({"hal": "Tautan ke media", "sebab":
                  "Tanpa pintasan maupun daftar lompat, tidak ada tautan yang mengaitkan berkas "
                  "pada media dengan aktivitas di komputer."})
    if n_media < 2 and tujuan_id == "salin":
        b.append({"hal": "Pencocokan isi", "sebab":
                  "Hanya satu media tersedia, isi berkas antarmedia tidak dapat dibandingkan."})
    if not tersedia("shellbag"):
        b.append({"hal": "Penelusuran folder", "sebab":
                  "Tanpa shellbag, riwayat penelusuran folder pada media tidak dapat direkonstruksi."})
    for c in h["citra"]:
        if not c.get("terbaca"):
            b.append({"hal": f"Citra {c['nama']}", "sebab":
                      c.get("catatan", "Wadah citra ini belum dapat dibaca langsung.")})
    return b
