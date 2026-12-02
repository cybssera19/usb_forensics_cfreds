"""Penyajian hasil korelasi: temuan per berkas dan kronologi kejadian.

Tidak ada temuan, waktu, atau jumlah yang ditulis di sini. Semuanya dibaca dari
keluaran mesin korelasi atas bukti yang dimasukkan pemeriksa. Bila sebuah
kejadian tidak punya artefak pendukung, kejadian itu dilaporkan tidak tersedia,
bukan diisi dengan perkiraan.
"""
from __future__ import annotations

from datetime import datetime

BULAN = ("Jan", "Feb", "Mar", "Apr", "Mei", "Jun",
         "Jul", "Agu", "Sep", "Okt", "Nov", "Des")

ARAH = {
    "pc_to_usb": {"t": "Disalin dari komputer", "m": "selesai", "w": "ok"},
    "direction_unknown": {"t": "Tidak dapat ditentukan", "m": "belum", "w": "netral"},
    "not_a_copy_created_on_media": {"t": "Dibuat di media", "m": "terputus", "w": "ingat"},
}

# Setiap kejadian hanya dapat ditegakkan oleh artefak tertentu. Peta ini dipakai
# untuk menjelaskan mengapa sebuah kejadian tidak tersedia.
KEJADIAN = [
    ("pc_ingest", "usn", "Berkas tercatat pertama kali di komputer",
     "Entri pembuatan pada jurnal perubahan volume komputer"),
    ("pc_rename", "usn", "Berkas diganti nama di komputer",
     "Entri penggantian nama pada jurnal perubahan, isi berkas tidak berubah"),
    ("device_connect", "setupapi", "Media terhubung ke komputer",
     "Catatan pemasangan pertama perangkat"),
    ("usb_copy", None, "Berkas lahir di media",
     "Waktu buat pada metadata sistem berkas media"),
    ("pc_delete", "usn", "Berkas dihapus di komputer",
     "Entri penghapusan pada jurnal perubahan, salinan di media tetap ada"),
]
NAMA_ARTEFAK = {"usn": "jurnal perubahan", "setupapi": "catatan pemasangan perangkat",
                "lnk": "pintasan", "jumplist": "daftar lompat", "shellbag": "shellbag",
                "registry": "registry perangkat"}


def _waktu(iso: str | None) -> datetime | None:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None


def _jam(d: datetime) -> str:
    return d.strftime("%H.%M.%S")


def _tanggal(d: datetime) -> str:
    return f"{d.day} {BULAN[d.month - 1]} {d.year}"


def _selang(interval) -> str:
    if not interval or len(interval) != 2:
        return "tidak terbatas"
    a, b = _waktu(interval[0]), _waktu(interval[1])
    if not a or not b:
        return "tidak terbatas"
    if a.date() == b.date():
        return f"{_tanggal(a)} {_jam(a)} sampai {_jam(b)}"
    return f"{_tanggal(a)} {_jam(a)} sampai {_tanggal(b)} {_jam(b)}"


def _bukti(r: dict) -> list[str]:
    """Alasan yang benar-benar tercatat pada record, bukan daftar baku."""
    b = []
    if r.get("pc_identity_status") == "pc_record_with_same_name_before_usb_creation":
        n = len(r.get("pc_candidates") or [])
        b.append("Nama sama tercatat di komputer sebelum berkas lahir di media"
                 + (f", {n} berkas sisi komputer cocok" if n > 1 else ""))
    elif r.get("pc_identity_status") == "no_pc_record_found":
        b.append("Tidak ada catatan sisi komputer untuk nama ini")
    elif r.get("pc_identity_status") == "unknown_no_usb_time":
        b.append("Waktu lahir di media tidak terbaca")

    pola = r.get("copy_pattern")
    if pola == "modified_before_created":
        b.append("Pola waktu sistem berkas menunjukkan salinan")
    elif pola == "created_on_media":
        b.append("Waktu ubah lebih tua dari waktu buat tidak terpenuhi, berkas lahir di media")
    elif pola == "unknown":
        b.append("Waktu buat atau ubah tidak lengkap")

    ds = r.get("device_status") or ""
    if ds == "connected_before_creation_and_image_linked":
        milik = [x for x in ((r.get("device_evidence") or {}).get("image_links") or [])
                 if x.get("usb_file") == r.get("usb_path")]
        b.append("Perangkat terhubung sebelum berkas dibuat"
                 + (", dan pintasan menunjuk berkas ini" if milik
                    else ", dan media tertaut ke komputer lewat pintasan"))
    elif ds == "connected_before_creation":
        b.append("Perangkat terhubung sebelum berkas dibuat")
    elif ds == "image_linked_no_connection_record":
        milik = [x for x in ((r.get("device_evidence") or {}).get("image_links") or [])
                 if x.get("usb_file") == r.get("usb_path")]
        if milik:
            b.append("Tautan pintasan menunjuk berkas ini di media"
                     + (f", {len(milik)} tautan" if len(milik) > 1 else ""))
        else:
            b.append("Media tertaut ke komputer lewat pintasan, tetapi tidak ke berkas ini")
    elif ds == "device_unresolved_no_acquisition_mapping":
        b.append("Nomor seri media belum ditetapkan, perangkat tidak dapat diikat")
    elif ds == "connected_but_usb_time_unknown":
        b.append("Perangkat terhubung, tetapi waktu lahir di media tidak terbaca")

    if r.get("time_lower_basis") == "device_connected":
        b.append("Batas bawah waktu berasal dari saat perangkat terhubung")
    elif r.get("time_lower_basis") == "pc_name_acquired":
        b.append("Batas bawah waktu berasal dari saat nama berkas muncul di komputer")
    return b


def temuan(korelasi: dict | None, hasil_pindai: dict | None, tujuan: str | None) -> dict:
    if not korelasi:
        return {"ada": False, "baris": [], "hitung": {}, "arah": ARAH}
    baris = []
    for r in korelasi.get("files", []):
        arah = r.get("direction", "direction_unknown")
        baris.append({
            "berkas": r.get("usb_path", ""), "media": r.get("media_id", ""),
            "arah": arah if arah in ARAH else "direction_unknown",
            "selang": _selang(r.get("time_interval_utc")),
            "lebar_detik": r.get("time_width_seconds"),
            "bukti": _bukti(r),
        })
    hitung = {k: sum(1 for b in baris if b["arah"] == k) for k in ARAH}
    baris.sort(key=lambda b: (list(ARAH).index(b["arah"]), b["berkas"]))
    return {
        "ada": True, "baris": baris, "hitung": hitung, "arah": ARAH,
        "jumlah": len(baris),
        "perangkat": korelasi.get("device_mapping", []),
        "catatan": ("Status tidak dapat ditentukan bukan berarti berkas tidak disalin. "
                    "Artinya bukti yang tersedia tidak cukup untuk menegakkan arah, "
                    "sehingga mesin menahan diri dari menyimpulkan."),
    }


def kronologi(korelasi: dict | None, hasil_pindai: dict | None) -> dict:
    if not korelasi:
        return {"ada": False, "kejadian": [], "tanggal": None}
    waktu = korelasi.get("event_times_utc") or {}
    artefak = (hasil_pindai or {}).get("artefak", {})

    kejadian, semua = [], []
    for kunci, perlu, judul, uraian in KEJADIAN:
        d = _waktu(waktu.get(kunci))
        if d:
            semua.append(d)
        if d:
            alasan = ""
        elif perlu and artefak.get(perlu, {}).get("status") != "ada":
            alasan = f"Tidak tersedia, {NAMA_ARTEFAK.get(perlu, perlu)} tidak ada pada direktori kasus"
        else:
            alasan = "Tidak tersedia, tidak ada catatan yang menegakkan kejadian ini"
        kejadian.append({
            "kunci": kunci, "judul": judul, "uraian": uraian if d else alasan,
            "jam": _jam(d) if d else "", "iso": d.isoformat() if d else None,
            "tanggal": _tanggal(d) if d else "", "ada": bool(d),
            "sumber": NAMA_ARTEFAK.get(perlu, "metadata sistem berkas") if d else "",
        })
    semua.sort()
    tanggal = None
    if semua:
        awal, akhir = _tanggal(semua[0]), _tanggal(semua[-1])
        tanggal = awal if awal == akhir else f"{awal} sampai {akhir}"
    return {
        "ada": bool(semua), "kejadian": kejadian, "tanggal": tanggal,
        "tersusun": sum(1 for k in kejadian if k["ada"]), "jumlah": len(kejadian),
        "catatan": "Waktu dalam UTC. Kejadian tanpa artefak pendukung tidak disajikan sebagai fakta.",
    }
