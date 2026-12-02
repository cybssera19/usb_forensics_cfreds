"""Laporan pemeriksaan: susunan datanya, dan versi PDF-nya.

Seluruh isi laporan dibaca dari kasus yang sedang diperiksa. Tidak ada angka
atau kalimat temuan yang ditulis di sini.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from .pdf import Dokumen
from .pindai import NAMA_ARTEFAK, ukuran_manusia


def susun(k) -> dict:
    """k = Kasus. Mengembalikan laporan sebagai data, siap ditampilkan atau dicetak."""
    r = k.rencana()
    t = k.temuan()
    kr = k.kronologi()
    h = k.pindai or {}
    jejak = k.jejak.periksa()

    bukti = []
    for c in h.get("citra", []):
        bukti.append({"nama": c["nama"], "peran": c.get("peran", ""),
                      "ket": c.get("det", ""), "ukuran": ukuran_manusia(c.get("ukuran", 0)),
                      "sha256": (k.hasil.get("hash") or {}).get(c["path"], "")})
    for a in h.get("arsip", []):
        bukti.append({"nama": a["nama"], "peran": "arsip", "ket": a.get("det", ""),
                      "ukuran": ukuran_manusia(a.get("ukuran", 0)),
                      "sha256": (k.hasil.get("hash") or {}).get(a["path"], "")})
    jejak_ada = [NAMA_ARTEFAK[p] for p, v in h.get("artefak", {}).items()
                 if v.get("status") == "ada"]
    jejak_tidak = [NAMA_ARTEFAK[p] for p, v in h.get("artefak", {}).items()
                   if v.get("status") != "ada"]

    return {
        "judul": "Laporan pemeriksaan",
        "kasus": k.kasus.name, "direktori": str(k.kasus), "keluaran": str(k.keluar),
        "dibuat": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "tujuan": (r or {}).get("nama", ""), "tanya": (r or {}).get("tanya", ""),
        "bukti": bukti, "jejak_ada": jejak_ada, "jejak_tidak": jejak_tidak,
        "prosedur": [{"nomor": l["nomor"], "nama": l["nama"], "status": l.get("status", ""),
                      "ringkas": l.get("ringkas", ""), "durasi": l.get("durasi", "")}
                     for l in (r or {}).get("langkah", [])],
        "gugur": (r or {}).get("gugur", []),
        "temuan": t, "kronologi": kr, "batas": (r or {}).get("batas", []),
        "integritas": {"jejak": jejak,
                       "perkakas": [{"nama": p["nama"], "ada": p["ada"], "jalur": p.get("jalur")}
                                    for p in (r or {}).get("perkakas", [])],
                       "mesin": (k._mesin.info() if k._mesin else None)},
        "perangkat": t.get("perangkat", []),
    }


def pdf(lap: dict) -> bytes:
    d = Dokumen(f"Laporan pemeriksaan  {lap['kasus']}", lap["direktori"])
    d.judul_besar("Laporan pemeriksaan")
    d.paragraf(f"Dibuat {lap['dibuat']}", 9, abu=True)

    d.bagian("Tujuan dan ruang lingkup")
    d.baris("Tujuan", lap["tujuan"] or "belum ditetapkan")
    d.baris("Pertanyaan", lap["tanya"] or "-")
    d.baris("Direktori kasus", lap["direktori"])
    d.baris("Keluaran", lap["keluaran"])

    d.bagian("Barang bukti yang diperiksa")
    if not lap["bukti"]:
        d.paragraf("Tidak ada barang bukti yang teridentifikasi.", abu=True)
    for b in lap["bukti"]:
        d.baris(b["nama"], f"{b['peran']}, {b['ket']}")
        if b["sha256"]:
            d.baris("", "SHA-256 " + b["sha256"], 8.2)
    d.baris("Jejak Windows", ", ".join(lap["jejak_ada"]) or "tidak ada")
    if lap["jejak_tidak"]:
        d.baris("Tidak ditemukan", ", ".join(lap["jejak_tidak"]))

    d.bagian("Prosedur yang dijalankan")
    for l in lap["prosedur"]:
        kanan = l["ringkas"] or l["status"]
        if l["durasi"]:
            kanan += f"  ({l['durasi']})"
        d.baris(f"{l['nomor']:02d}  {l['nama']}", kanan)
    for g in lap["gugur"]:
        d.baris("gugur  " + g["nama"], g["alasan"], 8.8)

    kr = lap["kronologi"]
    if kr.get("ada"):
        d.bagian(f"Kronologi kejadian  {kr.get('tanggal') or ''}")
        for e in kr["kejadian"]:
            d.kejadian(e["jam"], e["judul"], e["uraian"], e["ada"])
        d.paragraf(kr.get("catatan", ""), 8.6, abu=True)

    t = lap["temuan"]
    if t.get("ada"):
        d.bagian(f"Kesimpulan per berkas  {t['jumlah']} berkas")
        for kunci, info in t["arah"].items():
            d.baris(info["t"], str(t["hitung"].get(kunci, 0)))
        d.y -= 6
        for b in t["baris"]:
            d.butir(f"{b['berkas']}  [{t['arah'][b['arah']]['t']}]  {b['selang']}", "-", 9)
            for x in b["bukti"]:
                d.butir(x, " ", 8.4, indent=24)
        d.paragraf(t.get("catatan", ""), 8.6, abu=True)

    if lap["perangkat"]:
        d.bagian("Pemetaan perangkat")
        for p in lap["perangkat"]:
            d.baris(p.get("image_id", ""), f"{p.get('image', '')}, nomor seri "
                                           f"{p.get('serial_from_acquisition') or 'belum ditetapkan'}"
                                           f" ({p.get('acquisition_status', '')})")

    if lap["batas"]:
        d.bagian("Batas kesimpulan")
        for b in lap["batas"]:
            d.butir(f"{b['hal']}: {b['sebab']}", "-", 9)

    d.bagian("Integritas")
    j = lap["integritas"]["jejak"]
    d.baris("Rantai jejak", f"{j['entri']} entri SHA-256, "
                            + ("berurut dan utuh" if j["utuh"] else f"putus di entri {j['rusak_di']}"))
    d.baris("Barang bukti", "dibuka baca saja, seluruh keluaran ditulis ke direktori keluaran")
    for p in lap["integritas"]["perkakas"]:
        d.baris(p["nama"], p["jalur"] or "tidak terpasang", 8.8)
    m = lap["integritas"]["mesin"]
    if m:
        d.baris("Mesin korelasi", m["folder"], 8.8)
    return d.byte()


def simpan_pdf(k, lap: dict | None = None) -> Path:
    lap = lap or susun(k)
    berkas = k.keluar / "hasil" / ("laporan_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".pdf")
    berkas.parent.mkdir(parents=True, exist_ok=True)
    berkas.write_bytes(pdf(lap))
    k.jejak.tambah("laporan", "menerbitkan laporan PDF", keluaran=[str(berkas)])
    return berkas


def nama_unduh(k) -> str:
    aman = "".join(c if c.isalnum() or c in " -_." else "_" for c in k.kasus.name).strip()
    return f"Laporan {aman or 'kasus'}.pdf".replace(os.sep, "_")
