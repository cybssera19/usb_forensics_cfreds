"""The examination report: its data, and its PDF form.

Everything in the report is read from the case being examined. No figure and no
sentence of findings is written here.
"""
from __future__ import annotations

import os
from datetime import datetime, timezone
from pathlib import Path

from .pdf import Dokumen
from .pindai import NAMA_ARTEFAK, ukuran_manusia

STATUS = {"belum": "not run yet", "jalan": "running", "selesai": "done",
          "gagal": "failed", "terputus": "interrupted", "terkunci": "cannot run yet"}
PERAN = {"komputer": "computer", "media": "medium", "archive": "archive"}


def susun(k) -> dict:
    """k = Kasus. Returns the report as data, ready to display or to print."""
    r = k.rencana()
    t = k.temuan()
    kr = k.kronologi()
    h = k.pindai or {}
    jejak = k.jejak.periksa()

    bukti = []
    for c in h.get("citra", []):
        bukti.append({"nama": c["nama"], "peran": PERAN.get(c.get("peran", ""), c.get("peran", "")),
                      "ket": c.get("det", ""), "ukuran": ukuran_manusia(c.get("ukuran", 0)),
                      "sha256": (k.hasil.get("hash") or {}).get(c["path"], "")})
    for a in h.get("arsip", []):
        bukti.append({"nama": a["nama"], "peran": "archive", "ket": a.get("det", ""),
                      "ukuran": ukuran_manusia(a.get("ukuran", 0)),
                      "sha256": (k.hasil.get("hash") or {}).get(a["path"], "")})
    if not bukti:
        # No image: the exhibits are the trace files that were fingerprinted.
        sidik = k.hasil.get("hash") or {}
        for p, v in h.get("artefak", {}).items():
            for jalur, rel in zip(v.get("sumber_penuh", []), v.get("sumber", [])):
                try:
                    ukuran = ukuran_manusia(Path(jalur).stat().st_size)
                except OSError:
                    ukuran = ""
                bukti.append({"nama": rel, "peran": "extracted trace",
                              "ket": NAMA_ARTEFAK[p], "ukuran": ukuran,
                              "sha256": sidik.get(jalur, "")})
    jejak_ada = [NAMA_ARTEFAK[p] for p, v in h.get("artefak", {}).items()
                 if v.get("status") == "ada"]
    jejak_tidak = [NAMA_ARTEFAK[p] for p, v in h.get("artefak", {}).items()
                   if v.get("status") != "ada"]

    return {
        "judul": "Examination report",
        "kasus": k.kasus.name, "direktori": str(k.kasus), "keluaran": str(k.keluar),
        "dibuat": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "tujuan": (r or {}).get("nama", ""), "tanya": (r or {}).get("tanya", ""),
        "bukti": bukti, "jejak_ada": jejak_ada, "jejak_tidak": jejak_tidak,
        "prosedur": [{"nomor": l["nomor"], "nama": l["nama"],
                      "status": STATUS.get(l.get("status", ""), l.get("status", "")),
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
    d = Dokumen(f"Examination report  {lap['kasus']}", lap["direktori"])
    d.judul_besar("Examination report")
    d.paragraf(f"Created {lap['dibuat']}", 9, abu=True)

    d.bagian("Objective and scope")
    d.baris("Objective", lap["tujuan"] or "not set")
    d.baris("Question", lap["tanya"] or "-")
    d.baris("Case directory", lap["direktori"])
    d.baris("Output", lap["keluaran"])

    d.bagian("Exhibits examined")
    if not lap["bukti"]:
        d.paragraf("No exhibit was identified.", abu=True)
    for b in lap["bukti"]:
        d.baris(b["nama"], f"{b['peran']}, {b['ket']}")
        if b["sha256"]:
            d.baris("", "SHA-256 " + b["sha256"], 8.2)
    d.baris("Windows traces", ", ".join(lap["jejak_ada"]) or "none")
    if lap["jejak_tidak"]:
        d.baris("Not found", ", ".join(lap["jejak_tidak"]))

    d.bagian("Procedure carried out")
    for l in lap["prosedur"]:
        kanan = l["ringkas"] or l["status"]
        if l["durasi"]:
            kanan += f"  ({l['durasi']})"
        d.baris(f"{l['nomor']:02d}  {l['nama']}", kanan, lebar_kiri=228)
    for g in lap["gugur"]:
        d.baris("dropped  " + g["nama"], g["alasan"], 8.8, lebar_kiri=228)

    kr = lap["kronologi"]
    if kr.get("ada"):
        d.bagian(f"Event timeline  {kr.get('tanggal') or ''}")
        for e in kr["kejadian"]:
            d.kejadian(e["jam"], e["judul"], e["uraian"], e["ada"])
        d.paragraf(kr.get("catatan", ""), 8.6, abu=True)

    t = lap["temuan"]
    if t.get("ada"):
        d.bagian(f"Conclusion per file  {t['jumlah']} files")
        for kunci, info in t["arah"].items():
            d.baris(info["t"], str(t["hitung"].get(kunci, 0)))
        d.y -= 6
        for b in t["baris"]:
            d.butir(f"{b['berkas']}{' (deleted)' if b.get('terhapus') else ''}  {b['media'].split(' ')[0]}  [{t['arah'][b['arah']]['t']}]  {b['selang']}", "-", 9)
            for x in b["bukti"]:
                d.butir(x, " ", 8.4, indent=24)
        d.paragraf(t.get("catatan", ""), 8.6, abu=True)

    if lap["perangkat"]:
        d.bagian("Device mapping")
        for p in lap["perangkat"]:
            d.baris(p.get("image_id", ""), f"{p.get('image', '')}, serial number "
                                           f"{p.get('serial_from_acquisition') or 'not set'}"
                                           f" ({p.get('acquisition_status', '')})")

    if lap["batas"]:
        d.bagian("Limits of the conclusion")
        for b in lap["batas"]:
            d.butir(f"{b['hal']}: {b['sebab']}", "-", 9)

    d.bagian("Integrity")
    j = lap["integritas"]["jejak"]
    d.baris("Examination trail", f"{j['entri']} SHA-256 entries, "
                                 + ("in order and unbroken" if j["utuh"]
                                    else f"broken at entry {j['rusak_di']}"))
    d.baris("Exhibits", "opened read only, all output written to the output directory")
    for p in lap["integritas"]["perkakas"]:
        d.baris(p["nama"], p["jalur"] or "not installed", 8.8)
    m = lap["integritas"]["mesin"]
    if m:
        d.baris("Correlation engine", m["folder"], 8.8)
    return d.byte()


def simpan_pdf(k, lap: dict | None = None) -> Path:
    lap = lap or susun(k)
    berkas = k.keluar / "hasil" / ("report_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".pdf")
    berkas.parent.mkdir(parents=True, exist_ok=True)
    berkas.write_bytes(pdf(lap))
    k.jejak.tambah("laporan", "published the PDF report", keluaran=[str(berkas)])
    return berkas


def nama_unduh(k) -> str:
    aman = "".join(c if c.isalnum() or c in " -_." else "_" for c in k.kasus.name).strip()
    return f"Report {aman or 'case'}.pdf".replace(os.sep, "_")
