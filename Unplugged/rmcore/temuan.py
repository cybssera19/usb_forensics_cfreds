"""Presenting the correlation result: per-file findings and the event timeline.

No finding, time, or count is written in this file. Everything is read from the
correlation engine's output over the evidence the examiner supplied. When an
event has no supporting artefact it is reported as unavailable rather than
filled in with a guess.
"""
from __future__ import annotations

from datetime import datetime

BULAN = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
         "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

ARAH = {
    "pc_to_usb": {"t": "Copied from the computer", "m": "selesai", "w": "ok"},
    "direction_unknown": {"t": "Cannot be determined", "m": "belum", "w": "netral"},
    "not_a_copy_created_on_media": {"t": "Created on the medium", "m": "terputus", "w": "ingat"},
}

# Each event can only be established by a particular artefact. This map is what
# lets the tool explain why an event is unavailable.
KEJADIAN = [
    ("pc_ingest", "usn", "File first recorded on the computer",
     "Creation entry in the change journal of the computer's volume"),
    ("pc_rename", "usn", "File renamed on the computer",
     "Rename entry in the change journal; the contents did not change"),
    ("device_connect", "setupapi", "Medium connected to the computer",
     "First connection in the device install log or the event log"),
    ("usb_copy", None, "File born on the medium",
     "Created time in the medium's file system metadata"),
    ("pc_delete", "usn", "File deleted on the computer",
     "Delete entry in the change journal; the copy on the medium remained"),
]
NAMA_ARTEFAK = {"usn": "change journal", "setupapi": "device install record",
                "lnk": "shortcuts", "jumplist": "jump lists", "shellbag": "shellbags",
                "registry": "device registry", "evtx": "event log"}


def _waktu(iso: str | None) -> datetime | None:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00"))
    except ValueError:
        return None


def _jam(d: datetime) -> str:
    return d.strftime("%H:%M:%S")


def _tanggal(d: datetime) -> str:
    return f"{d.day} {BULAN[d.month - 1]} {d.year}"


def _selang(interval) -> str:
    if not interval or len(interval) != 2:
        return "unbounded"
    a, b = _waktu(interval[0]), _waktu(interval[1])
    if not a or not b:
        return "unbounded"
    if a.date() == b.date():
        return f"{_tanggal(a)} {_jam(a)} to {_jam(b)}"
    return f"{_tanggal(a)} {_jam(a)} to {_tanggal(b)} {_jam(b)}"


def _bukti(r: dict) -> list[str]:
    """Reasons actually recorded on the record, not a standard list."""
    b = []
    if r.get("usb_deleted"):
        b.append("Deleted on the medium, read from the directory entry that remained")
    if r.get("pc_identity_status") == "pc_record_with_same_name_before_usb_creation":
        n = len(r.get("pc_candidates") or [])
        b.append("Same name recorded on the computer before the file was born on the medium"
                 + (f", {n} computer-side files match" if n > 1 else ""))
    elif r.get("pc_identity_status") == "no_pc_record_found":
        b.append("No computer-side record for this name")
    elif r.get("pc_identity_status") == "unknown_no_usb_time":
        b.append("Birth time on the medium could not be read")

    pola = r.get("copy_pattern")
    if pola == "modified_before_created":
        b.append("File system times show the pattern of a copy")
    elif pola == "created_on_media":
        b.append("Modified is not older than created, so the file was born on this medium")
    elif pola == "unknown":
        b.append("Created or modified time is incomplete")

    ds = r.get("device_status") or ""
    milik = [x for x in ((r.get("device_evidence") or {}).get("image_links") or [])
             if x.get("usb_file") == r.get("usb_path")]
    if ds == "connected_before_creation_and_image_linked":
        b.append("Device was connected before the file was created"
                 + (", and a shortcut points to this file" if milik
                    else ", and the medium is linked to the computer by shortcuts"))
    elif ds == "connected_before_creation":
        b.append("Device was connected before the file was created")
    elif ds == "image_linked_no_connection_record":
        if milik:
            b.append("A shortcut points to this file on the medium"
                     + (f", {len(milik)} links" if len(milik) > 1 else ""))
        else:
            b.append("The medium is linked to the computer by shortcuts, but not to this file")
    elif ds == "device_unresolved_no_acquisition_mapping":
        b.append("Serial number of the medium is not set, so the device cannot be bound")
    elif ds == "connected_but_usb_time_unknown":
        b.append("Device was connected, but the birth time on the medium could not be read")

    if r.get("time_lower_basis") == "device_connected":
        b.append("Lower time bound comes from when the device was connected")
    elif r.get("time_lower_basis") == "pc_name_acquired":
        b.append("Lower time bound comes from when the file name appeared on the computer")
    return b


def temuan(korelasi: dict | None, hasil_pindai: dict | None, tujuan: str | None) -> dict:
    if not korelasi:
        return {"ada": False, "baris": [], "hitung": {}, "arah": ARAH}
    baris = []
    citra = {m.get("image_id"): m.get("image") for m in korelasi.get("device_mapping", [])}
    for r in korelasi.get("files", []):
        arah = r.get("direction", "direction_unknown")
        baris.append({
            "berkas": r.get("usb_original_path") or r.get("usb_path", ""),
            "media": " · ".join(x for x in (r.get("media_id"), citra.get(r.get("media_id"))) if x),
            "terhapus": bool(r.get("usb_deleted")),
            "arah": arah if arah in ARAH else "direction_unknown",
            "selang": _selang(r.get("time_interval_utc")),
            "lebar_detik": r.get("time_width_seconds"),
            "bukti": _bukti(r),
        })
    hitung = {k: sum(1 for b in baris if b["arah"] == k) for k in ARAH}
    baris.sort(key=lambda b: (list(ARAH).index(b["arah"]), b["media"], b["terhapus"], b["berkas"]))
    return {
        "ada": True, "baris": baris, "hitung": hitung, "arah": ARAH,
        "jumlah": len(baris),
        "perangkat": korelasi.get("device_mapping", []),
        "catatan": ("A status of cannot be determined does not mean the file was not copied. "
                    "It means the available evidence is not enough to establish direction, "
                    "so the engine withholds a conclusion."),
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
            alasan = ""
        elif perlu and artefak.get(perlu, {}).get("status") != "ada" and not (
                perlu == "setupapi" and artefak.get("evtx", {}).get("status") == "ada"):
            alasan = (f"Unavailable, no {NAMA_ARTEFAK.get(perlu, perlu)} "
                      "in the case directory")
        else:
            alasan = "Unavailable, no record establishes this event"
        kejadian.append({
            "kunci": kunci, "judul": judul, "uraian": uraian if d else alasan,
            "jam": _jam(d) if d else "", "iso": d.isoformat() if d else None,
            "tanggal": _tanggal(d) if d else "", "ada": bool(d),
            "sumber": NAMA_ARTEFAK.get(perlu, "file system metadata") if d else "",
        })
    semua.sort()
    tanggal = None
    if semua:
        awal, akhir = _tanggal(semua[0]), _tanggal(semua[-1])
        tanggal = awal if awal == akhir else f"{awal} to {akhir}"
    return {
        "ada": bool(semua), "kejadian": kejadian, "tanggal": tanggal,
        "tersusun": sum(1 for k in kejadian if k["ada"]), "jumlah": len(kejadian),
        "catatan": ("Times are UTC. An event without a supporting artefact is not "
                    "presented as fact."),
    }
