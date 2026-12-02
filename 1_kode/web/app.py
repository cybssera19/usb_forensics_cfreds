"""RM Forensic: a local web interface for examining storage media.

Listens on 127.0.0.1 only. No data leaves this computer. The case directory is
opened read only; all output is written to one subdirectory inside that same
case directory.

Run:
    python app.py
then open http://127.0.0.1:5057
"""
from __future__ import annotations

import argparse
import json
import os
import string
import sys
import threading
import webbrowser
from pathlib import Path

from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rmcore import laporan as LAP          # noqa: E402
from rmcore import mesin as MESIN          # noqa: E402
from rmcore import rencana as R            # noqa: E402
from rmcore.kasus import Kasus             # noqa: E402

AKAR = Path(__file__).resolve().parent
UI = AKAR / "ui"
DAFTAR = AKAR / "kasus.json"

app = Flask(__name__, static_folder=None)
KASUS: dict[str, Kasus] = {}
AKTIF: str | None = None
KERJA: dict[str, threading.Thread] = {}


# ------------------------------------------------------------- helpers
def _daftar() -> list[dict]:
    if DAFTAR.is_file():
        try:
            return json.loads(DAFTAR.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return []
    return []


def _simpan_daftar(baris: list[dict]) -> None:
    DAFTAR.write_text(json.dumps(baris, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _catat_kasus(k: Kasus) -> None:
    baris = [b for b in _daftar() if b["folder"] != str(k.kasus)]
    baris.insert(0, {"folder": str(k.kasus), "nama": k.kasus.name, "tulis": k.nama_keluaran})
    _simpan_daftar(baris[:24])


def _buka(folder: str, tulis: str = "_rm_out") -> Kasus:
    global AKTIF
    kunci = str(Path(folder).expanduser().resolve())
    if kunci not in KASUS:
        KASUS[kunci] = Kasus(kunci, tulis)
    AKTIF = kunci
    return KASUS[kunci]


def _aktif() -> Kasus | None:
    return KASUS.get(AKTIF) if AKTIF else None


def _butuh() -> Kasus:
    k = _aktif()
    if k is None:
        raise LookupError("No case is open yet")
    return k


@app.errorhandler(LookupError)
def _galat_lookup(e):
    return jsonify({"error": str(e)}), 409


@app.errorhandler(PermissionError)
def _galat_izin(e):
    return jsonify({"error": str(e)}), 403


@app.errorhandler(Exception)
def _galat(e):
    if isinstance(e, HTTPException):
        return e
    app.logger.exception("galat")
    return jsonify({"error": str(e)}), 500


# ------------------------------------------------------------------ files
@app.get("/")
def halaman():
    return send_from_directory(UI, "index.html")


@app.get("/<path:berkas>")
def berkas_ui(berkas: str):
    if (UI / berkas).is_file():
        return send_from_directory(UI, berkas)
    return send_from_directory(UI, "index.html")


# -------------------------------------------------------------- browsing
@app.get("/api/telusur")
def telusur():
    """Folder browsing, for picking the case directory."""
    p = request.args.get("path", "")
    if not p:
        if os.name == "nt":
            akar = [f"{c}:\\" for c in string.ascii_uppercase if Path(f"{c}:\\").exists()]
        else:
            akar = [str(Path.home()), "/"]
        return jsonify({"path": "", "induk": None,
                        "folder": [{"nama": a, "path": a} for a in akar]})
    jalur = Path(p).expanduser()
    if not jalur.is_dir():
        return jsonify({"error": f"Not a folder: {jalur}"}), 400
    anak = []
    try:
        for d in sorted(jalur.iterdir(), key=lambda x: x.name.lower()):
            if d.is_dir() and not d.name.startswith("."):
                anak.append({"nama": d.name, "path": str(d)})
    except PermissionError:
        return jsonify({"error": "No permission to read this folder"}), 403
    induk = str(jalur.parent) if jalur.parent != jalur else None
    return jsonify({"path": str(jalur), "induk": induk, "folder": anak[:500]})


# ------------------------------------------------------------------- case
@app.get("/api/keadaan")
def keadaan():
    k = _aktif()
    m, galat = MESIN.muat((k.atur.get("mesin") if k else None), AKAR)
    return jsonify({
        "kasus": (k.ringkas() if k else None),
        "daftar": _daftar(),
        "perkakas": R.cari_perkakas((k.atur.get("perkakas") if k else None)),
        "mesin": ({"ada": True, **m.info()} if m else {"ada": False, "pesan": galat}),
        "bekerja": bool(KERJA.get(AKTIF or "") and KERJA[AKTIF or ""].is_alive()),
    })


@app.post("/api/kasus")
def buka_kasus():
    b = request.get_json(force=True, silent=True) or {}
    folder = (b.get("folder") or "").strip()
    if not folder:
        return jsonify({"error": "The case directory has not been given"}), 400
    if not Path(folder).expanduser().is_dir():
        return jsonify({"error": f"Directory not found: {folder}"}), 400
    k = _buka(folder, (b.get("tulis") or "_rm_out").strip() or "_rm_out")
    _catat_kasus(k)
    return jsonify(k.ringkas())


@app.post("/api/pindai")
def lakukan_pindai():
    k = _butuh()
    k.lakukan_pindai()
    k.perbarui_peran()
    return jsonify({"pindai": k.pindai, "tujuan": k.pilihan_tujuan(),
                    "perkakas": k.perkakas})


@app.post("/api/atur")
def atur():
    k = _butuh()
    b = request.get_json(force=True, silent=True) or {}
    for kunci in ("zona_media", "zona_komputer", "mesin"):
        if kunci in b:
            k.atur[kunci] = b[kunci]
    for kunci in ("serial", "utuh", "peran", "perkakas"):
        if kunci in b and isinstance(b[kunci], dict):
            k.atur.setdefault(kunci, {}).update(b[kunci])
    k.perbarui_peran()
    k.perkakas = R.cari_perkakas(k.atur.get("perkakas"))
    k._mesin = None
    k.simpan()
    return jsonify(k.ringkas())


@app.post("/api/tujuan")
def tujuan():
    k = _butuh()
    b = request.get_json(force=True, silent=True) or {}
    pilih = b.get("tujuan")
    if pilih not in R.PETA_TUJUAN:
        return jsonify({"error": f"Unknown objective: {pilih}"}), 400
    kurang = R.cukup_bahan(R.PETA_TUJUAN[pilih], k.pindai or {"citra": [], "artefak": {}})
    if kurang:
        return jsonify({"error": "Evidence is not sufficient: " + "; ".join(kurang)}), 400
    k.tujuan = pilih
    k.simpan()
    return jsonify(k.ringkas())


@app.post("/api/izin")
def izin():
    k = _butuh()
    if not (k.pindai and k.tujuan):
        return jsonify({"error": "Scan the case directory and set an objective first"}), 400
    k.izin = True
    k.keluar.mkdir(parents=True, exist_ok=True)
    k.jejak.tambah("izin", "access statement given",
                   masukan=[str(k.kasus)], keluaran=[str(k.keluar)],
                   catatan="exhibits read only, output written to the output directory")
    k.simpan()
    return jsonify(k.ringkas())


@app.get("/api/rencana")
def rencana():
    k = _butuh()
    return jsonify(k.rencana() or {})


# ------------------------------------------------------------- execution
def _mulai(k: Kasus, kerja) -> None:
    kunci = str(k.kasus)
    lama = KERJA.get(kunci)
    if lama and lama.is_alive():
        raise RuntimeError("A step is still running")
    t = threading.Thread(target=kerja, daemon=True)
    KERJA[kunci] = t
    t.start()


@app.post("/api/langkah/<lid>")
def jalankan_langkah(lid: str):
    k = _butuh()
    if not k.izin:
        return jsonify({"error": "The access statement has not been given"}), 403
    try:
        _mulai(k, lambda: k.jalankan_langkah(lid))
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 409
    return jsonify({"ok": True, "mulai": lid})


@app.post("/api/jalankan")
def jalankan_semua():
    k = _butuh()
    if not k.izin:
        return jsonify({"error": "The access statement has not been given"}), 403
    try:
        _mulai(k, k.jalankan_semua)
    except RuntimeError as e:
        return jsonify({"error": str(e)}), 409
    return jsonify({"ok": True})


@app.get("/api/log/<lid>")
def log(lid: str):
    k = _butuh()
    s = k.status.get(lid) or {}
    return jsonify({"id": lid, "status": s.get("status", "belum"), "log": s.get("log", ""),
                    "ringkas": s.get("ringkas", ""), "maju": s.get("maju"),
                    "keluaran": s.get("keluaran", [])})


# ---------------------------------------------------------------- results
@app.get("/api/temuan")
def temuan():
    k = _butuh()
    return jsonify(k.temuan())


@app.get("/api/kronologi")
def kronologi():
    k = _butuh()
    return jsonify(k.kronologi())


@app.get("/api/jejak")
def jejak():
    k = _butuh()
    return jsonify({"periksa": k.jejak.periksa(), "entri": k.jejak.baca()[-60:]})


@app.get("/api/laporan")
def laporan():
    return jsonify(LAP.susun(_butuh()))


@app.get("/api/laporan.pdf")
def laporan_pdf():
    k = _butuh()
    lap = LAP.susun(k)
    berkas = LAP.simpan_pdf(k, lap)
    return Response(berkas.read_bytes(), mimetype="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{LAP.nama_unduh(k)}"',
        "X-Tersimpan-Di": str(berkas),
    })


# ------------------------------------------------------------------- main
def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port", type=int, default=5057)
    p.add_argument("--kasus", help="open this case directory straight away")
    p.add_argument("--tanpa-browser", action="store_true",
                   help="do not open the browser automatically")
    a = p.parse_args()
    if a.kasus:
        _buka(a.kasus)
    alamat = f"http://127.0.0.1:{a.port}"
    print("RM Forensic is running locally at", alamat)
    print("Exhibits are opened read only. No data is sent outside this computer.")
    if not a.tanpa_browser and not os.environ.get("RM_TANPA_BROWSER"):
        threading.Timer(1.0, lambda: webbrowser.open(alamat)).start()
    app.run(host="127.0.0.1", port=a.port, threaded=True)


if __name__ == "__main__":
    main()
