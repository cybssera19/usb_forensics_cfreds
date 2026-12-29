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
UI_LAMA = AKAR / "ui"          # the original design, kept as it was
UI_BARU = AKAR / "ui_v2"       # the redesign (light and dark theme)
UI = UI_BARU if (UI_BARU / "index.html").is_file() else UI_LAMA
DAFTAR = AKAR / "kasus.json"

app = Flask(__name__, static_folder=None)
KASUS: dict[str, Kasus] = {}
AKTIF: str | None = None
KERJA: dict[str, threading.Thread] = {}


# ------------------------------------------------------------- helpers
def _daftar() -> list[dict]:
    if DAFTAR.is_file():
        try:
            baris = json.loads(DAFTAR.read_text(encoding="utf-8"))
            return baris if isinstance(baris, list) else []
        except (ValueError, OSError):
            return []
    return []


def _cari_pindahan(folder: str) -> str | None:
    """The same folder on another drive letter (e.g. D:\\Cases moved to E:\\Cases)."""
    if os.name != "nt" or len(folder) < 3 or folder[1] != ":":
        return None
    for c in string.ascii_uppercase:
        calon = c + folder[1:]
        if calon[0].upper() != folder[0].upper() and Path(calon).is_dir():
            return calon
    return None


def _daftar_diperiksa() -> list[dict]:
    """Recent cases, each marked as present or missing; moved drives are followed."""
    baris, berubah = _daftar(), False
    for b in baris:
        if Path(b.get("folder", "")).is_dir():
            b["ada"] = True
            continue
        baru = _cari_pindahan(b.get("folder", ""))
        if baru:
            b["folder"], b["ada"], berubah = baru, True, True
        else:
            b["ada"] = False
    unik, lihat = [], set()                 # a moved case must not show up twice
    for b in baris:
        kunci = os.path.normcase(b.get("folder", ""))
        if kunci in lihat:
            berubah = True
            continue
        lihat.add(kunci)
        unik.append(b)
    if berubah:
        _simpan_daftar([{k: v for k, v in b.items() if k != "ada"} for b in unik])
    return unik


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


@app.errorhandler(ValueError)
def _galat_nilai(e):
    return jsonify({"error": str(e)}), 400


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


@app.get("/lama")
@app.get("/lama/")
def halaman_lama():
    """The original interface, still available next to the redesign."""
    return send_from_directory(UI_LAMA, "index.html")


@app.get("/lama/<path:berkas>")
def berkas_lama(berkas: str):
    if (UI_LAMA / berkas).is_file():
        return send_from_directory(UI_LAMA, berkas)
    return send_from_directory(UI_LAMA, "index.html")


@app.get("/<path:berkas>")
def berkas_ui(berkas: str):
    if (UI / berkas).is_file():
        return send_from_directory(UI, berkas)
    if (UI_LAMA / berkas).is_file():           # e.g. landing.html, which exists only in ui/
        return send_from_directory(UI_LAMA, berkas)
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
        "daftar": _daftar_diperiksa(),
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
        folder = _cari_pindahan(folder) or folder
    if not Path(folder).expanduser().is_dir():
        return jsonify({"error": f"Directory not found: {folder}. "
                                 "It may have been moved or the drive is not connected."}), 400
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
    if k.sedang:
        return jsonify({"error": f"Step {k.sedang} is still running; change settings after it ends"}), 409
    b = request.get_json(force=True, silent=True) or {}
    ulang = k.ubah_atur(b)
    k.perbarui_peran()
    k.perkakas = R.cari_perkakas(k.atur.get("perkakas"))
    k._mesin = None
    k.simpan()
    return jsonify({**k.ringkas(), "ulang": ulang})


@app.post("/api/ulang")
def ulang():
    """Start the procedure over. Settings and the examination trail are kept."""
    k = _butuh()
    lama = KERJA.get(str(k.kasus))
    if lama and lama.is_alive():
        return jsonify({"error": "A step is still running"}), 409
    k.ulang()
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


@app.get("/api/keluaran")
def keluaran():
    """Files written to the output directory (read only, for the dashboard)."""
    k = _aktif()
    if k is None or not k.keluar.is_dir():
        return jsonify({"berkas": [], "jumlah": 0})
    semua = []
    for p in sorted(k.keluar.rglob("*")):
        if p.is_file():
            rel = p.relative_to(k.keluar)
            if len(rel.parts) > 3:
                continue
            try:
                ukuran = p.stat().st_size
            except OSError:
                continue
            semua.append({"nama": rel.as_posix(), "ukuran": ukuran})
    # top-level files first, then the ones in subfolders
    semua.sort(key=lambda b: (b["nama"].count("/"), b["nama"].lower()))
    return jsonify({"berkas": semua[:12], "jumlah": len(semua)})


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
    p.add_argument("--ui", choices=("baru", "lama"), default=os.environ.get("RM_UI", "baru"),
                   help="baru = redesigned interface (default), lama = original interface")
    a = p.parse_args()
    global UI
    UI = UI_LAMA if a.ui == "lama" else UI
    print("Interface:", "original" if UI == UI_LAMA else "redesign", f"({UI.name})")
    if a.kasus:
        _catat_kasus(_buka(a.kasus))
    alamat = f"http://127.0.0.1:{a.port}"
    print("ChronoTrace is running locally at", alamat)
    print("Exhibits are opened read only. No data is sent outside this computer.")
    if not a.tanpa_browser and not os.environ.get("RM_TANPA_BROWSER"):
        threading.Timer(1.0, lambda: webbrowser.open(alamat)).start()
    app.run(host="127.0.0.1", port=a.port, threaded=True)


if __name__ == "__main__":
    main()
