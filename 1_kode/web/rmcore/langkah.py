"""Pelaksanaan langkah pemeriksaan.

Aturan yang berlaku di seluruh berkas ini:
  - barang bukti hanya dibuka untuk dibaca;
  - satu-satunya tempat tulis adalah direktori keluaran di dalam direktori kasus;
  - tidak ada jalur, nama berkas, offset, atau jumlah yang ditanam di sini.
    Semuanya berasal dari hasil pindai dan dari pengaturan yang diisi pemeriksa.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path, PureWindowsPath

from .pindai import baca_citra, kenali, ringkas_citra, ukuran_manusia

FS_DAPAT_DIEKSPOR = {"NTFS", "FAT32", "FAT16", "FAT12", "FAT", "exFAT"}
FS_WAKTU_LOKAL = {"FAT32", "FAT16", "FAT12", "FAT", "exFAT"}
PLUGIN_DISSECT = {"usb": "registry", "jumplist": "jumplist", "lnk": "lnk", "usnjrnl": "usn"}


# ------------------------------------------------------------- pembantu
def _tulis_json(path: Path, data) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


def _sha256(path: Path, lapor=None, label="") -> str:
    h = hashlib.sha256()
    total = path.stat().st_size
    jalan = 0
    titik = time.monotonic()
    with path.open("rb") as f:
        for blok in iter(lambda: f.read(8 << 20), b""):
            h.update(blok)
            jalan += len(blok)
            if lapor and total > (64 << 20) and time.monotonic() - titik > 2:
                titik = time.monotonic()
                lapor(f"  {label} {jalan * 100 // total}%", maju=jalan / total)
    return h.hexdigest()


def _lari(perintah: list[str], lapor, cwd=None, terima=(0,), keluaran_ke: Path | None = None) -> int:
    lapor("$ " + " ".join(str(x) for x in perintah))
    if keluaran_ke is not None:
        keluaran_ke.parent.mkdir(parents=True, exist_ok=True)
        with keluaran_ke.open("wb") as f:
            p = subprocess.run([str(x) for x in perintah], stdout=f,
                               stderr=subprocess.PIPE, cwd=cwd, check=False)
        for baris in p.stderr.decode("utf-8", "replace").splitlines()[:40]:
            lapor("  " + baris)
    else:
        p = subprocess.run([str(x) for x in perintah], stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, cwd=cwd, check=False)
        for baris in p.stdout.decode("utf-8", "replace").splitlines()[:200]:
            lapor("  " + baris)
    if p.returncode not in terima:
        raise RuntimeError(f"{perintah[0]} berhenti dengan kode {p.returncode}")
    return p.returncode


def _alat(ctx, kunci: str) -> str:
    info = ctx.perkakas.get(kunci) or {}
    if not info.get("ada"):
        raise RuntimeError(f"{(info.get('nama') or kunci)} belum terpasang")
    return info["jalur"]


def _citra_terbaca(ctx):
    return [c for c in ctx.pindai["citra"] if c.get("terbaca")]


def _partisi_isi(c):
    return [p for p in c.get("partisi", []) if (p.get("fs") or "") in FS_DAPAT_DIEKSPOR]


def _sumber_artefak(ctx, peran: str) -> list[Path]:
    """Berkas artefak yang sudah ada di direktori kasus, lalu yang dihasilkan langkah."""
    jalur = [Path(s) for s in ctx.pindai["artefak"].get(peran, {}).get("sumber_penuh", [])]
    jalur += [Path(p) for p in ctx.hasil.get("artefak", {}).get(peran, [])]
    return [p for p in jalur if p.is_file()]


# --------------------------------------------------------------- langkah
def l_hash(ctx, lapor) -> dict:
    """Sidik jari setiap barang bukti, supaya perubahan apa pun terdeteksi."""
    daftar = []
    for kel in ("citra", "arsip"):
        daftar += [(kel, Path(b["path"])) for b in ctx.pindai[kel]]
    for peran, info in ctx.pindai["artefak"].items():
        daftar += [(peran, Path(p)) for p in info.get("sumber_penuh", [])]
    daftar = [(k, p) for k, p in daftar if p.is_file()]
    if not daftar:
        return {"ok": False, "ringkas": "tidak ada berkas bukti untuk disidik"}

    catatan = []
    for i, (kelompok, p) in enumerate(daftar, 1):
        lapor(f"[{i}/{len(daftar)}] {p.name} ({ukuran_manusia(p.stat().st_size)})",
              maju=(i - 1) / len(daftar))
        catatan.append({"kelompok": kelompok, "berkas": str(p),
                        "relatif": os.path.relpath(p, ctx.kasus),
                        "ukuran": p.stat().st_size, "sha256": _sha256(p, lapor, p.name)})
    berkas = _tulis_json(ctx.keluar / "hash.json",
                         {"direktori_kasus": str(ctx.kasus), "berkas": catatan})
    ctx.hasil["hash"] = {c["berkas"]: c["sha256"] for c in catatan}
    return {"ok": True, "ringkas": f"{len(catatan)} berkas bukti disidik",
            "keluaran": [str(berkas)]}


def l_arsip(ctx, lapor) -> dict:
    """Buka arsip ke direktori keluaran, lalu kenali isinya."""
    tujuh = _alat(ctx, "7z")
    tujuan_akar = ctx.keluar / "ekstrak"
    baru = []
    for a in ctx.pindai["arsip"]:
        sumber = Path(a["path"])
        tujuan = tujuan_akar / sumber.stem
        tujuan.mkdir(parents=True, exist_ok=True)
        lapor(f"membuka {sumber.name} ke {os.path.relpath(tujuan, ctx.kasus)}")
        _lari([tujuh, "x", "-y", f"-o{tujuan}", str(sumber)], lapor, terima=(0, 1))
        for induk, _, berkas in os.walk(tujuan):
            for n in berkas:
                p = Path(induk) / n
                try:
                    ukuran = p.stat().st_size
                except OSError:
                    continue
                if ukuran < (1 << 20):
                    continue
                u = baca_citra(p, ukuran)
                if u:
                    baris = {"nama": n, "relatif": os.path.relpath(p, ctx.kasus), "path": str(p),
                             "ukuran": ukuran, "det": ringkas_citra(u, ukuran), **u}
                    baris["media_id"] = f"X{len(baru) + 1:02d}"
                    baris["peran"] = "media"
                    baru.append(baris)
                    lapor(f"  citra ditemukan: {n} ({baris['det']})")
    if baru:
        sudah = {c["path"] for c in ctx.pindai["citra"]}
        ctx.pindai["citra"] += [b for b in baru if b["path"] not in sudah]
        ctx.perbarui_peran()
    return {"ok": True, "ringkas": f"{len(ctx.pindai['arsip'])} arsip dibuka, "
                                   f"{len(baru)} citra ditemukan di dalamnya",
            "keluaran": [str(tujuan_akar)]}


def l_partisi(ctx, lapor) -> dict:
    """Baca tabel partisi tiap citra, tanpa perkakas luar."""
    peta = []
    for c in ctx.pindai["citra"]:
        p = Path(c["path"])
        if not p.is_file():
            continue
        u = baca_citra(p, p.stat().st_size) or {}
        c.update(u)
        c["det"] = ringkas_citra(u, p.stat().st_size) if u else c.get("det", "")
        lapor(f"{c['nama']}: {c['det']}")
        for bagian in c.get("partisi", []):
            lapor(f"  partisi {bagian['nomor']}: {bagian.get('fs') or bagian['jenis']} "
                  f"mulai sektor {bagian['mulai_sektor']}, {ukuran_manusia(bagian['ukuran'])}")
        peta.append({"citra": c["nama"], "media_id": c["media_id"], "peran": c["peran"],
                     "path": c["path"], "wadah": c.get("wadah"), "partisi": c.get("partisi", [])})
    berkas = _tulis_json(ctx.keluar / "partisi.json", peta)
    jml = sum(len(x["partisi"]) for x in peta)
    return {"ok": bool(peta), "ringkas": f"{len(peta)} citra, {jml} partisi terbaca",
            "keluaran": [str(berkas)]}


def l_ekspor(ctx, lapor) -> dict:
    """Salin isi tiap volume ke direktori keluaran, termasuk berkas yang dihapus."""
    tsk = shutil.which("tsk_recover") or _alat(ctx, "tsk")
    tsk = shutil.which("tsk_recover") or str(Path(tsk).with_name("tsk_recover"))
    akar = ctx.keluar / "ekspor"
    rincian = []
    for c in _citra_terbaca(ctx):
        for bagian in _partisi_isi(c):
            tujuan = akar / c["media_id"] / f"p{bagian['nomor']}"
            if tujuan.exists() and any(tujuan.iterdir()):
                lapor(f"{c['nama']} p{bagian['nomor']}: sudah ada, dilewati")
            else:
                tujuan.mkdir(parents=True, exist_ok=True)
                lapor(f"{c['nama']} p{bagian['nomor']} ({bagian.get('fs')}) "
                      f"offset {bagian['mulai_sektor']}")
                _lari([tsk, "-e", "-o", str(bagian["mulai_sektor"]), c["path"], str(tujuan)],
                      lapor, terima=(0, 1))
            n = sum(len(f) for _, _, f in os.walk(tujuan))
            lapor(f"  {n} berkas diekspor")
            rincian.append({"media_id": c["media_id"], "peran": c["peran"], "citra": c["nama"],
                            "partisi": bagian["nomor"], "fs": bagian.get("fs"),
                            "offset": bagian["mulai_sektor"], "folder": str(tujuan), "berkas": n})
    ctx.hasil["ekspor"] = rincian
    berkas = _tulis_json(ctx.keluar / "ekspor.json", rincian)
    return {"ok": bool(rincian), "ringkas": f"{sum(r['berkas'] for r in rincian)} berkas "
                                            f"dari {len(rincian)} volume",
            "keluaran": [str(berkas)]}


def l_inventaris(ctx, lapor) -> dict:
    """Daftar isi tiap media beserta SHA-256, memakai mesin korelasi."""
    mesin = ctx.butuh_mesin()
    akar = ctx.keluar / "normal"
    dibuat = []
    for r in ctx.hasil.get("ekspor", []):
        utuh = bool(ctx.atur.get("utuh", {}).get(r["media_id"]))
        lapor(f"{r['media_id']} p{r['partisi']}"
              + ("  (ditandai utuh oleh pemeriksa)" if utuh else ""))
        rekaman = mesin.inti.scan_export(r["folder"], r["media_id"], complete=utuh)
        berkas = akar / f"inventaris_{r['media_id']}_p{r['partisi']}.json"
        _tulis_json(berkas, rekaman)
        lapor(f"  {len(rekaman)} berkas didaftar")
        dibuat.append({"media_id": r["media_id"], "peran": r["peran"], "partisi": r["partisi"],
                       "berkas": str(berkas), "jumlah": len(rekaman), "utuh": utuh})
    ctx.hasil["inventaris"] = dibuat
    _tulis_json(ctx.keluar / "inventaris.json", dibuat)
    return {"ok": bool(dibuat), "ringkas": f"{sum(d['jumlah'] for d in dibuat)} berkas didaftar "
                                           f"dari {len(dibuat)} volume",
            "keluaran": [d["berkas"] for d in dibuat]}


def l_waktu_fs(ctx, lapor) -> dict:
    """Metadata waktu tiap volume, lewat fls. FAT menyimpan jam lokal, NTFS menyimpan UTC."""
    fls = shutil.which("fls") or str(Path(_alat(ctx, "tsk")).with_name("fls"))
    akar = ctx.keluar / "waktu"
    dibuat = []
    for c in _citra_terbaca(ctx):
        for bagian in _partisi_isi(c):
            fs = bagian.get("fs") or ""
            lokal = fs in FS_WAKTU_LOKAL
            keluar = akar / f"{c['media_id']}_p{bagian['nomor']}_body.txt"
            perintah = [fls, "-r", "-m", f"{c['media_id']}/"]
            if lokal:
                perintah += ["-z", "UTC0"]
            perintah += ["-o", str(bagian["mulai_sektor"]), c["path"]]
            lapor(f"{c['nama']} p{bagian['nomor']} ({fs}, "
                  f"{'jam lokal media' if lokal else 'UTC'})")
            _lari(perintah, lapor, terima=(0, 1), keluaran_ke=keluar)
            n = sum(1 for _ in keluar.open(encoding="utf-8", errors="replace"))
            lapor(f"  {n} baris metadata")
            dibuat.append({"media_id": c["media_id"], "partisi": bagian["nomor"], "fs": fs,
                           "waktu_lokal": lokal, "berkas": str(keluar), "baris": n})
    ctx.hasil["waktu_fs"] = dibuat
    _tulis_json(ctx.keluar / "waktu.json", dibuat)
    return {"ok": bool(dibuat), "ringkas": f"metadata waktu {len(dibuat)} volume",
            "keluaran": [d["berkas"] for d in dibuat]}


def l_jejak_windows(ctx, lapor) -> dict:
    """Ambil jejak Windows dari citra yang memuatnya, bila belum ada di direktori kasus."""
    ditemukan: dict[str, list[str]] = {}

    # Sumber yang sudah ada di direktori kasus dipakai apa adanya.
    for peran, info in ctx.pindai["artefak"].items():
        if info.get("status") == "ada":
            ditemukan[peran] = list(info.get("sumber_penuh", []))
            lapor(f"{peran}: sudah tersedia di direktori kasus")

    perlu = [p for p in PLUGIN_DISSECT.values() if p not in ditemukan]
    sasaran = [c for c in _citra_terbaca(ctx)
               if any((b.get("fs") or "") == "NTFS" for b in c.get("partisi", []))]
    tq = None
    if perlu and sasaran:
        try:
            tq = shutil.which("target-query") or _alat(ctx, "dissect")
        except RuntimeError as e:
            lapor(f"{e}, jejak yang belum diekspor dilewati: " + ", ".join(perlu))
    if tq:
        for c in sasaran:
            akar = ctx.keluar / "artefak" / c["media_id"]
            for plugin, peran in PLUGIN_DISSECT.items():
                if peran in ditemukan:
                    continue
                keluar = akar / f"{plugin}.jsonl"
                if keluar.is_file() and keluar.stat().st_size:
                    lapor(f"{plugin}: sudah pernah diekspor")
                else:
                    lapor(f"{c['nama']}: {plugin}")
                    try:
                        _lari([tq, c["path"], "-f", plugin, "-j"], lapor,
                              terima=(0, 1), keluaran_ke=keluar)
                    except RuntimeError as e:
                        lapor(f"  {plugin} gagal: {e}")
                        continue
                if keluar.is_file() and keluar.stat().st_size:
                    ditemukan.setdefault(peran, []).append(str(keluar))

    # setupapi tidak diambil lewat plugin, melainkan dari pohon hasil ekspor.
    if "setupapi" not in ditemukan:
        for r in ctx.hasil.get("ekspor", []):
            for induk, _, berkas in os.walk(r["folder"]):
                for n in berkas:
                    if n.lower() == "setupapi.dev.log":
                        ditemukan.setdefault("setupapi", []).append(str(Path(induk) / n))
        if "setupapi" in ditemukan:
            lapor(f"setupapi ditemukan pada hasil ekspor: {len(ditemukan['setupapi'])} berkas")

    ctx.hasil["artefak"] = ditemukan
    for peran, daftar in ditemukan.items():
        if peran in ctx.pindai["artefak"]:
            ctx.pindai["artefak"][peran] = {
                "status": "ada", "det": f"{len(daftar)} sumber",
                "sumber": [os.path.relpath(x, ctx.kasus) for x in daftar],
                "sumber_penuh": daftar}
    for peran, info in ctx.pindai["artefak"].items():
        if info.get("status") == "mungkin":
            info.update({"status": "tidak", "det": "tidak ada pada citra yang diperiksa"})
    _tulis_json(ctx.keluar / "artefak.json", ditemukan)
    if not ditemukan:
        return {"ok": False, "ringkas": "tidak ada jejak Windows yang berhasil diambil"}
    belum = [p for p in PLUGIN_DISSECT.values() if p not in ditemukan]
    ringkas = ", ".join(sorted(ditemukan)) + " tersedia"
    if belum:
        ringkas += "; belum terambil: " + ", ".join(sorted(belum))
    return {"ok": True, "ringkas": ringkas,
            "keluaran": [x for v in ditemukan.values() for x in v]}


def l_cocok_isi(ctx, lapor) -> dict:
    """Cari berkas beridentik isi di dua media berbeda."""
    isi: dict[tuple, list] = {}
    for d in ctx.hasil.get("inventaris", []):
        for r in json.loads(Path(d["berkas"]).read_text(encoding="utf-8")):
            if r.get("kind") == "file":
                isi.setdefault((r["sha256"], r["size"]), []).append(
                    {"media_id": r["media_id"], "peran": d["peran"], "path": r["export_path"]})
    pasangan = []
    for (digest, ukuran), baris in isi.items():
        media = {b["media_id"] for b in baris}
        if len(media) < 2 or ukuran == 0:
            continue
        pasangan.append({"sha256": digest, "ukuran": ukuran, "berkas": baris})
    pasangan.sort(key=lambda x: -x["ukuran"])
    for p in pasangan[:20]:
        lapor(f"{ukuran_manusia(p['ukuran']):>10}  " +
              "  ".join(f"{b['media_id']}:{b['path']}" for b in p["berkas"]))
    berkas = _tulis_json(ctx.keluar / "cocok_isi.json", pasangan)
    ctx.hasil["cocok_isi"] = len(pasangan)
    return {"ok": True, "ringkas": f"{len(pasangan)} berkas beridentik isi antarmedia",
            "keluaran": [str(berkas)]}


def l_normalisasi(ctx, lapor) -> dict:
    """Seragamkan setiap stempel waktu beserta arti aslinya, dari sumber yang ada saja."""
    mesin = ctx.butuh_mesin()
    ad = mesin.adapter
    media_inv = [d for d in ctx.hasil.get("inventaris", []) if d["peran"] != "komputer"]
    if not media_inv:
        media_inv = ctx.hasil.get("inventaris", [])
    rekaman_media, berdasar_jalur = [], {}
    for d in media_inv:
        for r in json.loads(Path(d["berkas"]).read_text(encoding="utf-8")):
            if r.get("kind") == "file":
                rekaman_media.append(r)
                berdasar_jalur[r["export_path"]] = r
    nama = {PureWindowsPath(r["export_path"]).name.lower() for r in rekaman_media}
    nama -= set(getattr(ad, "GENERIC_NAMES", set()))

    zona_media = int(ctx.atur.get("zona_media", 0) or 0)
    zona_komputer = int(ctx.atur.get("zona_komputer", 0) or 0)
    kelompok: dict[str, list] = {}

    for w in ctx.hasil.get("waktu_fs", []):
        if not w["waktu_lokal"]:
            continue
        lapor(f"waktu berkas {w['media_id']} p{w['partisi']} (geser {zona_media:+d} jam)")
        kelompok.setdefault("fs_usb", []).extend(
            ad.adapt_fat(w["berkas"], berdasar_jalur, zona_media))

    for p in _sumber_artefak(ctx, "usn"):
        lapor(f"jurnal perubahan {p.name}")
        kelompok.setdefault("usnjrnl", []).extend(ad.adapt_usn(str(p), nama))
    for peran in ("jumplist", "lnk"):
        for p in _sumber_artefak(ctx, peran):
            if p.suffix.lower() != ".jsonl":
                continue
            lapor(f"{peran} {p.name}")
            kelompok.setdefault(peran, []).extend(ad.adapt_links(str(p), nama, peran))
    for p in _sumber_artefak(ctx, "setupapi"):
        lapor(f"pemasangan perangkat {p.name} (geser {zona_komputer:+d} jam)")
        kelompok.setdefault("setupapi", []).extend(ad.adapt_setupapi(str(p), zona_komputer))

    semua = [r for rows in kelompok.values() for r in rows]
    if not semua:
        return {"ok": False, "ringkas": "tidak ada stempel waktu yang dapat diseragamkan"}
    semua = mesin.inti.validate(semua)
    akar = ctx.keluar / "normal"
    peristiwa = _tulis_json(akar / "peristiwa.json", semua)

    inventaris_perangkat = {"registry_usbstor": [], "setupapi_first_install": [
        {k: r.get(k) for k in ("serial", "vendor", "product", "local_time", "time", "locator")}
        for r in kelompok.get("setupapi", [])]}
    for p in _sumber_artefak(ctx, "registry"):
        if p.suffix.lower() == ".jsonl":
            inventaris_perangkat["registry_usbstor"] += ad.registry_devices(str(p))
    perangkat = _tulis_json(akar / "perangkat.json", inventaris_perangkat)

    ctx.hasil["normalisasi"] = {
        "peristiwa": str(peristiwa), "perangkat": str(perangkat),
        "inventaris": [d["berkas"] for d in ctx.hasil.get("inventaris", [])],
        "per_kelompok": {k: len(v) for k, v in kelompok.items()},
        "nama_ditelusuri": sorted(nama)}
    for k, v in sorted(kelompok.items()):
        lapor(f"  {k:9s}: {len(v)} record")
    return {"ok": True, "ringkas": f"{len(semua)} record dari "
                                   f"{len(kelompok)} jenis jejak",
            "keluaran": [str(peristiwa), str(perangkat)]}


def _peta_perangkat(ctx, lapor) -> dict:
    """Pemetaan media ke nomor seri. Diusulkan dari artefak, dipastikan pemeriksa."""
    diatur = ctx.atur.get("serial", {}) or {}
    peta = {}
    perangkat = {}
    jalur = (ctx.hasil.get("normalisasi") or {}).get("perangkat")
    if jalur and Path(jalur).is_file():
        perangkat = json.loads(Path(jalur).read_text(encoding="utf-8"))
    serial_terlihat = sorted({d.get("serial") for d in perangkat.get("registry_usbstor", [])
                              if d.get("serial")}
                             | {d.get("serial") for d in perangkat.get("setupapi_first_install", [])
                                if d.get("serial")})
    media = [c for c in ctx.pindai["citra"] if c["peran"] != "komputer"]
    for c in media:
        serial = diatur.get(c["media_id"])
        status = "ditetapkan pemeriksa"
        if not serial and len(serial_terlihat) == 1 and len(media) == 1:
            serial = serial_terlihat[0]
            status = "diusulkan dari artefak, belum dipastikan pemeriksa"
            lapor(f"{c['media_id']}: nomor seri {serial} diusulkan dari artefak")
        if not serial:
            status = "tidak ada pemetaan akuisisi"
            lapor(f"{c['media_id']}: nomor seri belum ditetapkan, pengikatan perangkat lemah")
        peta[c["media_id"]] = {"serial": serial, "image": c["nama"], "status": status}
    return peta


def l_korelasi(ctx, lapor) -> dict:
    """Nilai identitas sisi komputer, pengikatan perangkat, arah, dan selang waktu."""
    mesin = ctx.butuh_mesin()
    n = ctx.hasil.get("normalisasi")
    if not n:
        return {"ok": False, "ringkas": "belum ada jejak yang diseragamkan"}
    masukan = [n["peristiwa"], *n["inventaris"]]
    rekaman = mesin.inti.read_records(masukan)
    peta = _peta_perangkat(ctx, lapor)
    laporan = mesin.korelasi.correlate(rekaman, peta)

    hitung: dict[str, int] = {}
    for r in laporan["files"]:
        hitung[r["direction"]] = hitung.get(r["direction"], 0) + 1
    for k, v in sorted(hitung.items()):
        lapor(f"  {k:28s}: {v}")
    lapor("  urutan kejadian: " + json.dumps(laporan["event_times_utc"], ensure_ascii=False))

    berkas = _tulis_json(ctx.keluar / "hasil" / "korelasi.json", laporan)
    ctx.hasil["korelasi"] = str(berkas)
    return {"ok": True, "ringkas": f"{len(laporan['files'])} berkas media dinilai",
            "keluaran": [str(berkas)]}


PELAKSANA = {
    "hash": l_hash, "arsip": l_arsip, "partisi": l_partisi, "ekspor": l_ekspor,
    "inventaris": l_inventaris, "waktu_fs": l_waktu_fs, "jejak_windows": l_jejak_windows,
    "cocok_isi": l_cocok_isi, "normalisasi": l_normalisasi, "korelasi": l_korelasi,
}
