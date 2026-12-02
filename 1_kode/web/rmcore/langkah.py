"""Carrying out the examination steps.

Rules that hold throughout this file:
  - exhibits are opened read only;
  - the only place written to is the output directory inside the case directory;
  - no path, filename, offset, or count is hard coded here. All of it comes
    from the scan result and from settings the examiner filled in.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import time
from pathlib import Path, PureWindowsPath

from .pindai import baca_citra, jml, ringkas_citra, ukuran_manusia

FS_DAPAT_DIEKSPOR = {"NTFS", "FAT32", "FAT16", "FAT12", "FAT", "exFAT"}
FS_WAKTU_LOKAL = {"FAT32", "FAT16", "FAT12", "FAT", "exFAT"}
PLUGIN_DISSECT = {"usb": "registry", "jumplist": "jumplist", "lnk": "lnk", "usnjrnl": "usn"}


# ------------------------------------------------------------- helpers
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
        raise RuntimeError(f"{perintah[0]} exited with code {p.returncode}")
    return p.returncode


def _alat(ctx, kunci: str) -> str:
    info = ctx.perkakas.get(kunci) or {}
    if not info.get("ada"):
        raise RuntimeError(f"{(info.get('nama') or kunci)} is not installed")
    return info["jalur"]


def _citra_terbaca(ctx):
    return [c for c in ctx.pindai["citra"] if c.get("terbaca")]


def _partisi_isi(c):
    return [p for p in c.get("partisi", []) if (p.get("fs") or "") in FS_DAPAT_DIEKSPOR]


def _sumber_artefak(ctx, peran: str) -> list[Path]:
    """Artefact files already in the case directory, then those a step produced."""
    jalur = [Path(s) for s in ctx.pindai["artefak"].get(peran, {}).get("sumber_penuh", [])]
    jalur += [Path(p) for p in ctx.hasil.get("artefak", {}).get(peran, [])]
    unik = dict.fromkeys(p.resolve() for p in jalur if p.is_file())   # each file read once
    return list(unik)


# ----------------------------------------------------------------- steps
def l_hash(ctx, lapor) -> dict:
    """Fingerprint every exhibit so that any change is detectable."""
    daftar = []
    for kel in ("citra", "arsip"):
        daftar += [(kel, Path(b["path"])) for b in ctx.pindai[kel]]
    for peran, info in ctx.pindai["artefak"].items():
        daftar += [(peran, Path(p)) for p in info.get("sumber_penuh", [])]
    daftar = [(k, p) for k, p in daftar if p.is_file()]
    if not daftar:
        return {"ok": False, "ringkas": "no evidence file to fingerprint"}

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
    return {"ok": True, "ringkas": jml(len(catatan), "exhibit") + " fingerprinted",
            "keluaran": [str(berkas)]}


def l_arsip(ctx, lapor) -> dict:
    """Extract archives into the output directory, then recognise what is inside."""
    tujuh = _alat(ctx, "7z")
    tujuan_akar = ctx.keluar / "ekstrak"
    baru = []
    for a in ctx.pindai["arsip"]:
        sumber = Path(a["path"])
        tujuan = tujuan_akar / sumber.stem
        tujuan.mkdir(parents=True, exist_ok=True)
        lapor(f"extracting {sumber.name} to {os.path.relpath(tujuan, ctx.kasus)}")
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
                    lapor(f"  image found: {n} ({baris['det']})")
    if baru:
        sudah = {c["path"] for c in ctx.pindai["citra"]}
        ctx.pindai["citra"] += [b for b in baru if b["path"] not in sudah]
        ctx.perbarui_peran()
    return {"ok": True, "ringkas": jml(len(ctx.pindai["arsip"]), "archive") + " extracted, "
                                   + jml(len(baru), "image") + " found inside",
            "keluaran": [str(tujuan_akar)]}


def l_partisi(ctx, lapor) -> dict:
    """Read each image's partition table, without external tools."""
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
            lapor(f"  partition {bagian['nomor']}: {bagian.get('fs') or bagian['jenis']} "
                  f"starts at sector {bagian['mulai_sektor']}, {ukuran_manusia(bagian['ukuran'])}")
        peta.append({"citra": c["nama"], "media_id": c["media_id"], "peran": c["peran"],
                     "path": c["path"], "wadah": c.get("wadah"), "partisi": c.get("partisi", [])})
    berkas = _tulis_json(ctx.keluar / "partisi.json", peta)
    n_bagian = sum(len(x["partisi"]) for x in peta)
    return {"ok": bool(peta), "ringkas": jml(len(peta), "image") + ", "
                                         + jml(n_bagian, "partition") + " read",
            "keluaran": [str(berkas)]}


def l_ekspor(ctx, lapor) -> dict:
    """Copy each volume into the output directory, deleted files included."""
    tsk = shutil.which("tsk_recover") or _alat(ctx, "tsk")
    tsk = shutil.which("tsk_recover") or str(Path(tsk).with_name("tsk_recover"))
    akar = ctx.keluar / "ekspor"
    rincian = []
    for c in _citra_terbaca(ctx):
        for bagian in _partisi_isi(c):
            tujuan = akar / c["media_id"] / f"p{bagian['nomor']}"
            if tujuan.exists() and any(tujuan.iterdir()):
                lapor(f"{c['nama']} p{bagian['nomor']}: already present, skipped")
            else:
                tujuan.mkdir(parents=True, exist_ok=True)
                lapor(f"{c['nama']} p{bagian['nomor']} ({bagian.get('fs')}) "
                      f"at offset {bagian['mulai_sektor']}")
                _lari([tsk, "-e", "-o", str(bagian["mulai_sektor"]), c["path"], str(tujuan)],
                      lapor, terima=(0, 1))
            n = sum(len(f) for _, _, f in os.walk(tujuan))
            lapor("  " + jml(n, "file") + " exported")
            rincian.append({"media_id": c["media_id"], "peran": c["peran"], "citra": c["nama"],
                            "partisi": bagian["nomor"], "fs": bagian.get("fs"),
                            "offset": bagian["mulai_sektor"], "folder": str(tujuan), "berkas": n})
    ctx.hasil["ekspor"] = rincian
    berkas = _tulis_json(ctx.keluar / "ekspor.json", rincian)
    return {"ok": bool(rincian), "ringkas": jml(sum(r["berkas"] for r in rincian), "file")
                                            + " from " + jml(len(rincian), "volume"),
            "keluaran": [str(berkas)]}


def l_inventaris(ctx, lapor) -> dict:
    """Inventory each medium with SHA-256, using the correlation engine."""
    mesin = ctx.butuh_mesin()
    akar = ctx.keluar / "normal"
    dibuat = []
    for r in ctx.hasil.get("ekspor", []):
        utuh = bool(ctx.atur.get("utuh", {}).get(r["media_id"]))
        lapor(f"{r['media_id']} p{r['partisi']}"
              + ("  (marked complete by the examiner)" if utuh else ""))
        rekaman = mesin.inti.scan_export(r["folder"], r["media_id"], complete=utuh)
        berkas = akar / f"inventaris_{r['media_id']}_p{r['partisi']}.json"
        _tulis_json(berkas, rekaman)
        lapor("  " + jml(len(rekaman), "file") + " inventoried")
        dibuat.append({"media_id": r["media_id"], "peran": r["peran"], "partisi": r["partisi"],
                       "berkas": str(berkas), "jumlah": len(rekaman), "utuh": utuh})
    if not dibuat:
        dibuat = _inventaris_tersedia(ctx, lapor)
    ctx.hasil["inventaris"] = dibuat
    _tulis_json(ctx.keluar / "inventaris.json", dibuat)
    return {"ok": bool(dibuat), "ringkas": jml(sum(d["jumlah"] for d in dibuat), "file")
                                           + " inventoried from " + jml(len(dibuat), "volume"),
            "keluaran": [d["berkas"] for d in dibuat]}


def _inventaris_tersedia(ctx, lapor) -> list[dict]:
    """Inventories already in the case directory, used when there is no image to export.

    One file per medium. When a medium has several, the one carrying the
    examiner's completeness assertion wins, then the one with more records.
    """
    per_media: dict[str, tuple] = {}
    for b in ctx.pindai.get("turunan", {}).get("inventaris", []):
        try:
            rekaman = json.loads(Path(b["path"]).read_text(encoding="utf-8-sig"))
        except (ValueError, OSError) as e:
            lapor(f"{b['relatif']}: unreadable, skipped ({e})")
            continue
        media = sorted({r.get("media_id") for r in rekaman if r.get("media_id")})
        if len(media) != 1:
            lapor(f"{b['relatif']}: holds {len(media)} media, skipped")
            continue
        utuh = any(r.get("complete") for r in rekaman)
        kunci = (utuh, len(rekaman))
        if media[0] not in per_media or kunci > per_media[media[0]][0]:
            per_media[media[0]] = (kunci, b, rekaman)

    dibuat = []
    for media_id, ((utuh, n), b, _) in sorted(per_media.items()):
        peran = "komputer" if media_id.upper() == "PC" else "media"
        lapor(f"{media_id}: {b['relatif']} ({jml(n, 'file')}, "
              + ("marked complete" if utuh else "not marked complete") + ")")
        dibuat.append({"media_id": media_id, "peran": peran, "partisi": 1,
                       "berkas": b["path"], "jumlah": n, "utuh": utuh,
                       "sumber": "inventory already in the case directory"})
    return dibuat


def _waktu_tersedia(ctx, lapor) -> list[dict]:
    """fls body files already in the case directory, used when there is no image."""
    dibuat = []
    for b in ctx.pindai.get("turunan", {}).get("body_fls", []):
        p = Path(b["path"])
        media_id, fat = None, False
        with p.open(encoding="utf-8-sig", errors="replace") as f:
            for baris in f:
                ruas = baris.split("|")
                if len(ruas) < 11:
                    continue
                nama = "|".join(ruas[1:-9])
                media_id = media_id or (nama.split("/", 1)[0] if "/" in nama else None)
                if nama.endswith(("/$FAT1", "/$FAT2")):
                    fat = True
        n = sum(1 for _ in p.open(encoding="utf-8", errors="replace"))
        lapor(f"{b['relatif']}: {media_id or 'unknown medium'}, "
              + ("FAT, local time of the medium" if fat else "file system not identified")
              + ", " + jml(n, "metadata line"))
        dibuat.append({"media_id": media_id or p.stem, "partisi": 1,
                       "fs": "FAT" if fat else "", "waktu_lokal": fat,
                       "berkas": str(p), "baris": n,
                       "sumber": "fls body file already in the case directory"})
    return dibuat


def l_waktu_fs(ctx, lapor) -> dict:
    """File times per volume, via fls. FAT stores local time, NTFS stores UTC."""
    if not _citra_terbaca(ctx):
        dibuat = _waktu_tersedia(ctx, lapor)
        ctx.hasil["waktu_fs"] = dibuat
        _tulis_json(ctx.keluar / "waktu.json", dibuat)
        return {"ok": bool(dibuat), "ringkas": "file times for " + jml(len(dibuat), "volume")
                                               + " from files already present",
                "keluaran": [d["berkas"] for d in dibuat]}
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
                  f"{'local time of the medium' if lokal else 'UTC'})")
            _lari(perintah, lapor, terima=(0, 1), keluaran_ke=keluar)
            n = sum(1 for _ in keluar.open(encoding="utf-8", errors="replace"))
            lapor("  " + jml(n, "metadata line"))
            dibuat.append({"media_id": c["media_id"], "partisi": bagian["nomor"], "fs": fs,
                           "waktu_lokal": lokal, "berkas": str(keluar), "baris": n})
    ctx.hasil["waktu_fs"] = dibuat
    _tulis_json(ctx.keluar / "waktu.json", dibuat)
    return {"ok": bool(dibuat), "ringkas": "file times for " + jml(len(dibuat), "volume"),
            "keluaran": [d["berkas"] for d in dibuat]}


def l_jejak_windows(ctx, lapor) -> dict:
    """Pull Windows traces out of the image that holds them, unless already present."""
    ditemukan: dict[str, list[str]] = {}

    # Sources already in the case directory are used as they are.
    for peran, info in ctx.pindai["artefak"].items():
        if info.get("status") == "ada":
            ditemukan[peran] = list(info.get("sumber_penuh", []))
            lapor(f"{peran}: already available in the case directory")

    perlu = [p for p in PLUGIN_DISSECT.values() if p not in ditemukan]
    sasaran = [c for c in _citra_terbaca(ctx)
               if any((b.get("fs") or "") == "NTFS" for b in c.get("partisi", []))]
    tq = None
    if perlu and sasaran:
        try:
            tq = shutil.which("target-query") or _alat(ctx, "dissect")
        except RuntimeError as e:
            lapor(f"{e}, traces not yet exported are skipped: " + ", ".join(perlu))
    if tq:
        for c in sasaran:
            akar = ctx.keluar / "artefak" / c["media_id"]
            for plugin, peran in PLUGIN_DISSECT.items():
                if peran in ditemukan:
                    continue
                keluar = akar / f"{plugin}.jsonl"
                if keluar.is_file() and keluar.stat().st_size:
                    lapor(f"{plugin}: exported earlier")
                else:
                    lapor(f"{c['nama']}: {plugin}")
                    try:
                        _lari([tq, c["path"], "-f", plugin, "-j"], lapor,
                              terima=(0, 1), keluaran_ke=keluar)
                    except RuntimeError as e:
                        lapor(f"  {plugin} failed: {e}")
                        continue
                if keluar.is_file() and keluar.stat().st_size:
                    ditemukan.setdefault(peran, []).append(str(keluar))

    # setupapi is not taken through a plugin but from the exported file tree.
    if "setupapi" not in ditemukan:
        for r in ctx.hasil.get("ekspor", []):
            for induk, _, berkas in os.walk(r["folder"]):
                for n in berkas:
                    if n.lower() == "setupapi.dev.log":
                        ditemukan.setdefault("setupapi", []).append(str(Path(induk) / n))
        if "setupapi" in ditemukan:
            lapor("setupapi found in the export: " + jml(len(ditemukan["setupapi"]), "file"))

    ctx.hasil["artefak"] = ditemukan
    for peran, daftar in ditemukan.items():
        if peran in ctx.pindai["artefak"]:
            ctx.pindai["artefak"][peran] = {
                "status": "ada", "det": jml(len(daftar), "source"),
                "sumber": [os.path.relpath(x, ctx.kasus) for x in daftar],
                "sumber_penuh": daftar}
    for peran, info in ctx.pindai["artefak"].items():
        if info.get("status") == "mungkin":
            info.update({"status": "tidak", "det": "not present on the images examined"})
    _tulis_json(ctx.keluar / "artefak.json", ditemukan)
    if not ditemukan:
        return {"ok": False, "ringkas": "no Windows trace could be collected"}
    belum = [p for p in PLUGIN_DISSECT.values() if p not in ditemukan]
    ringkas = ", ".join(sorted(ditemukan)) + " available"
    if belum:
        ringkas += "; not collected: " + ", ".join(sorted(belum))
    return {"ok": True, "ringkas": ringkas,
            "keluaran": [x for v in ditemukan.values() for x in v]}


def l_cocok_isi(ctx, lapor) -> dict:
    """Find files whose contents are identical on two different media."""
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
    return {"ok": True, "ringkas": jml(len(pasangan), "file")
                                  + " with identical contents across media",
            "keluaran": [str(berkas)]}


def l_normalisasi(ctx, lapor) -> dict:
    """Normalise every timestamp with its original meaning, from whatever sources exist."""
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
        lapor(f"file times {w['media_id']} p{w['partisi']} (shifted {zona_media:+d} hours)")
        kelompok.setdefault("fs_usb", []).extend(
            ad.adapt_fat(w["berkas"], berdasar_jalur, zona_media))

    for p in _sumber_artefak(ctx, "usn"):
        lapor(f"change journal {p.name}")
        kelompok.setdefault("usnjrnl", []).extend(ad.adapt_usn(str(p), nama))
    for peran in ("jumplist", "lnk"):
        for p in _sumber_artefak(ctx, peran):
            if p.suffix.lower() != ".jsonl":
                continue
            lapor(f"{peran} {p.name}")
            kelompok.setdefault(peran, []).extend(ad.adapt_links(str(p), nama, peran))
    for p in _sumber_artefak(ctx, "setupapi"):
        lapor(f"device install log {p.name} (shifted {zona_komputer:+d} hours)")
        kelompok.setdefault("setupapi", []).extend(ad.adapt_setupapi(str(p), zona_komputer))

    semua = [r for rows in kelompok.values() for r in rows]
    if not semua:
        return {"ok": False, "ringkas": "no timestamp could be normalised"}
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
        lapor(f"  {k:9s}: " + jml(len(v), "record"))
    return {"ok": True, "ringkas": jml(len(semua), "record") + " from "
                                   + jml(len(kelompok), "kind") + " of trace",
            "keluaran": [str(peristiwa), str(perangkat)]}


def _peta_perangkat(ctx, lapor) -> dict:
    """Mapping of media to serial numbers. Proposed from artefacts, confirmed by the examiner."""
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
    if not media:                       # no image: the media come from the inventories
        media = [{"media_id": d["media_id"], "nama": Path(d["berkas"]).name}
                 for d in ctx.hasil.get("inventaris", []) if d["peran"] != "komputer"]
    tercatat = {}                       # mapping files already in the case directory
    for b in ctx.pindai.get("turunan", {}).get("peta_perangkat", []):
        try:
            tercatat.update(json.loads(Path(b["path"]).read_text(encoding="utf-8-sig")))
        except (ValueError, OSError):
            continue
    for c in media:
        serial = diatur.get(c["media_id"])
        status = "set by the examiner"
        if not serial and (tercatat.get(c["media_id"]) or {}).get("serial"):
            serial = tercatat[c["media_id"]]["serial"]
            status = "from the acquisition mapping in the case directory"
            lapor(f"{c['media_id']}: serial number {serial} from the acquisition mapping")
        if not serial and len(serial_terlihat) == 1 and len(media) == 1:
            serial = serial_terlihat[0]
            status = "proposed from artefacts, not yet confirmed by the examiner"
            lapor(f"{c['media_id']}: serial number {serial} proposed from artefacts")
        if not serial:
            status = "no acquisition mapping"
            lapor(f"{c['media_id']}: serial number not set, device binding is weak")
        peta[c["media_id"]] = {"serial": serial, "image": c["nama"], "status": status}
    return peta


def l_korelasi(ctx, lapor) -> dict:
    """Assess computer-side identity, device binding, direction, and the time interval."""
    mesin = ctx.butuh_mesin()
    n = ctx.hasil.get("normalisasi")
    if not n:
        return {"ok": False, "ringkas": "no trace has been normalised yet"}
    masukan = [n["peristiwa"], *n["inventaris"]]
    rekaman = mesin.inti.read_records(masukan)
    peta = _peta_perangkat(ctx, lapor)
    laporan = mesin.korelasi.correlate(rekaman, peta)

    hitung: dict[str, int] = {}
    for r in laporan["files"]:
        hitung[r["direction"]] = hitung.get(r["direction"], 0) + 1
    for k, v in sorted(hitung.items()):
        lapor(f"  {k:28s}: {v}")
    lapor("  event times: " + json.dumps(laporan["event_times_utc"], ensure_ascii=False))

    berkas = _tulis_json(ctx.keluar / "hasil" / "korelasi.json", laporan)
    ctx.hasil["korelasi"] = str(berkas)
    return {"ok": True, "ringkas": jml(len(laporan["files"]), "media file") + " assessed",
            "keluaran": [str(berkas)]}


PELAKSANA = {
    "hash": l_hash, "arsip": l_arsip, "partisi": l_partisi, "ekspor": l_ekspor,
    "inventaris": l_inventaris, "waktu_fs": l_waktu_fs, "jejak_windows": l_jejak_windows,
    "cocok_isi": l_cocok_isi, "normalisasi": l_normalisasi, "korelasi": l_korelasi,
}
