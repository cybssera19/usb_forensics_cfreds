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
import re
import subprocess
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath

from . import mentah as MT
from .ewf import CitraEwf
from .pindai import baca_citra, jml, ringkas_citra, ukuran_manusia

FS_DAPAT_DIEKSPOR = {"NTFS", "FAT32", "FAT16", "FAT12", "FAT", "exFAT"}
FS_WAKTU_LOKAL = {"FAT32", "FAT16", "FAT12", "FAT", "exFAT"}
PLUGIN_DISSECT = {"usb": "registry", "jumplist": "jumplist", "lnk": "lnk", "usnjrnl": "usn",
                  "shellbags": "shellbag"}
PEKERJA = min(8, (os.cpu_count() or 2) * 2)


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


def _tsk(ctx, nama: str) -> str:
    dasar = Path(_alat(ctx, "tsk"))
    return str(dasar.with_name(nama + dasar.suffix))


def _untuk_tsk(ctx, c: dict, lapor) -> str:
    """Path Sleuth Kit can open: the exhibit itself, or a raw copy when E01 is unsupported."""
    if c.get("wadah") != "E01":
        return c["path"]
    if getattr(ctx, "_tsk_ewf", None) is None:
        p = subprocess.run([_tsk(ctx, "fls"), "-i", "list"], capture_output=True, check=False)
        ctx._tsk_ewf = b"ewf" in p.stdout + p.stderr
    if ctx._tsk_ewf:
        return c["path"]
    raw = ctx.keluar / "raw" / f"{c['media_id']}.dd"
    if not raw.is_file():
        raw.parent.mkdir(parents=True, exist_ok=True)
        lapor(f"{c['nama']}: this Sleuth Kit build cannot open E01, unpacking a raw working copy")
        sementara = raw.with_suffix(".tmp")
        with CitraEwf(c["path"]) as e:
            e.tulis_mentah(sementara, lapor)
        sementara.replace(raw)
    return str(raw)


TERHAPUS = re.compile(r" \(deleted(?:-realloc)?\)$")


def _daftar_fls(ctx, c: dict, bagian: dict, lapor) -> Path:
    """Every name in the volume with its inode, size and times. Read once, then reused."""
    berkas = ctx.keluar / "waktu" / f"{c['media_id']}_p{bagian['nomor']}_fls.txt"
    if berkas.is_file():
        return berkas
    fs = bagian.get("fs") or ""
    perintah = [_tsk(ctx, "fls"), "-r", "-m", f"{c['media_id']}/"]
    if fs in FS_WAKTU_LOKAL:
        perintah += ["-z", "UTC0"]
    perintah += ["-o", str(bagian["mulai_sektor"]), _untuk_tsk(ctx, c, lapor)]
    lapor(f"{c['nama']} p{bagian['nomor']}: listing the {fs} volume"
          + (", this can take several minutes" if bagian["ukuran"] > 20 << 30 and fs == "NTFS" else ""))
    sementara = berkas.with_suffix(".tmp")
    _lari(perintah, lapor, terima=(0, 1), keluaran_ke=sementara)
    if sementara.stat().st_size == 0:
        sementara.unlink()
        raise RuntimeError(f"Sleuth Kit returned no file list for {c['nama']} p{bagian['nomor']}")
    sementara.replace(berkas)
    return berkas


def _entri_fls(berkas: Path):
    with berkas.open(encoding="utf-8", errors="replace") as f:
        for baris in f:
            r = baris.rstrip("\r\n").split("|")
            if len(r) < 11:
                continue
            nama = "|".join(r[1:-9])
            nama = nama.split("/", 1)[1] if "/" in nama else nama
            polos = TERHAPUS.sub("", nama)
            angka = [int(x) if x.lstrip("-").isdigit() else 0 for x in r[-5:]]
            yield {"path": polos.lstrip("/"), "terhapus": polos != nama, "inode": r[-9],
                   "mode": r[-8], "ukuran": angka[0], "lahir": angka[4], "ruas": r}


def _berkas_biasa(e: dict) -> bool:
    return (e["mode"][:3] in ("r/r", "-/r") and not e["path"].endswith(("(Volume Label Entry)", "($FILE_NAME)"))
            and ":" not in PurePosixPath(e["path"]).name)


def _icat(ctx, citra: str, bagian: dict, inode: str) -> list[str]:
    return [_tsk(ctx, "icat"), "-o", str(bagian["mulai_sektor"]), citra, inode]


def _ambil(ctx, citra: str, bagian: dict, inode: str) -> bytes:
    return subprocess.run(_icat(ctx, citra, bagian, inode), stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, check=False).stdout


def _aman(path: str) -> str:
    return "/".join(re.sub(r'[<>:"\\|?*\x00-\x1f]', "^", x).rstrip(" .") or "_" for x in path.split("/"))


def _iso(detik: int) -> str | None:
    return datetime.fromtimestamp(detik, timezone.utc).isoformat() if detik > 0 else None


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
def daftar_bukti(ctx) -> list[tuple[str, Path]]:
    daftar = []
    for kel in ("citra", "arsip"):
        daftar += [(kel, Path(b["path"])) for b in ctx.pindai[kel]]
    for peran, info in ctx.pindai["artefak"].items():
        daftar += [(peran, Path(p)) for p in info.get("sumber_penuh", [])]
    return [(k, p) for k, p in daftar if p.is_file() and ctx.keluar not in p.parents]


def l_hash(ctx, lapor) -> dict:
    """Fingerprint every exhibit so that any change is detectable."""
    daftar = daftar_bukti(ctx)
    if not daftar:
        return {"ok": False, "ringkas": "no evidence file to fingerprint"}

    lama, hasil_lama = {}, ctx.keluar / "hash.json"
    if hasil_lama.is_file():
        try:
            isi = json.loads(hasil_lama.read_text(encoding="utf-8"))
            saat = hasil_lama.stat().st_mtime
            lama = {b["relatif"]: (b, b.get("diubah"), saat) for b in isi.get("berkas", [])}
        except (ValueError, OSError, KeyError):
            lama = {}

    catatan, dipakai = [], 0
    for i, (kelompok, p) in enumerate(daftar, 1):
        rel, st = os.path.relpath(p, ctx.kasus), p.stat()
        b, diubah, saat = lama.get(rel, (None, None, 0))
        sama = b and b["ukuran"] == st.st_size and (
            diubah == st.st_mtime_ns if diubah is not None else st.st_mtime < saat)
        if sama:
            sidik = b["sha256"]
            dipakai += 1
        else:
            lapor(f"[{i}/{len(daftar)}] {p.name} ({ukuran_manusia(st.st_size)})",
                  maju=(i - 1) / len(daftar))
            sidik = _sha256(p, lapor, p.name)
        catatan.append({"kelompok": kelompok, "berkas": str(p), "relatif": rel,
                        "ukuran": st.st_size, "diubah": st.st_mtime_ns, "sha256": sidik})
    if dipakai:
        lapor(jml(dipakai, "earlier fingerprint") + " kept, size and modified time are unchanged")
    berkas = _tulis_json(ctx.keluar / "hash.json",
                         {"direktori_kasus": str(ctx.kasus), "berkas": catatan})
    ctx.hasil["hash"] = {c["berkas"]: c["sha256"] for c in catatan}
    return {"ok": True, "ringkas": jml(len(catatan), "exhibit") + " fingerprinted",
            "keluaran": [str(berkas)]}


def l_arsip(ctx, lapor) -> dict:
    """Extract archives into the output directory, then recognise what is inside."""
    tujuan_akar = ctx.keluar / "ekstrak"
    baru, rusak = [], []
    for a in ctx.pindai["arsip"]:
        sumber = Path(a["path"])
        tujuan = tujuan_akar / sumber.stem
        tujuan.mkdir(parents=True, exist_ok=True)
        lapor(f"extracting {sumber.name} to {os.path.relpath(tujuan, ctx.kasus)}")
        try:
            if a.get("format") == "zip" and not (ctx.perkakas.get("7z") or {}).get("ada"):
                with zipfile.ZipFile(sumber) as z:
                    z.extractall(tujuan)
            else:
                _lari([_alat(ctx, "7z"), "x", "-y", f"-o{tujuan}", str(sumber)], lapor, terima=(0, 1))
        except (RuntimeError, OSError, zipfile.BadZipFile) as e:
            rusak.append(sumber.name)
            lapor(f"  could not be extracted, skipped: {e}")
            continue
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
                    u.setdefault("terbaca", False)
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
    return {"ok": True, "ringkas": jml(len(ctx.pindai["arsip"]) - len(rusak), "archive") + " extracted, "
                                   + jml(len(baru), "image") + " found inside"
                                   + (f", {len(rusak)} could not be read" if rusak else ""),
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
    """Copy the media files out, deleted ones included, and list the computer files to compare."""
    akar = ctx.keluar / "ekspor"
    rincian, ukuran_media = [], set()
    urut = sorted(_citra_terbaca(ctx), key=lambda c: c["peran"] == "komputer")
    for c in urut:
        for bagian in _partisi_isi(c):
            daftar = _daftar_fls(ctx, c, bagian, lapor)
            berkas_peta = akar / c["media_id"] / f"p{bagian['nomor']}.json"
            dasar = {"media_id": c["media_id"], "peran": c["peran"], "citra": c["nama"],
                     "partisi": bagian["nomor"], "fs": bagian.get("fs"),
                     "offset": bagian["mulai_sektor"], "peta": str(berkas_peta)}
            if c["peran"] == "komputer":
                peta, semua = _calon_komputer(daftar, ukuran_media)
                lapor(f"{c['nama']} p{bagian['nomor']}: {len(peta)} of {jml(semua, 'file')} have the size "
                      "of a file on the media and will be compared by content")
                rincian.append({**dasar, "folder": None, "berkas": len(peta)})
            else:
                tujuan = akar / c["media_id"] / f"p{bagian['nomor']}"
                if berkas_peta.is_file() and tujuan.is_dir():
                    lapor(f"{c['nama']} p{bagian['nomor']}: already exported, skipped")
                    peta = json.loads(berkas_peta.read_text(encoding="utf-8"))
                else:
                    peta = _ekspor_media(ctx, c, bagian, daftar, tujuan, lapor)
                ukuran_media |= {e["ukuran"] for e in peta if e["ukuran"]}
                hapus = sum(e["terhapus"] for e in peta)
                lapor(f"  {jml(len(peta), 'file')}, {hapus} of them deleted")
                rincian.append({**dasar, "folder": str(tujuan), "berkas": len(peta),
                                "terhapus": hapus})
            _tulis_json(berkas_peta, peta)
    ctx.hasil["ekspor"] = rincian
    berkas = _tulis_json(ctx.keluar / "ekspor.json", rincian)
    media = [r for r in rincian if r["folder"]]
    pc = sum(r["berkas"] for r in rincian if not r["folder"])
    ringkas = (jml(sum(r["berkas"] for r in media), "file") + " from " + jml(len(media), "medium", "media")
               + f", {sum(r['terhapus'] for r in media)} deleted")
    if len(media) < len(rincian):
        ringkas += f"; {jml(pc, 'computer file')} to compare"
    return {"ok": bool(rincian), "ringkas": ringkas,
            "keluaran": [str(berkas), *[r["peta"] for r in rincian]]}


def _calon_komputer(daftar: Path, ukuran_media: set[int]) -> tuple[list[dict], int]:
    """Identical contents have identical sizes, so only those sizes need to be read."""
    peta, lihat = {}, set()
    for e in _entri_fls(daftar):
        if not _berkas_biasa(e):
            continue
        lihat.add(e["inode"])
        if e["ukuran"] in ukuran_media:
            baru = {k: e[k] for k in ("path", "terhapus", "inode", "ukuran")}
            ada = peta.setdefault(e["inode"], baru)      # hard links share one inode
            if ada["terhapus"] and not e["terhapus"]:
                peta[e["inode"]] = baru
    return list(peta.values()), len(lihat)


def _ekspor_media(ctx, c: dict, bagian: dict, daftar: Path, tujuan: Path, lapor) -> list[dict]:
    """tsk_recover writes files of the same name over each other. Every name that occurs
    more than once is therefore read again by inode and kept apart."""
    citra = _untuk_tsk(ctx, c, lapor)
    tujuan.mkdir(parents=True, exist_ok=True)
    lapor(f"{c['nama']} p{bagian['nomor']} ({bagian.get('fs')}) at offset {bagian['mulai_sektor']}")
    _lari([_tsk(ctx, "tsk_recover"), "-e", "-o", str(bagian["mulai_sektor"]), citra, str(tujuan)],
          lapor, terima=(0, 1))

    grup: dict[str, list[dict]] = {}
    for e in _entri_fls(daftar):
        if _berkas_biasa(e):
            grup.setdefault(e["path"].lower(), []).append(e)
    peta, ulang = [], []
    for sama in grup.values():
        sama.sort(key=lambda e: (e["terhapus"], -e["lahir"]))
        for i, e in enumerate(sama):
            rel = _aman(e["path"])
            if i:
                rel = f"_deleted/i{e['inode']}/{rel}"
            if len(sama) > 1 or not (tujuan / rel).is_file():
                ulang.append((e["inode"], tujuan / rel))
            peta.append({"path": e["path"], "ekspor": rel, "terhapus": e["terhapus"],
                         "inode": e["inode"], "ukuran": e["ukuran"]})

    def tulis(kerja):
        inode, ke = kerja
        ke.parent.mkdir(parents=True, exist_ok=True)
        ke.write_bytes(_ambil(ctx, citra, bagian, inode))

    if ulang:
        lapor(f"  {jml(len(ulang), 'file')} read by inode, because the name occurs more than once")
        with ThreadPoolExecutor(PEKERJA) as ex:
            for i, _ in enumerate(ex.map(tulis, ulang), 1):
                if i % 25 == 0:
                    lapor(f"  {i}/{len(ulang)}", maju=i / len(ulang))
    return peta


def l_inventaris(ctx, lapor) -> dict:
    """Inventory each medium with SHA-256, using the correlation engine."""
    mesin = ctx.butuh_mesin()
    akar = ctx.keluar / "normal"
    dibuat = []
    for r in ctx.hasil.get("ekspor", []):
        utuh = bool(ctx.atur.get("utuh", {}).get(r["media_id"]))
        peta = json.loads(Path(r["peta"]).read_text(encoding="utf-8")) if r.get("peta") else []
        lapor(f"{r['media_id']} p{r['partisi']}"
              + ("  (marked complete by the examiner)" if utuh else ""))
        if r.get("folder"):
            rekaman = mesin.inti.scan_export(r["folder"], r["media_id"], complete=utuh)
            asal = {e["ekspor"]: e for e in peta}
            lebih = [x for x in rekaman if peta and x["export_path"] not in asal]
            if lebih:
                lapor(f"  {jml(len(lebih), 'file')} left out, already read by inode under the full name")
                rekaman = [x for x in rekaman if x["export_path"] in asal]
            for x in rekaman:
                e = asal.get(x["export_path"])
                if e:
                    x.update(deleted=e["terhapus"], inode=e["inode"], original_path=e["path"])
        else:
            rekaman = _inventaris_komputer(ctx, mesin, r, peta, utuh, lapor)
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


def _inventaris_komputer(ctx, mesin, r: dict, peta: list[dict], utuh: bool, lapor) -> list[dict]:
    """Hash the candidate files straight from the image, nothing is copied to disk."""
    c = next(x for x in _citra_terbaca(ctx) if x["media_id"] == r["media_id"])
    bagian = next(b for b in c["partisi"] if b["nomor"] == r["partisi"])
    citra = _untuk_tsk(ctx, c, lapor)

    def hitung(e):
        isi = _ambil(ctx, citra, bagian, e["inode"])
        return e, len(isi), hashlib.sha256(isi).hexdigest()

    hasil, lihat = [], set()
    with ThreadPoolExecutor(PEKERJA) as ex:
        for i, (e, n, sidik) in enumerate(ex.map(hitung, peta), 1):
            if i % 100 == 0:
                lapor(f"  {i}/{len(peta)}", maju=i / len(peta))
            path = e["path"] + (f" (deleted, inode {e['inode']})" if e["terhapus"] else "")
            if path in lihat:
                path += f" (inode {e['inode']})"
            lihat.add(path)
            if n != e["ukuran"]:
                continue
            tanda = mesin.inti.file_id(r["media_id"], path)
            hasil.append({"id": tanda, "root_id": tanda, "depends_on": [], "kind": "file",
                          "group": "content", "media_id": r["media_id"], "export_path": path,
                          "sha256": sidik, "size": n, "complete": utuh,
                          "source": "image:" + r["media_id"], "locator": "inode " + e["inode"],
                          "deleted": e["terhapus"]})
    return hasil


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
        media_id, fat, n = None, False, 0
        with p.open(encoding="utf-8-sig", errors="replace") as f:
            for baris in f:
                n += 1
                ruas = baris.split("|")
                if len(ruas) < 11:
                    continue
                nama = "|".join(ruas[1:-9])
                media_id = media_id or (nama.split("/", 1)[0] if "/" in nama else None)
                if nama.endswith(("/$FAT1", "/$FAT2")):
                    fat = True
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
    peta_ekspor = {(r["media_id"], r["partisi"]): r for r in ctx.hasil.get("ekspor", [])}
    akar = ctx.keluar / "waktu"
    dibuat = []
    for c in _citra_terbaca(ctx):
        if c["peran"] == "komputer":
            continue
        for bagian in _partisi_isi(c):
            fs = bagian.get("fs") or ""
            lokal = fs in FS_WAKTU_LOKAL
            r = peta_ekspor.get((c["media_id"], bagian["nomor"])) or {}
            nama = {}
            if r.get("peta"):
                nama = {(e["inode"], e["path"]): e["ekspor"]
                        for e in json.loads(Path(r["peta"]).read_text(encoding="utf-8"))}
            keluar, n = akar / f"{c['media_id']}_p{bagian['nomor']}_body.txt", 0
            sumber = _daftar_fls(ctx, c, bagian, lapor)
            with keluar.open("w", encoding="utf-8") as f:
                for e in _entri_fls(sumber):
                    if _berkas_biasa(e):
                        rel = nama.get((e["inode"], e["path"]), e["path"])
                        f.write("|".join([e["ruas"][0], f"{c['media_id']}/{rel}", *e["ruas"][-9:]]) + "\n")
                        n += 1
            lapor(f"{c['nama']} p{bagian['nomor']} ({fs}, "
                  f"{'local time of the medium' if lokal else 'UTC'}): " + jml(n, "file"))
            dibuat.append({"media_id": c["media_id"], "partisi": bagian["nomor"], "fs": fs,
                           "waktu_lokal": lokal, "berkas": str(keluar), "baris": n})
    ctx.hasil["waktu_fs"] = dibuat
    _tulis_json(ctx.keluar / "waktu.json", dibuat)
    return {"ok": bool(dibuat), "ringkas": "file times for " + jml(len(dibuat), "volume"),
            "keluaran": [d["berkas"] for d in dibuat]}


# Where each trace lives inside a Windows volume.
LETAK_JEJAK = {
    "lnk": re.compile(r"^Users/.*\.lnk$", re.I),
    "jumplist": re.compile(r"^Users/.*(?:automatic|custom)Destinations-ms$", re.I),
    "setupapi": re.compile(r"^Windows/INF/setupapi\.dev[^/]*\.log$", re.I),
    "evtx": re.compile(r"^Windows/System32/winevt/Logs/Microsoft-Windows-Partition%4Diagnostic\.evtx$", re.I),
}


def _baris_tautan(peran: str, isi: bytes, path: str, lahir: str | None, hapus: bool = False) -> list[dict]:
    baris = MT.baca_jumplist(isi) if peran == "jumplist" else [MT.baca_lnk(isi)]
    return [{**b, "lnk_path": path + (" (deleted)" if hapus else ""), "lnk_ctime": lahir}
            for b in baris if b]


def _jejak_citra(ctx, c: dict, bagian: dict, perlu: set[str], lapor) -> dict[str, list[str]]:
    """Read the traces out of one NTFS volume with Sleuth Kit and the built-in readers."""
    daftar = _daftar_fls(ctx, c, bagian, lapor)
    citra = _untuk_tsk(ctx, c, lapor)
    akar = ctx.keluar / "artefak" / c["media_id"] / f"p{bagian['nomor']}"
    jurnal, induk, sasaran = None, {5: ""}, {p: [] for p in LETAK_JEJAK if p in perlu}
    for e in _entri_fls(daftar):
        nomor = int(e["inode"].split("-")[0]) if e["inode"].split("-")[0].isdigit() else 0
        if e["mode"][2:3] == "d" and not e["terhapus"]:
            induk[nomor] = "\\" + e["path"].replace("/", "\\")
        if e["path"].lower() == "$extend/$usnjrnl:$j":
            jurnal = e["inode"]
        for peran, pola in LETAK_JEJAK.items():
            if peran in sasaran and pola.match(e["path"]) and _berkas_biasa(e):
                sasaran[peran].append(e)
    hasil: dict[str, list[str]] = {}

    if "usn" in perlu and jurnal:
        lapor(f"{c['nama']}: change journal")
        keluar = akar / "usnjrnl.jsonl"
        proses = subprocess.Popen(_icat(ctx, citra, bagian, jurnal), stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)
        n = MT.tulis_jsonl(keluar, MT.baca_usn(proses.stdout, induk))
        proses.wait()
        lapor("  " + jml(n, "record"))
        if n:
            hasil["usn"] = [str(keluar)]
    for peran in ("lnk", "jumplist"):
        if not sasaran.get(peran):
            continue
        with ThreadPoolExecutor(PEKERJA) as ex:
            isi = list(ex.map(lambda e: _ambil(ctx, citra, bagian, e["inode"]), sasaran[peran]))
        baris = [b for e, d in zip(sasaran[peran], isi)
                 for b in _baris_tautan(peran, d, e["path"], _iso(e["lahir"]), e["terhapus"])]
        lapor(f"{c['nama']}: {peran}, " + jml(len(baris), "entry", "entries") + " in "
              + jml(len(sasaran[peran]), "file"))
        if baris:
            keluar = akar / f"{peran}.jsonl"
            MT.tulis_jsonl(keluar, baris)
            hasil[peran] = [str(keluar)]
    for peran in ("setupapi", "evtx"):
        for e in sasaran.get(peran) or []:
            if e["terhapus"]:
                continue
            keluar = akar / PurePosixPath(e["path"]).name.replace("%4", "_")
            keluar.parent.mkdir(parents=True, exist_ok=True)
            keluar.write_bytes(_ambil(ctx, citra, bagian, e["inode"]))
            lapor(f"{c['nama']}: {keluar.name}")
            hasil.setdefault(peran, []).append(str(keluar))
    return hasil


def _jejak_dissect(ctx, c: dict, ditemukan: dict, lapor) -> None:
    tq = _alat(ctx, "dissect")
    for plugin, peran in PLUGIN_DISSECT.items():
        if peran in ditemukan:
            continue
        keluar = ctx.keluar / "artefak" / c["media_id"] / f"{plugin}.jsonl"
        lapor(f"{c['nama']}: {plugin} (Dissect)")
        try:
            _lari([tq, c["path"], "-f", plugin, "-j"], lapor, terima=(0, 1), keluaran_ke=keluar)
        except (RuntimeError, OSError) as e:
            lapor(f"  {plugin} failed: {e}")
            continue
        if keluar.is_file() and b'"_type": "record"' in keluar.read_bytes()[:1 << 20]:
            ditemukan[peran] = [str(keluar)]


def _jejak_mentah(ctx, peran: str, sumber: list[str], lapor) -> list[str]:
    """Turn raw trace files from the case directory into records."""
    akar, baris, lihat = ctx.keluar / "artefak" / "kasus", [], set()
    for jalur in sumber:
        isi = Path(jalur).read_bytes()
        rel = os.path.relpath(jalur, ctx.kasus)
        if peran in ("lnk", "jumplist"):
            baru = _baris_tautan(peran, isi, rel, None)
        elif isi[:8] == b"ElfFile\x00":
            baru = MT.koneksi_usb(isi)
        else:
            baru = MT.perangkat_reg(isi)
        for b in baru:
            kunci = json.dumps({k: v for k, v in b.items() if k != "lnk_path"}, sort_keys=True)
            if kunci not in lihat:
                lihat.add(kunci)
                baris.append({**b, "from": rel})
    lapor(f"{peran}: " + jml(len(baris), "record") + " read from " + jml(len(sumber), "raw file"))
    if not baris:
        return []
    keluar = akar / f"{peran}.jsonl"
    MT.tulis_jsonl(keluar, baris)
    return [str(keluar)]


def l_jejak_windows(ctx, lapor) -> dict:
    """Collect Windows traces: from records already present, from the image, from raw files."""
    ditemukan: dict[str, list[str]] = {}
    mentah: dict[str, list[str]] = {}
    for peran, info in ctx.pindai["artefak"].items():
        for p in info.get("sumber_penuh", []):
            if not Path(p).is_file() or ctx.keluar in Path(p).parents:
                continue
            siap = p.lower().endswith(".jsonl") or peran in ("setupapi", "prefetch")
            (ditemukan if siap else mentah).setdefault(peran, []).append(p)
    for peran in ditemukan:
        lapor(f"{peran}: already available in the case directory")

    asli = [c for c in _citra_terbaca(ctx) if c["peran"] == "komputer"]
    if (ctx.perkakas.get("tsk") or {}).get("ada"):
        perlu = {"usn", *LETAK_JEJAK} - set(ditemukan)
        for c in asli:
            for bagian in c.get("partisi", []):
                if perlu and bagian.get("fs") == "NTFS":
                    for peran, berkas in _jejak_citra(ctx, c, bagian, perlu, lapor).items():
                        ditemukan.setdefault(peran, []).extend(berkas)
    elif asli:
        lapor("Sleuth Kit is not installed, the image is read with Dissect only")
    if (ctx.perkakas.get("dissect") or {}).get("ada"):
        for c in asli:
            _jejak_dissect(ctx, c, ditemukan, lapor)

    for peran, sumber in mentah.items():
        if peran in ditemukan and peran != "evtx":
            lapor(f"{peran}: {jml(len(sumber), 'copy', 'copies')} in the case directory not used, "
                  "the records above come from the original")
            continue
        ditemukan.setdefault(peran, []).extend(_jejak_mentah(ctx, peran, sumber, lapor))
    for i, p in enumerate(ditemukan.get("evtx", [])):
        if p.lower().endswith(".evtx"):
            keluar = Path(p).with_suffix(".jsonl")
            MT.tulis_jsonl(keluar, MT.koneksi_usb(Path(p).read_bytes()))
            ditemukan["evtx"][i] = str(keluar)
    ditemukan = {k: v for k, v in ditemukan.items() if v}

    ctx.hasil["artefak"] = ditemukan
    for peran, daftar in ditemukan.items():
        info = ctx.pindai["artefak"].get(peran)
        if info is not None and info.get("status") != "ada":
            info.update({"status": "ada", "det": jml(len(daftar), "source"),
                         "sumber": [os.path.relpath(x, ctx.kasus) for x in daftar],
                         "sumber_penuh": daftar})
    for peran, info in ctx.pindai["artefak"].items():
        if info.get("status") == "mungkin":
            info.update({"status": "tidak", "det": "not collected from the image"})
    berkas = _tulis_json(ctx.keluar / "artefak.json", ditemukan)
    if not ditemukan:
        return {"ok": False, "ringkas": "no Windows trace could be collected"}
    belum = [p for p in ("usn", "lnk", "jumplist", "setupapi") if p not in ditemukan]
    ringkas = ", ".join(sorted(ditemukan)) + " available"
    if belum:
        ringkas += "; not collected: " + ", ".join(belum)
    return {"ok": True, "ringkas": ringkas,
            "keluaran": [str(berkas), *[x for v in ditemukan.values() for x in v]]}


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


def _gabung(kelompok: dict, nama: str, baru: list[dict], kunci: tuple | None, urutan: int) -> None:
    """Add the records of one more source. Repeats are dropped when kunci identifies them.
    Record ids count lines per file, so later sources get their number as a suffix."""
    ada = kelompok.setdefault(nama, [])
    lihat = {tuple(r.get(k) for k in kunci) for r in ada} if kunci else set()
    for r in baru:
        if kunci:
            tanda = tuple(r.get(k) for k in kunci)
            if tanda in lihat:
                continue
            lihat.add(tanda)
        if urutan and kunci != ("id",):
            r["id"], r["root_id"] = f"{r['id']}~{urutan + 1}", f"{r['root_id']}~{urutan + 1}"
        ada.append(r)


def _rekaman_evtx(ad, p: Path) -> list[dict]:
    rows = []
    for nomor, b in ad.dissect_rows(str(p)):
        if b.get("event_id") != 1006 or not b.get("serial") or not ad.valid_time(b.get("ts")):
            continue
        rid = f"evtx:{b['serial']}:{b.get('record', nomor)}"
        rows.append({"id": rid, "root_id": rid, "depends_on": [], "kind": "file_reference",
                     "group": "evtx", "file_id": "device:" + b["serial"],
                     "time": ad.iso(ad.valid_time(b["ts"])),
                     "time_semantic": "device_connected (Partition/Diagnostic event 1006)",
                     "source": "Microsoft-Windows-Partition/Diagnostic (PC)",
                     "locator": f"event record {b.get('record', nomor)}", "artifact": "evtx",
                     "serial": b["serial"], "vendor": b.get("vendor"), "product": b.get("product"),
                     "disk_signature": b.get("disk_signature"), "serial_disk": b.get("serial_disk")})
    return rows


def l_normalisasi(ctx, lapor) -> dict:
    """Normalise every timestamp with its original meaning, from whatever sources exist."""
    mesin = ctx.butuh_mesin()
    ad = mesin.adapter
    media_inv = [d for d in ctx.hasil.get("inventaris", []) if d["peran"] != "komputer"]
    if not media_inv:
        media_inv = ctx.hasil.get("inventaris", [])
    rekaman_media, per_media = [], {}
    for d in media_inv:
        for r in json.loads(Path(d["berkas"]).read_text(encoding="utf-8")):
            if r.get("kind") == "file":
                rekaman_media.append(r)
                per_media.setdefault(d["media_id"], {})[r["export_path"]] = r
    nama = {PureWindowsPath(r["export_path"]).name.lower() for r in rekaman_media}
    nama -= set(getattr(ad, "GENERIC_NAMES", set()))

    zona_media = int(ctx.atur.get("zona_media", 0) or 0)
    zona_komputer = int(ctx.atur.get("zona_komputer", 0) or 0)
    kelompok: dict[str, list] = {}

    waktu = ctx.hasil.get("waktu_fs", [])
    for w in waktu:
        if not w["waktu_lokal"] and not w.get("fs"):
            continue
        jalur = per_media.get(w["media_id"])
        if jalur is None and len(waktu) == 1:   # body file whose prefix is not the medium's name
            jalur = {k: v for m in per_media.values() for k, v in m.items()}
        zona = zona_media if w["waktu_lokal"] else 0
        lapor(f"file times {w['media_id']} p{w['partisi']} (shifted {zona:+d} hours)")
        kelompok.setdefault("fs_usb", []).extend(ad.adapt_fat(w["berkas"], jalur or {}, zona))

    for i, p in enumerate(_sumber_artefak(ctx, "usn")):
        lapor(f"change journal {p.name}")
        _gabung(kelompok, "usnjrnl", ad.adapt_usn(str(p), nama), ("id",), i)
    for peran in ("jumplist", "lnk"):
        sumber = [p for p in _sumber_artefak(ctx, peran) if p.suffix.lower() == ".jsonl"]
        for i, p in enumerate(sumber):
            lapor(f"{peran} {p.name}")
            _gabung(kelompok, peran, ad.adapt_links(str(p), nama, peran), None, i)
    for i, p in enumerate(_sumber_artefak(ctx, "setupapi")):
        lapor(f"device install log {p.name} (shifted {zona_komputer:+d} hours)")
        _gabung(kelompok, "setupapi", ad.adapt_setupapi(str(p), zona_komputer), ("serial", "time"), i)
    for i, p in enumerate(_sumber_artefak(ctx, "evtx")):
        if p.suffix.lower() == ".jsonl":
            lapor(f"event log {p.name}")
            _gabung(kelompok, "evtx", _rekaman_evtx(ad, p), ("serial", "time"), i)

    semua = [r for rows in kelompok.values() for r in rows]
    if not semua:
        return {"ok": False, "ringkas": "no timestamp could be normalised"}
    semua = mesin.inti.validate(semua)
    akar = ctx.keluar / "normal"
    peristiwa = _tulis_json(akar / "peristiwa.json", semua)

    inventaris_perangkat = {"registry_usbstor": [], "setupapi_first_install": [
        {k: r.get(k) for k in ("serial", "vendor", "product", "local_time", "time", "locator")}
        for r in kelompok.get("setupapi", [])]}
    tanda: dict[str, dict] = {}
    for r in kelompok.get("evtx", []):
        if r.get("disk_signature"):
            tanda[r["disk_signature"]] = {"serial": r["serial"], "sumber": "event log",
                                          "serial_disk": r.get("serial_disk")}
    for p in _sumber_artefak(ctx, "registry"):
        if p.suffix.lower() == ".jsonl":
            inventaris_perangkat["registry_usbstor"] += ad.registry_devices(str(p))
            for _, b in ad.dissect_rows(str(p)):
                if b.get("disk_signature"):
                    tanda.setdefault(b["disk_signature"], {"serial": b["serial"], "sumber": "registry"})
    inventaris_perangkat["event_log_connections"] = [
        {k: r.get(k) for k in ("serial", "serial_disk", "vendor", "product", "time", "locator",
                               "disk_signature")} for r in kelompok.get("evtx", [])]
    inventaris_perangkat["disk_signatures"] = tanda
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
    tanda = perangkat.get("disk_signatures") or {}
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
        cocok = tanda.get(c.get("tanda_disk") or "")
        if not serial and cocok:
            serial = cocok["serial"]
            status = f"disk signature {c['tanda_disk']} on the image matches the {cocok['sumber']}"
            lapor(f"{c['media_id']}: serial number {serial}, {status}")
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
    media = [d["berkas"] for d in ctx.hasil.get("inventaris", []) if d["peran"] != "komputer"]
    rekaman = mesin.inti.read_records([n["peristiwa"], *(media or n["inventaris"])])
    peta = _peta_perangkat(ctx, lapor)
    laporan = mesin.korelasi.correlate(rekaman, peta)
    asal = {r["id"]: r for r in rekaman if r["kind"] == "file" and "original_path" in r}
    for r in laporan["files"]:
        if r["usb_file_id"] in asal:
            r["usb_deleted"] = asal[r["usb_file_id"]]["deleted"]
            r["usb_original_path"] = asal[r["usb_file_id"]]["original_path"]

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
