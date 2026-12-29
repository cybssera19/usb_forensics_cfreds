"""Readers for raw Windows traces, so that no extra Python package is needed.

The output uses the same field names as Dissect, which lets the correlation
engine's adapter read both without knowing where a record came from.
"""
from __future__ import annotations

import base64
import json
import re
import struct
from datetime import datetime, timedelta, timezone
from pathlib import Path

AWAL_FILETIME = datetime(1601, 1, 1, tzinfo=timezone.utc)
KEPALA_LNK = b"\x4c\x00\x00\x00\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"


def waktu_filetime(nilai: int) -> str | None:
    if nilai <= 0:
        return None
    try:
        return (AWAL_FILETIME + timedelta(microseconds=nilai // 10)).isoformat()
    except OverflowError:
        return None


def tulis_jsonl(path: Path, baris) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with path.open("w", encoding="utf-8") as f:
        for b in baris:
            f.write(json.dumps(b, ensure_ascii=False) + "\n")
            n += 1
    return n


# ------------------------------------------------------------------ shortcut
def _teks_nol(data: bytes, posisi: int, lebar: bool = False) -> str:
    if posisi <= 0 or posisi >= len(data):
        return ""
    if lebar:
        akhir = posisi
        while akhir + 1 < len(data) and data[akhir:akhir + 2] != b"\x00\x00":
            akhir += 2
        return data[posisi:akhir].decode("utf-16-le", "replace")
    akhir = data.find(b"\x00", posisi)
    return data[posisi:akhir if akhir >= 0 else len(data)].decode("cp1252", "replace")


def baca_lnk(data: bytes) -> dict | None:
    if len(data) < 76 or data[:20] != KEPALA_LNK:
        return None
    bendera, = struct.unpack_from("<I", data, 20)
    dibuat, diakses, diubah = struct.unpack_from("<QQQ", data, 28)
    hasil = {"local_base_path": None, "common_path_suffix": None, "lnk_net_name": None,
             "target_ctime": waktu_filetime(dibuat), "target_atime": waktu_filetime(diakses),
             "target_mtime": waktu_filetime(diubah), "volume_serial": None}
    p = 76
    try:
        if bendera & 1:
            p += 2 + struct.unpack_from("<H", data, p)[0]
        if bendera & 2:
            besar, kepala, jenis, vol, lokal, jaring, akhiran = struct.unpack_from("<7I", data, p)
            info = data[p:p + besar]
            if jenis & 1:
                hasil["local_base_path"] = _teks_nol(info, lokal)
                if kepala >= 0x24:
                    lokal_u, = struct.unpack_from("<I", info, 28)
                    hasil["local_base_path"] = _teks_nol(info, lokal_u, True) or hasil["local_base_path"]
                if vol and vol + 12 <= len(info):
                    hasil["volume_serial"] = f"{struct.unpack_from('<I', info, vol + 8)[0]:08X}"
            hasil["common_path_suffix"] = _teks_nol(info, akhiran)
            if kepala >= 0x24:
                akhiran_u, = struct.unpack_from("<I", info, 32)
                hasil["common_path_suffix"] = _teks_nol(info, akhiran_u, True) or hasil["common_path_suffix"]
            if jenis & 2 and jaring and jaring + 20 <= len(info):
                hasil["lnk_net_name"] = _teks_nol(info, jaring + struct.unpack_from("<I", info, jaring + 8)[0])
    except struct.error:
        pass
    if hasil["local_base_path"] and hasil["common_path_suffix"]:
        hasil["local_base_path"] = (hasil["local_base_path"].rstrip("\\") + "\\"
                                    + hasil["common_path_suffix"])
    return hasil


# ----------------------------------------------------------------- jump list
def _aliran_ole(data: bytes) -> dict[str, bytes]:
    if data[:8] != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return {}
    besar = 1 << struct.unpack_from("<H", data, 30)[0]
    kecil = 1 << struct.unpack_from("<H", data, 32)[0]
    n_fat, awal_dir = struct.unpack_from("<II", data, 44)
    batas_mini, awal_mini, n_mini, awal_difat, n_difat = struct.unpack_from("<IIIII", data, 56)

    def sektor(i: int) -> bytes:
        return data[(i + 1) * besar:(i + 2) * besar]

    daftar = list(struct.unpack_from("<109I", data, 76))
    lanjut = awal_difat
    for _ in range(n_difat):
        if lanjut >= 0xFFFFFFFC:
            break
        isi = struct.unpack(f"<{besar // 4}I", sektor(lanjut))
        daftar += isi[:-1]
        lanjut = isi[-1]
    fat: list[int] = []
    for i in [x for x in daftar if x < 0xFFFFFFFC][:n_fat]:
        isi = sektor(i)
        fat += struct.unpack(f"<{len(isi) // 4}I", isi)

    def rantai(awal: int, tabel: list[int]) -> list[int]:
        urut, lihat = [], set()
        while awal < len(tabel) and awal not in lihat:
            lihat.add(awal)
            urut.append(awal)
            awal = tabel[awal]
        return urut

    direktori = b"".join(sektor(i) for i in rantai(awal_dir, fat))
    mini: list[int] = []
    for i in rantai(awal_mini, fat) if n_mini else []:
        isi = sektor(i)
        mini += struct.unpack(f"<{len(isi) // 4}I", isi)
    wadah, hasil = b"", {}
    for p in range(0, len(direktori) - 127, 128):
        e = direktori[p:p + 128]
        panjang, jenis = struct.unpack_from("<H", e, 64)[0], e[66]
        awal, = struct.unpack_from("<I", e, 116)
        ukuran, = struct.unpack_from("<I", e, 120)
        if jenis == 5:
            wadah = b"".join(sektor(i) for i in rantai(awal, fat))
        elif jenis == 2 and panjang >= 2:
            nama = e[:panjang - 2].decode("utf-16-le", "replace")
            if ukuran < batas_mini:
                isi = b"".join(wadah[i * kecil:(i + 1) * kecil] for i in rantai(awal, mini))
            else:
                isi = b"".join(sektor(i) for i in rantai(awal, fat))
            hasil[nama] = isi[:ukuran]
    return hasil


def baca_jumplist(data: bytes) -> list[dict]:
    hasil = []
    aliran = _aliran_ole(data)
    if aliran:
        for nama, isi in aliran.items():
            baris = baca_lnk(isi) if nama != "DestList" else None
            if baris:
                hasil.append(baris)
        return hasil
    p = data.find(KEPALA_LNK)
    while p >= 0:
        berikut = data.find(KEPALA_LNK, p + 20)
        baris = baca_lnk(data[p:berikut if berikut >= 0 else len(data)])
        if baris:
            hasil.append(baris)
        p = berikut
    return hasil


# ------------------------------------------------------------ change journal
ALASAN = [(0x80000000, "CLOSE"), (0x00000001, "DATA_OVERWRITE"), (0x00000002, "DATA_EXTEND"),
          (0x00000004, "DATA_TRUNCATION"), (0x00000010, "NAMED_DATA_OVERWRITE"),
          (0x00000020, "NAMED_DATA_EXTEND"), (0x00000040, "NAMED_DATA_TRUNCATION"),
          (0x00000100, "FILE_CREATE"), (0x00000200, "FILE_DELETE"), (0x00000400, "EA_CHANGE"),
          (0x00000800, "SECURITY_CHANGE"), (0x00001000, "RENAME_OLD_NAME"),
          (0x00002000, "RENAME_NEW_NAME"), (0x00004000, "INDEXABLE_CHANGE"),
          (0x00008000, "BASIC_INFO_CHANGE"), (0x00010000, "HARD_LINK_CHANGE"),
          (0x00020000, "COMPRESSION_CHANGE"), (0x00040000, "ENCRYPTION_CHANGE"),
          (0x00080000, "OBJECT_ID_CHANGE"), (0x00100000, "REPARSE_POINT_CHANGE"),
          (0x00200000, "STREAM_CHANGE"), (0x00400000, "TRANSACTED_CHANGE"),
          (0x00800000, "INTEGRITY_CHANGE"), (0x01000000, "DESIRED_STORAGE_CLASS_CHANGE")]
HALAMAN = 4096


def baca_usn(aliran, induk: dict[int, str] | None = None):
    """Yield the records of a $UsnJrnl:$J stream, version 2 and 3."""
    induk = induk or {}
    nol = bytes(HALAMAN)
    sisa = b""
    while True:
        potong = aliran.read(4 << 20)
        if not potong:
            break
        sisa += potong
        utuh = len(sisa) - len(sisa) % HALAMAN
        for h in range(0, utuh, HALAMAN):
            hal = sisa[h:h + HALAMAN]
            if hal == nol:
                continue
            yield from _usn_halaman(hal, induk)
        sisa = sisa[utuh:]
    if sisa:
        yield from _usn_halaman(sisa, induk)


def _usn_halaman(hal: bytes, induk: dict[int, str]):
    p = 0
    while p + 60 <= len(hal):
        panjang, versi = struct.unpack_from("<IH", hal, p)
        if panjang == 0:
            p += 8
            continue
        if panjang < 60 or panjang % 8 or p + panjang > len(hal) or versi not in (2, 3):
            p += 8
            continue
        if versi == 2:
            nomor, atas, usn, cap, alasan = struct.unpack_from("<QQqqI", hal, p + 8)
            p_nama = p + 56
        else:
            nomor, atas = struct.unpack_from("<Q", hal, p + 8)[0], struct.unpack_from("<Q", hal, p + 24)[0]
            usn, cap, alasan = struct.unpack_from("<qqI", hal, p + 40)
            p_nama = p + 72
        l_nama, o_nama = struct.unpack_from("<HH", hal, p_nama)
        ts = waktu_filetime(cap)
        nama = hal[p + o_nama:p + o_nama + l_nama].decode("utf-16-le", "replace")
        if ts and nama:
            folder = induk.get(atas & 0xFFFFFFFFFFFF)
            yield {"ts": ts, "usn": usn,
                   "segment_id": f"{nomor & 0xFFFFFFFFFFFF}#{nomor >> 48}",
                   "path": (folder + "\\" if folder is not None else "") + nama,
                   "reason": "|".join(n for b, n in ALASAN if alasan & b)}
        p += panjang


# ----------------------------------------------------------------- event log
class _Biner:
    """The part of Windows binary XML needed to read names and values."""

    def __init__(self, blok: bytes):
        self.b = blok
        self.templat: dict[int, tuple] = {}

    def _nama(self, p: int) -> tuple[str, int]:
        n, = struct.unpack_from("<H", self.b, p + 6)
        return self.b[p + 8:p + 8 + 2 * n].decode("utf-16-le", "replace"), 8 + 2 * n + 2

    def _nama_di(self, p: int) -> tuple[str, int]:
        letak, = struct.unpack_from("<I", self.b, p)
        teks, panjang = self._nama(letak)
        return teks, p + 4 + (panjang if letak == p + 4 else 0)

    def urai(self, p: int, akhir: int, isi: list | None) -> tuple[list, int]:
        tumpuk: list[dict] = [{"nama": "", "atr": {}, "anak": []}]
        while p < akhir:
            jenis = self.b[p]
            dasar = jenis & 0x0F if jenis != 0x0F else 0x0F
            if dasar == 0:
                p += 1
                break
            if dasar == 0x0F:
                p += 4
            elif dasar == 0x01:
                nama, q = self._nama_di(p + 7)
                p = q + (4 if jenis & 0x40 else 0)
                simpul = {"nama": nama, "atr": {}, "anak": []}
                tumpuk[-1]["anak"].append(simpul)
                tumpuk.append(simpul)
                while p < akhir and self.b[p] & 0x0F == 0x06:
                    kunci, p = self._nama_di(p + 1)
                    nilai, p = self._nilai(p, isi)
                    simpul["atr"][kunci] = nilai
            elif dasar == 0x02:
                p += 1
            elif dasar in (0x03, 0x04):
                p += 1
                if len(tumpuk) > 1:
                    tumpuk.pop()
            elif dasar in (0x05, 0x0D, 0x0E):
                nilai, p = self._nilai(p, isi)
                tumpuk[-1]["anak"].append(nilai)
            elif dasar == 0x0C:
                anak, p = self._contoh(p)
                tumpuk[-1]["anak"] += anak
            elif dasar == 0x07:
                n, = struct.unpack_from("<H", self.b, p + 1)
                p += 3 + 2 * n
            elif dasar == 0x08:
                p += 3
            elif dasar == 0x09:
                _, p = self._nama_di(p + 1)
            else:
                break
        return tumpuk[0]["anak"], p

    def _nilai(self, p: int, isi: list | None):
        jenis = self.b[p] & 0x0F
        if jenis == 0x05:
            n, = struct.unpack_from("<H", self.b, p + 2)
            return self.b[p + 4:p + 4 + 2 * n].decode("utf-16-le", "replace"), p + 4 + 2 * n
        if jenis in (0x0D, 0x0E):
            i, = struct.unpack_from("<H", self.b, p + 1)
            return (isi[i] if isi and i < len(isi) else None), p + 4
        return None, p

    def _contoh(self, p: int) -> tuple[list, int]:
        letak, = struct.unpack_from("<I", self.b, p + 6)
        q = p + 10
        besar, = struct.unpack_from("<I", self.b, letak + 20)
        if letak == q:
            q += 24 + besar
        n, = struct.unpack_from("<I", self.b, q)
        q += 4
        uraian = [struct.unpack_from("<HBB", self.b, q + 4 * i) for i in range(n)]
        q += 4 * n
        nilai = []
        for panjang, tipe, _ in uraian:
            nilai.append(self._tipe(q, panjang, tipe))
            q += panjang
        anak, _ = self.urai(letak + 24, letak + 24 + besar, nilai)
        return anak, q

    def _tipe(self, p: int, n: int, tipe: int):
        d = self.b[p:p + n]
        if n == 0:
            return None
        if tipe == 0x01:
            return d.decode("utf-16-le", "replace").rstrip("\x00")
        if tipe == 0x02:
            return d.decode("cp1252", "replace").rstrip("\x00")
        if tipe in (0x03, 0x05, 0x07, 0x09):
            return int.from_bytes(d, "little", signed=True)
        if tipe in (0x04, 0x06, 0x08, 0x0A, 0x0D, 0x14, 0x15):
            return int.from_bytes(d, "little")
        if tipe == 0x0E:
            return d
        if tipe == 0x11:
            return waktu_filetime(int.from_bytes(d, "little"))
        if tipe == 0x21:
            return {"nama": "", "atr": {}, "anak": self.urai(p, p + n, None)[0]}
        return d.hex()


def _jelajah(simpul):
    for s in simpul:
        if isinstance(s, dict):
            yield s
            yield from _jelajah(s["anak"])


def baca_evtx(data: bytes):
    """Yield {id, waktu, penyedia, nomor, data} for every readable event."""
    if data[:8] != b"ElfFile\x00":
        return
    for awal in range(4096, len(data), 65536):
        blok = data[awal:awal + 65536]
        if blok[:8] != b"ElfChnk\x00":
            continue
        akhir = min(struct.unpack_from("<I", blok, 48)[0], len(blok))
        p, biner = 512, _Biner(blok)
        while p + 28 <= akhir and blok[p:p + 4] == b"**\x00\x00":
            besar, nomor, cap = struct.unpack_from("<IQQ", blok, p + 4)
            if besar < 28:
                break
            try:
                pohon, _ = biner.urai(p + 24, p + besar - 4, None)
            except (struct.error, IndexError, RecursionError):
                pohon = []
            acara = {"nomor": nomor, "waktu": waktu_filetime(cap), "id": None, "penyedia": None,
                     "data": {}}
            for s in _jelajah(pohon):
                if s["nama"] == "EventID" and s["anak"]:
                    acara["id"] = int(s["anak"][0])
                elif s["nama"] == "Provider":
                    acara["penyedia"] = s["atr"].get("Name")
                elif s["nama"] == "Data" and s["atr"].get("Name"):
                    acara["data"][s["atr"]["Name"]] = s["anak"][0] if s["anak"] else None
            if acara["id"] is not None:
                yield acara
            p += besar


def _tanda_tabel(tabel) -> str | None:
    """Disk signature of an MBR medium, from a Windows partition table record."""
    if isinstance(tabel, str):
        try:
            tabel = base64.b64decode(tabel)
        except ValueError:
            return None
    if not isinstance(tabel, (bytes, bytearray)) or len(tabel) < 12 or tabel[:4] != bytes(4):
        return None
    tanda = bytes(tabel[8:12]).hex()
    return tanda if tanda != "00000000" else None


def koneksi_usb(data: bytes) -> list[dict]:
    """Every USB storage arrival in the Partition/Diagnostic log (event 1006)."""
    hasil = []
    for a in baca_evtx(data):
        d = a["data"]
        induk = str(d.get("ParentId") or "")
        if a["id"] != 1006 or not induk.upper().startswith("USB\\") or not d.get("Capacity"):
            continue
        hasil.append({"ts": a["waktu"], "event_id": 1006, "record": a["nomor"],
                      "serial": induk.split("\\")[-1].split("&")[0],
                      "serial_disk": "".join(c for c in str(d.get("SerialNumber") or "") if c.isprintable()).strip(),
                      "vendor": str(d.get("Manufacturer") or "").strip() or None,
                      "product": str(d.get("Model") or "").strip() or None,
                      "capacity": d.get("Capacity"),
                      "disk_signature": _tanda_tabel(d.get("PartitionTable"))})
    return hasil


# ----------------------------------------------------------- registry export
def teks_reg(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return data.decode("utf-8-sig", "replace")


def perangkat_reg(data: bytes) -> list[dict]:
    """USBSTOR devices from a text export made with reg.exe."""
    teks = re.sub(r"\\\r?\n\s*", "", teks_reg(data))
    hasil: dict[str, dict] = {}
    kini = None
    for baris in teks.splitlines():
        m = re.match(r"\[.*\\Enum\\USBSTOR\\([^\\\]]+)\\([^\\\]]+)(\\.*)?\]", baris, re.I)
        if m:
            bagian = dict(x.split("_", 1) for x in m[1].split("&") if "_" in x)
            serial = m[2].split("&")[0]
            kini = hasil.setdefault(serial, {
                "serial": serial, "vendor": bagian.get("Ven") or None,
                "product": bagian.get("Prod") or None, "disk_signature": None})
        elif baris.startswith("["):
            kini = None
        elif kini and baris.startswith('"PartitionTableCache"=hex:'):
            isi = bytes(int(x, 16) for x in baris.split(":", 1)[1].split(",") if x.strip())
            kini["disk_signature"] = _tanda_tabel(isi)
    return list(hasil.values())
