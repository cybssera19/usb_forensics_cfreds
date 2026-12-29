"""Read-only access to E01 (EWF) images, without external libraries."""
from __future__ import annotations

import struct
import zlib
from collections import OrderedDict
from pathlib import Path

TANDA = b"EVF\x09\x0d\x0a\xff\x00"


def nomor_segmen(kepala: bytes) -> int | None:
    if len(kepala) < 13 or kepala[:8] != TANDA:
        return None
    return struct.unpack_from("<H", kepala, 9)[0]


def _segmen(path: Path) -> list[Path]:
    dasar, akhiran = path.with_suffix(""), path.suffix
    if len(akhiran) != 4 or not akhiran[2:].isdigit():
        return [path]
    huruf, hasil = akhiran[1], [path]
    nama = [f"{i:02d}" for i in range(2, 100)]
    abjad = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    nama += [a + b for a in abjad for b in abjad]
    for n in nama:
        calon = Path(str(dasar) + "." + huruf + (n.lower() if huruf.islower() else n))
        if not calon.is_file():
            break
        hasil.append(calon)
    return hasil


class CitraEwf:
    def __init__(self, path: str | Path):
        self.berkas = [p.open("rb") for p in _segmen(Path(path))]
        self.sektor = 512
        self.per_potong = 0
        self.ukuran = 0
        self._potong: list[tuple[int, int, int, bool]] = []
        self._simpan: OrderedDict[int, bytes] = OrderedDict()
        for i, f in enumerate(self.berkas):
            self._baca_segmen(i, f)
        if not self.per_potong or not self._potong:
            raise ValueError("the E01 image holds no readable data")

    def tutup(self) -> None:
        for f in self.berkas:
            f.close()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.tutup()

    def _baca_segmen(self, nomor: int, f) -> None:
        posisi, akhir_data, lihat = 13, 0, set()
        while posisi not in lihat:
            lihat.add(posisi)
            f.seek(posisi)
            kepala = f.read(76)
            if len(kepala) < 76:
                return
            jenis = kepala[:16].rstrip(b"\x00").decode("ascii", "replace")
            lanjut, ukuran = struct.unpack_from("<QQ", kepala, 16)
            if jenis in ("volume", "disk") and not self.per_potong:
                isi = f.read(24)
                _, per, bps, jumlah = struct.unpack_from("<IIIQ", isi, 4)
                self.sektor, self.per_potong = bps, per * bps
                self.ukuran = jumlah * bps
            elif jenis == "sectors":
                akhir_data = posisi + ukuran if ukuran else lanjut
            elif jenis == "table":
                info = f.read(24)
                n, = struct.unpack_from("<I", info, 0)
                dasar, = struct.unpack_from("<Q", info, 8)
                nilai = struct.unpack(f"<{n}I", f.read(4 * n))
                awal = [dasar + (v & 0x7FFFFFFF) for v in nilai]
                batas = akhir_data if awal and akhir_data > awal[-1] else posisi
                for i, v in enumerate(nilai):
                    habis = awal[i + 1] if i + 1 < n else batas
                    self._potong.append((nomor, awal[i], habis - awal[i], bool(v >> 31)))
            if jenis in ("done", "next") or lanjut <= posisi:
                return
            posisi = lanjut

    def _ambil(self, i: int) -> bytes:
        if i in self._simpan:
            self._simpan.move_to_end(i)
            return self._simpan[i]
        nomor, awal, panjang, padat = self._potong[i]
        f = self.berkas[nomor]
        f.seek(awal)
        mentah = f.read(panjang)
        data = zlib.decompress(mentah) if padat else mentah[:self.per_potong]
        self._simpan[i] = data
        if len(self._simpan) > 64:
            self._simpan.popitem(last=False)
        return data

    def baca(self, panjang: int, posisi: int = 0) -> bytes:
        panjang = max(0, min(panjang, self.ukuran - posisi))
        hasil = bytearray()
        while len(hasil) < panjang:
            i, geser = divmod(posisi + len(hasil), self.per_potong)
            if i >= len(self._potong):
                break
            bagian = self._ambil(i)[geser:geser + panjang - len(hasil)]
            if not bagian:
                break
            hasil += bagian
        return bytes(hasil)

    def tulis_mentah(self, tujuan: Path, lapor=None) -> Path:
        kosong = bytes(self.per_potong)
        with tujuan.open("wb") as f:
            for i in range(len(self._potong)):
                data = self._ambil(i)
                if data == kosong[:len(data)]:
                    f.seek(len(data), 1)
                else:
                    f.write(data)
                if lapor and i % 20000 == 0:
                    lapor(f"  {i * 100 // len(self._potong)}%", i / len(self._potong))
            f.truncate(self.ukuran)
        return tujuan
