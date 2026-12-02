"""A minimal PDF writer, with no external library.

Only what the report needs: Helvetica text, hairlines, page numbers. Written
here so that the PDF download keeps working on a machine where extra packages
cannot be installed.
"""
from __future__ import annotations

from datetime import datetime

LEBAR, TINGGI = 595.28, 841.89          # A4 in points
TEPI_X, TEPI_ATAS, TEPI_BAWAH = 56, 64, 56

# Helvetica character widths (per 1000 units), enough to wrap lines.
_SEMPIT = set(" iIjlt.,:;'|!()[]{}/\\")
_LEBAR_H = set("mMwWABCDGHKNOQRUVXYZ@%&")


def lebar_teks(teks: str, ukuran: float, tebal: bool = False) -> float:
    total = 0.0
    for c in teks:
        if c in _SEMPIT:
            total += 280
        elif c in _LEBAR_H:
            total += 740
        elif c.isupper():
            total += 650
        elif c.isdigit():
            total += 556
        else:
            total += 520
    if tebal:
        total *= 1.06
    return total * ukuran / 1000.0


def bungkus(teks: str, ukuran: float, lebar: float, tebal: bool = False) -> list[str]:
    keluar, baris = [], ""
    for kata in str(teks).split():
        calon = (baris + " " + kata).strip()
        if lebar_teks(calon, ukuran, tebal) <= lebar or not baris:
            baris = calon
        else:
            keluar.append(baris)
            baris = kata
    if baris:
        keluar.append(baris)
    return keluar or [""]


def _lepas(s: str) -> str:
    return (str(s).replace("\\", r"\\").replace("(", r"\(").replace(")", r"\)"))


def _latin(s: str) -> str:
    return str(s).encode("latin-1", "replace").decode("latin-1")


class Dokumen:
    def __init__(self, judul: str, subjudul: str = ""):
        self.judul, self.subjudul = judul, subjudul
        self.halaman: list[list[str]] = []
        self._isi: list[str] = []
        self.y = TINGGI - TEPI_ATAS
        self._halaman_baru(pertama=True)

    # ------------------------------------------------------------ pages
    def _halaman_baru(self, pertama: bool = False) -> None:
        if not pertama:
            self.halaman.append(self._isi)
            self._isi = []
        self.y = TINGGI - TEPI_ATAS
        if pertama:
            return
        self._gambar(self.judul, 9, abu=True)
        self.y -= 6
        self.garis()
        self.y -= 16

    def _ruang(self, butuh: float) -> None:
        if self.y - butuh < TEPI_BAWAH:
            self._halaman_baru()

    def _gambar(self, teks: str, ukuran: float, tebal: bool = False,
                x: float = TEPI_X, abu: bool = False, warna=None) -> None:
        w = warna or ((0.45, 0.45, 0.47) if abu else (0.09, 0.09, 0.11))
        self._isi.append(
            f"BT /{'F2' if tebal else 'F1'} {ukuran} Tf "
            f"{w[0]:.3f} {w[1]:.3f} {w[2]:.3f} rg "
            f"1 0 0 1 {x:.2f} {self.y:.2f} Tm ({_lepas(_latin(teks))}) Tj ET")

    # -------------------------------------------------------------- elements
    def judul_besar(self, teks: str) -> None:
        self._ruang(46)
        self.y -= 10
        self._gambar(teks, 21, tebal=True)
        self.y -= 16
        if self.subjudul:
            self._gambar(self.subjudul, 10, abu=True)
            self.y -= 14

    def bagian(self, teks: str) -> None:
        self._ruang(42)
        self.y -= 20
        self._gambar(teks.upper(), 8.5, tebal=True, abu=True)
        self.y -= 7
        self.garis()
        self.y -= 9

    def garis(self, tebal: float = 0.6) -> None:
        self._isi.append(f"{tebal} w 0.82 0.82 0.84 RG {TEPI_X} {self.y:.2f} m "
                         f"{LEBAR - TEPI_X} {self.y:.2f} l S")

    def baris(self, kiri: str, kanan: str = "", ukuran: float = 9.5,
              lebar_kiri: float = 150) -> None:
        potongan = bungkus(kanan, ukuran, LEBAR - TEPI_X * 2 - lebar_kiri - 10)
        self._ruang(len(potongan) * (ukuran + 3) + 6)
        self._gambar(kiri, ukuran, abu=True)
        for i, p in enumerate(potongan):
            if i:
                self.y -= ukuran + 3
            self._gambar(p, ukuran, x=TEPI_X + lebar_kiri)
        self.y -= ukuran + 6

    def paragraf(self, teks: str, ukuran: float = 9.5, abu: bool = False) -> None:
        for p in bungkus(teks, ukuran, LEBAR - TEPI_X * 2):
            self._ruang(ukuran + 4)
            self._gambar(p, ukuran, abu=abu)
            self.y -= ukuran + 4
        self.y -= 2

    def butir(self, teks: str, tanda: str = "-", ukuran: float = 9.5, indent: float = 12) -> None:
        potongan = bungkus(teks, ukuran, LEBAR - TEPI_X * 2 - indent - 10)
        self._ruang(len(potongan) * (ukuran + 3) + 4)
        self._gambar(tanda, ukuran, x=TEPI_X + indent - 10, abu=True)
        for i, p in enumerate(potongan):
            if i:
                self.y -= ukuran + 3
            self._gambar(p, ukuran, x=TEPI_X + indent)
        self.y -= ukuran + 4

    def kejadian(self, jam: str, judul: str, uraian: str, ada: bool = True) -> None:
        ukuran = 9.5
        potongan = bungkus(uraian, 8.8, LEBAR - TEPI_X * 2 - 78)
        self._ruang((len(potongan) + 1) * (ukuran + 3) + 8)
        self._gambar(jam or "--", 9, x=TEPI_X, abu=True)
        self._gambar(judul, ukuran, tebal=ada, x=TEPI_X + 62, abu=not ada)
        self.y -= ukuran + 2
        for p in potongan:
            self._gambar(p, 8.8, x=TEPI_X + 62, abu=True)
            self.y -= 11
        self.y -= 3

    # ------------------------------------------------------------ output
    def byte(self) -> bytes:
        self.halaman.append(self._isi)
        n = len(self.halaman)
        objek: list[bytes] = []

        def tambah(isi: bytes) -> int:
            objek.append(isi)
            return len(objek)

        id_font1 = tambah(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
                          b"/Encoding /WinAnsiEncoding >>")
        id_font2 = tambah(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
                          b"/Encoding /WinAnsiEncoding >>")
        id_halaman = len(objek) + 1 + 2 * n + 1      # an estimate, corrected below

        id_isi, id_laman = [], []
        for i, isi in enumerate(self.halaman, 1):
            teks = "\n".join(isi) + "\n"
            teks += (f"BT /F1 8 Tf 0.55 0.55 0.57 rg 1 0 0 1 "
                     f"{LEBAR - TEPI_X - 40:.2f} {TEPI_BAWAH - 22:.2f} Tm "
                     f"(Page {i} of {n}) Tj ET")
            data = teks.encode("latin-1", "replace")
            id_isi.append(tambah(b"<< /Length %d >>\nstream\n" % len(data) + data + b"\nendstream"))
        for i in range(n):
            id_laman.append(tambah(
                b"<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.2f %.2f] "
                b"/Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>"
                % (id_halaman, LEBAR, TINGGI, id_font1, id_font2, id_isi[i])))
        id_halaman_asli = tambah(
            b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % x for x in id_laman)
            + b"] /Count %d >>" % n)
        # fix the parent reference when the estimate was off
        if id_halaman_asli != id_halaman:
            for i, x in enumerate(id_laman):
                objek[x - 1] = objek[x - 1].replace(b"/Parent %d 0 R" % id_halaman,
                                                    b"/Parent %d 0 R" % id_halaman_asli)
        info = tambah(b"<< /Title (" + _lepas(_latin(self.judul)).encode("latin-1", "replace")
                      + b") /Producer (RM Forensik) /CreationDate (D:"
                      + datetime.now().strftime("%Y%m%d%H%M%S").encode() + b") >>")
        akar = tambah(b"<< /Type /Catalog /Pages %d 0 R >>" % id_halaman_asli)

        keluar = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        posisi = []
        for i, isi in enumerate(objek, 1):
            posisi.append(len(keluar))
            keluar += b"%d 0 obj\n" % i + isi + b"\nendobj\n"
        awal_xref = len(keluar)
        keluar += b"xref\n0 %d\n" % (len(objek) + 1)
        keluar += b"0000000000 65535 f \n"
        for p in posisi:
            keluar += b"%010d 00000 n \n" % p
        keluar += (b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n"
                   % (len(objek) + 1, akar, info, awal_xref))
        return bytes(keluar)
