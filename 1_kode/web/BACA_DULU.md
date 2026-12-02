# RM Forensik

Alat pemeriksaan media penyimpanan. Pemeriksa menunjuk satu direktori kasus,
alat ini membaca isinya, menyusun prosedur dari apa yang benar-benar ada di
sana, menjalankannya, lalu menerbitkan kesimpulan dan laporan.

Tidak ada dataset bawaan. Seluruh isi halaman Temuan dan Laporan berasal dari
bukti yang dimasukkan. Bila sebuah kejadian tidak punya artefak pendukung,
kejadian itu dilaporkan tidak tersedia, bukan diisi perkiraan.

## Menjalankan

```
jalankan.bat
```

atau

```
python -m pip install Flask
python app.py
```

Lalu buka <http://127.0.0.1:5057>. Server hanya mendengarkan di 127.0.0.1.
Tidak ada data yang keluar dari komputer ini.

Pilihan baris perintah:

```
python app.py --port 5057 --kasus "D:\Kasus\2026-11 Kebocoran Data" --tanpa-browser
```

## Alur pemakaian

1. **Barang bukti** — pilih direktori kasus, lalu pindai. Setiap berkas
   dikenali dari isinya: citra media (MBR dan GPT dibaca langsung, tanpa
   perkakas luar), arsip, log pemasangan perangkat, keluaran Dissect, hive
   registry, berkas pintasan, daftar lompat, body file `fls`, dan JSON hasil
   mesin korelasi. Peran tiap citra, komputer atau media, diusulkan alat dan
   ditetapkan pemeriksa.
2. **Tujuan pemeriksaan** — tujuan yang bahannya tidak memadai dikunci beserta
   alasannya.
3. **Prasyarat dan pengaturan** — perkakas yang benar-benar diperlukan
   prosedur ini saja. Zona waktu jam media, zona waktu jam komputer, dan nomor
   seri media diisi pemeriksa; ketiganya mengubah hasil, jadi tidak ditebak.
4. **Pernyataan akses** — setelah disetujui, direktori keluaran dibuat dan
   prosedur disusun. Sebelum itu alat hanya membaca.
5. **Pemeriksaan** — langkah dijalankan berurutan, berhenti pada kegagalan
   pertama. Catatan jalan tiap langkah tersimpan.
6. **Temuan** — kronologi kejadian dan kesimpulan per berkas.
7. **Laporan** — ringkasan lengkap, dapat diunduh sebagai PDF.

## Aturan yang dipegang alat ini

- Barang bukti hanya dibuka untuk dibaca. Tidak ada berkas sumber yang diubah,
  dipindah, atau dihapus.
- Satu-satunya tempat tulis adalah subdirektori keluaran di dalam direktori
  kasus, bawaannya `_rm_out`.
- Setiap langkah dicatat pada jejak berantai `_rm_out/jejak.jsonl`. Tiap entri
  memuat hash entri sebelumnya, jadi satu baris yang diubah akan memutus rantai
  dan terlihat pada pemeriksaan ulang.
- Kesimpulan selalu menyertakan batasnya. Yang tidak dapat ditegakkan
  dilaporkan tidak diketahui.

## Prasyarat

| Keperluan | Dipakai untuk | Wajib |
| --- | --- | --- |
| Python 3.9+ dan Flask | menjalankan antarmuka | ya |
| Mesin korelasi | mendaftar isi media, menyeragamkan jejak, menyimpulkan | untuk langkah penyimpulan |
| Sleuth Kit (`mmls`, `fls`, `tsk_recover`) | mengekspor berkas dan menyusun waktu dari citra | bila ada citra |
| 7-Zip | membuka arsip | bila ada arsip |
| Dissect (`target-query`) | mengurai jejak Windows dari dalam citra | bila jejak belum diekspor |

Yang belum terpasang tidak menghentikan alat: langkah yang memerlukannya
ditandai belum bisa dijalankan, dan sisanya tetap berjalan.

### Mesin korelasi

Mesin korelasi adalah kode penelitian yang sudah ada: `usb_forensics.py`,
`tahap_b_adapter.py`, dan `tahap_d_korelasi.py`. Alat ini tidak menyalin
maupun mengubahnya. Foldernya dicari otomatis di sekitar folder alat, antara
lain pada `usb-forensics-starter/usb-forensics-starter` dan `src`. Bila tidak
ketemu, isikan jalurnya pada halaman Barang bukti, atau atur variabel
lingkungan `RM_MESIN`.

## Isi folder

```
app.py            server lokal dan API
rmcore/pindai.py  pengenalan isi direktori kasus dari isi berkas
rmcore/rencana.py tujuan x bukti -> langkah yang berlaku, yang gugur, dan batasnya
rmcore/langkah.py pelaksanaan tiap langkah
rmcore/mesin.py   penghubung ke mesin korelasi
rmcore/temuan.py  penyajian kesimpulan dan kronologi
rmcore/laporan.py susunan laporan
rmcore/pdf.py     penulis PDF tanpa pustaka luar
rmcore/jejak.py   jejak berantai SHA-256
ui/index.html     antarmuka
ui/landing.html   halaman pengantar
kasus.json        daftar kasus yang pernah dibuka
```

Keluaran pemeriksaan tidak disimpan di folder ini, melainkan di direktori
keluaran milik tiap kasus.
