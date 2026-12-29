# Unplugged

A storage-media forensic tool that runs **locally** on the examiner's computer. Unplugged examines flash drive / disk images, extracts their contents, reads Windows traces, and correlates them to determine the **direction of file copying**, the **devices that were connected**, and the **file time history**.

Everything runs on `127.0.0.1` (this computer only). Nothing is uploaded anywhere.

> Version: **Ver 2** (rmcore 1.3.0). Supports both `.dd` **and** `.E01` images.

---

## Preview

A local web dashboard. Open a case folder, then work through four stages: Evidence, Examination, Findings, Report.

![Unplugged home](docs/screenshots/01-home.png)

![Evidence tab before a case is opened](docs/screenshots/02-evidence.png)

---

## 1. Requirements

| Component | Status | Notes |
|---|---|---|
| Python 3 | **Required** | Must be on PATH. |
| Flask >= 3.0 | **Required** | Installed automatically the first time you run the `.bat` (otherwise `pip install flask`). |
| Correlation engine | **Required for correlation** | Research code in `1_kode/src` (`usb_forensics.py`, `tahap_b_adapter.py`, `tahap_d_korelasi.py`). Found automatically as long as the Unplugged folder stays in the repository, next to `1_kode/`. |
| Sleuth Kit | Optional | `mmls`, `fls`, `tsk_recover`. For reading partitions, exporting files, and file times. |
| 7-Zip | Optional | `7z` / `7za` / `7zz`. For extracting archives. |
| Dissect | Optional | `target-query` (`pip install dissect.target`). For extracting Windows traces. |

Optional tools do not need to be on PATH. Unplugged searches for them across every drive and tells you which steps cannot run yet if a tool is missing.

---

## 2. How to run

1. Double-click **`JALANKAN UNPLUGGED.bat`**.
2. The browser opens automatically at **http://127.0.0.1:5058**.
3. To stop: close the (black) command prompt window.

From a terminal instead:

```powershell
python app_v3.py --port 5058
```

> The Unplugged folder must stay in the repository (next to `1_kode/`) so the correlation engine (`1_kode/src`) is detected automatically.

---

## 3. Supported image formats

| Format | Notes |
|---|---|
| `.dd` (raw) | Raw image; MBR/GPT partitions are read directly. |
| `.E01` (EWF) | Read through the built-in reader (`rmcore/ewf.py`); multi-segment sets (`.E02` onward) are read through their `.E01`. |

Other formats (Ex01/L01, QCOW, AFF) are recognised but not yet supported; they appear as a limitation note.

---

## 4. Examination workflow

The dashboard runs in 4 sequential stages. Each stage unlocks only after the previous one is complete.

1. **Evidence** - pick the case folder (containing the images), scan, choose an examination objective, then approve access.
2. **Examination** - run the examination steps for the chosen objective.
3. **Findings** - view the per-file conclusions and the timeline.
4. **Report** - the final result (PDF) with the findings.

---

## 5. Examination objectives

The objective decides which steps run.

| Objective | Question it answers |
|---|---|
| **Files copied from the computer to the media** (`salin`) | Which files were copied from the computer to the media, and when. The most complete objective. |
| **Devices that were connected** (`perangkat`) | Which USB devices were ever connected to the computer. |
| **File time history on the media** (`waktu`) | The file time history on the media (without correlation to the computer). |

Each file gets one of three conclusions: **copied from the computer**, **created on the medium**, or **cannot be determined** (evidence too weak; it will not guess). Ver 2 adds a **deleted** label for deleted files.

---

## 6. Examination steps and the tools they need

| Step | Tool | Purpose |
|---|---|---|
| Record evidence fingerprints | - | SHA-256 of the evidence. |
| Extract archives | 7-Zip | Open archives. |
| Read the partition table | - (TSK for E01) | Read the partition table. |
| Export files from the image | Sleuth Kit | Copy each volume's contents, deleted files included. |
| Inventory the media | Correlation engine | Inventory each medium with SHA-256. |
| Read file times | Sleuth Kit | File times per volume (FAT = local time, NTFS = UTC). |
| Extract Windows traces | Dissect | LNK, Jump List, Prefetch, registry, shellbag, event log. |
| Match file contents across media | - | Match file contents between media. |
| Normalise traces to one format | - | Normalise the traces. |
| Determine direction and time | Correlation engine | Determine the copy direction and time. |

Steps whose tool is missing are skipped and flagged in the dashboard.

---

## 7. Settings that change the result

- **Media / computer time zone** - FAT stores local time (no zone), NTFS stores UTC. Set the zones so media and computer times are comparable.
- **Serial number per medium** - binds a media image to the computer's device-connection records. It can be entered manually, taken from an acquisition-mapping JSON, or proposed automatically from the artifacts when there is exactly one medium and one serial. Without a serial, the device status becomes `device_unresolved_no_acquisition_mapping` (copy direction and content matching still run).

---

## 8. Folder contents

```
Unplugged\
  JALANKAN UNPLUGGED.bat   -> what you run
  app_v3.py                -> launcher (uses the ui_v3 interface)
  app.py                   -> Flask server
  rmcore\                  -> examination logic
    pindai.py   -> scan & read images (.dd/.E01)
    rencana.py  -> objectives, steps, tool detection
    langkah.py  -> execution of each step
    mesin.py    -> link to the correlation engine
    ewf.py      -> E01 reader (new in Ver 2)
    mentah.py   -> raw-volume reader (new in Ver 2)
    kasus.py, laporan.py, temuan.py, jejak.py, pdf.py
  ui_v3\                   -> interface (fonts & images, offline)
  kasus.json               -> list of recently opened cases
```

---

## 9. Privacy

The whole examination runs on `127.0.0.1`. There is no outbound connection and no file is uploaded. Fonts and images are bundled offline in `ui_v3\assets`.

---

## 10. Attribution and license

The correlation engine is third-party research code used without modification, test data comes from a public dataset (NIST CFReDS, not bundled) plus the author's own dataset, and the license is not yet decided. See [`NOTICE.md`](NOTICE.md) for the details, and settle those points before making this repository public.
