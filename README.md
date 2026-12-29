# Unplugged

Unplugged is a storage-media forensic dashboard that runs locally on the examiner's computer. It examines flash-drive and disk images (`.dd` and `.E01`), extracts their contents, reads Windows traces, and correlates them to answer three questions:

- the direction of file copying (from the computer to the media, or created on the media),
- which devices were connected to the computer, and
- the file time history on the media.

Everything runs on `127.0.0.1` (this computer only). Nothing is uploaded anywhere.

## What is in this repository

| Folder | What it is |
|---|---|
| `Unplugged/` | The application: a self-contained local web dashboard (Flask). It bundles its own correlation engine in `Unplugged/src`, so it runs with no extra setup. Full guide: [`Unplugged/README.md`](Unplugged/README.md). |
| `2_artefak_web/` | Example forensic artifacts and ground-truth labels (extracted Windows traces, file listings, normalized records, labels). Open this folder as a case to try the examination without downloading any large disk image. |

## Quick start

1. Open the `Unplugged/` folder.
2. Double-click `JALANKAN UNPLUGGED.bat` on Windows, or run `python app_v3.py --port 5058`.
3. The dashboard opens at `http://127.0.0.1:5058`.

To try it right away, open `2_artefak_web/` as the case directory in the Evidence stage.

See [`Unplugged/README.md`](Unplugged/README.md) for the supported image formats, the full examination workflow, and the settings that change the result.

## Supported image formats

| Format | Notes |
|---|---|
| `.dd` (raw) | Raw image; MBR/GPT partitions are read directly. |
| `.E01` (EWF) | Read through the built-in reader; multi-segment sets (`.E02` onward) are read through their `.E01`. |

## Attribution and license

The correlation engine is third-party research code, bundled unmodified in `Unplugged/src`. Test data comes from the public NIST CFReDS Data Leakage Case (not included here) and the author's own dataset. The license is not yet decided. See [`Unplugged/NOTICE.md`](Unplugged/NOTICE.md).
