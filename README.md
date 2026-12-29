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
| `2_artefak_web/` | Example forensic artifacts derived from the public **NIST CFReDS Data Leakage Case** dataset. Open this folder as a case to try the examination without downloading any large disk image. See the breakdown below. |

### Inside `2_artefak_web/`

| Item | What it holds |
|---|---|
| `dissect/` | Windows traces from the PC image: USB registry, LNK, Jump List, USN Journal, shellbags, event log, and `setupapi.dev.log`. |
| `fls/` | File-system body file (timeline) of the flash drive. |
| `mesin_json/` | Normalized records produced by the correlation engine. |
| `labels/` | Per-case labels derived from the NIST answer key. |
| `ground_truth/` | The ground-truth answer key (what actually happened). |
| `rm_settings.json` | Case settings (time zones, device serials) applied automatically when the folder is opened, so the examination runs without manual setup. |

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

The correlation engine is third-party research code, bundled unmodified in `Unplugged/src`. The sample artifacts in `2_artefak_web/` are derived from the public **NIST CFReDS Data Leakage Case**; the original NIST disk images are not included. Review NIST's usage terms before reusing anything derived from them. Development also used the author's own dataset. The license is not yet decided. See [`Unplugged/NOTICE.md`](Unplugged/NOTICE.md).
