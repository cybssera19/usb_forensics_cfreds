# RM Forensic

A tool for examining storage media. The examiner points at one case directory,
the tool reads what is in it, derives a procedure from what is actually there,
carries it out, then issues conclusions and a report.

There is no built-in dataset. Everything on the Findings and Report pages comes
from the evidence that was supplied. When an event has no supporting artefact it
is reported as unavailable rather than filled in with a guess.

## Running it

```
jalankan.bat
```

or

```
python -m pip install Flask
python app.py
```

Then open <http://127.0.0.1:5057>. The server listens on 127.0.0.1 only.
No data leaves this computer.

Command line options:

```
python app.py --port 5057 --kasus "D:\Cases\2026-11 Data Leak" --tanpa-browser
```

## Trying it with the sample traces

The repository ships extracted traces from the NIST CFReDS Data Leakage case in
`2_artefak_web/`. Pick that folder on the Evidence page, choose *Files copied from
the computer to the media*, and run the procedure. The folder carries an
`rm_settings.json` that presets both time zone offsets to -4 (the case machines
ran on US Eastern time); without it every direction comes out as unknown.

No media image is involved, so Sleuth Kit and Dissect are not needed: each step
reads the files already present (Dissect JSON Lines, the `fls` body file, the
engine's inventory JSON, and the acquisition mapping in `device_map.json`).

## How a case runs

1. **Evidence** — pick the case directory, then scan. Every file is recognised
   by its contents: media images (MBR and GPT are read directly, with no
   external tool), archives, device install logs, Dissect output, registry
   hives, shortcut files, jump lists, `fls` body files, and JSON produced by the
   correlation engine. The role of each image, computer or medium, is proposed
   by the tool and set by the examiner.
2. **Objective** — an objective whose evidence is not sufficient is locked, with
   the reason shown.
3. **Prerequisites and settings** — only the tools this particular procedure
   needs. The time zone of the medium, the time zone of the computer, and the
   serial number of the medium are filled in by the examiner; all three change
   the result, so none of them is guessed.
4. **Access statement** — once approved, the output directory is created and the
   procedure is derived. Until then the tool only reads.
5. **Examination** — steps run in order and stop at the first failure. The run
   log of each step is kept.
6. **Findings** — the event timeline and a conclusion per file.
7. **Report** — the full summary, downloadable as PDF.

## Rules this tool keeps

- Exhibits are opened read only. No source file is changed, moved, or deleted.
- The only place written to is the output subdirectory inside the case
  directory, `_rm_out` by default.
- Every step is recorded in the chained trail `_rm_out/jejak.jsonl`. Each entry
  carries the hash of the one before it, so a single altered line breaks the
  chain and shows up when the trail is re-checked.
- A conclusion always comes with its limits. What cannot be established is
  reported as unknown.

## Prerequisites

| What | Used for | Required |
| --- | --- | --- |
| Python 3.9+ and Flask | running the interface | yes |
| Correlation engine | inventorying media, normalising traces, drawing conclusions | for the concluding steps |
| Sleuth Kit (`mmls`, `fls`, `tsk_recover`) | exporting files and reading file times from an image | when there is an image |
| 7-Zip | extracting archives | when there is an archive |
| Dissect (`target-query`) | extracting Windows traces from inside an image | when traces are not already exported |

Anything missing does not stop the tool: the steps that need it are marked as
not runnable, and the rest still run.

### Correlation engine

The correlation engine is the existing research code: `usb_forensics.py`,
`tahap_b_adapter.py`, and `tahap_d_korelasi.py`. This tool neither copies nor
changes it. The folder is located automatically around the tool's own folder,
including `usb-forensics-starter/usb-forensics-starter` and `src`. If it is not
found, enter the path on the Evidence page, or set the `RM_MESIN` environment
variable.

## What is in this folder

```
app.py            local server and API
rmcore/pindai.py  recognises the case directory's contents from file contents
rmcore/rencana.py objective x evidence -> steps that apply, steps dropped, limits
rmcore/langkah.py carries out each step
rmcore/mesin.py   link to the correlation engine
rmcore/temuan.py  presents conclusions and the timeline
rmcore/laporan.py report structure
rmcore/pdf.py     PDF writer with no external library
rmcore/jejak.py   chained SHA-256 examination trail
ui/index.html     the interface
ui/landing.html   the introduction page
kasus.json        list of cases opened before
```

Examination output is not kept in this folder. It goes to each case's own output
directory.
