# Attribution and license

## 1. Correlation engine (unmodified)

Unplugged does not implement its own correlation logic. It bundles the existing research code unmodified in `src/` and imports it as-is:

- `usb_forensics.py`
- `tahap_b_adapter.py`
- `tahap_d_korelasi.py`

Unplugged does not change these files; it bundles them unmodified in `src/` and imports them as attributes (see `rmcore/mesin.py`). They come from a separate starter / research package.

**Before this repository is made public:** confirm that you are permitted to publish this code and decide its license. If that is unclear, keep the repository private or remove those files.

## 2. Test data

Unplugged was developed and tested with two datasets:

- **NIST CFReDS Data Leakage Case** - a public dataset used for the first round of testing. It is **not included** in this repository, and any derived labels or ground-truth files are based on its published answer keys. Review NIST's usage terms before publishing anything derived from it.
- **The author's own dataset** - a second, more complete dataset built by the author to exercise and strengthen the tool. Ver 2 was developed around it. As the author's own work, it is not subject to third-party terms.

## 3. AI assistance

The Unplugged interface and examination code (`rmcore/`, `ui_v3/`, `app.py`, `app_v3.py`) were written with assistance from Claude (Anthropic). All forensic analysis and results were run and verified by the author.

## 4. License

[Not yet decided. Add a LICENSE file once a decision is made.]
