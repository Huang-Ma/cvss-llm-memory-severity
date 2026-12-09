# CVSS scores for 200 memory CVEs: vendor, NVD, hand scores and four LLMs

## Data

`dataset_200_cves.csv` has one row per CVE (200 rows). The CVEs were published from 2023 to 2025 and each one
has a CVSS 3.1 vector from its vendor (the CNA) and one from NVD. There are 40 CVEs per weakness group.

Columns:

- `cve`, `published`, `cna`, `cwe`, `group`: the CVE record and its weakness group
- `pilot`: yes for the 30 pilot CVEs
- `hand_code`: H01 to H20 for the 20 CVEs we scored by hand
- `vendor_vector`, `vendor_score`, `vendor_band`: the vendor's vector, base score and severity band
- `nvd_vector`, `nvd_score`, `nvd_band`: the same for NVD
- `fix_link`: the fix commit used in the description + fix prompt (88 CVEs)
- `fix_chars_cut`: yes if the commit text was cut at 6,000 characters
- `hand_rater_1` to `hand_rater_4`: our four hand scores for the 20 hand-scored CVEs
- `<model>_desc_run1` to `<model>_desc_run3`, `<model>_desc_majority`: three runs and the majority vector with the description-only prompt
- `<model>_fix_run1` to `<model>_fix_run3`, `<model>_fix_majority`: the same with the fix commit added (88 CVEs)

The models are `claude-haiku-5.5`, `gemini-3.1-flash-lite`, `gpt-oss-20b` and `qwen3-14b`, all called through OpenRouter.

## Code

Everything we ran is in `scripts/`.

- Pilot: `collect_nvd.py`, `build_dataset.py`, `split.py`, `fetch_fixes.py`, `smoke_test.py`, `score_llms.py`, `analyze.py`, `extra_stats.py`
- Final run: `final_sample.py`, `final_fixes.py`, `final_run.py`, `score_humans.py`, `final_analyze.py`, `final_examples.py`, `final_export.py`
- Tables and figure of the report: `final_tables.py`, `final_figure.py`
- `cvss31.py` is the score calculator that the other scripts import
