# Map secret guard (`secret_guard` v1)

**한 줄 요약 (KO):** 열쇠를 `.env` 에 두면 지도에 들어가지 않습니다. 하지만 누군가 열쇠를 메모 · 인수인계 글 · 기록에 붙여 넣으면, 지도는 제목과 낱말을 **그대로 베껴** 가므로 열쇠도 `cartea.map.json` 에 따라 들어갔습니다. 이 판부터 지도 제작기가 베끼기 전에 열쇠 꼴 글자를 `[REDACTED]` 로 바꾸고, 열쇠를 담으려고 만든 파일 · 폴더는 지도에 싣지 않습니다. 이미 만들어 둔 지도는 **다시 만들어야** 깨끗해집니다.

## What was wrong

A Cartea map is built from words copied out of the source files: section headings, `` `backtick` `` terms, `「corner-bracket」` terms, `**bold**` terms, JSON keys, CSV header cells and file names. They are written verbatim to `label`, `aliases` and `keywords`.

Keeping a key in `.env` is safe (dot-files and unsupported extensions are never read). A key pasted into an ordinary `.md` / `.txt` / `.json` file was not: before this change a planted key reached `cartea.map.json` through every one of the channels above (reproduced on `main`: 5 of 5 planted values present). From the map it travels on to `index.latest.html`, `CARTEA_REPORT.latest.md`, any index built from the map, and to whoever the map is shared with — a repository, a teammate, an AI.

## What changed

`engine_rust/src/secret_guard.rs` and `standalone_cli/src/secret_guard.rs` (byte-identical, stdlib only):

| Gate | When | What it does |
|---|---|---|
| `is_secret_path` | before files are numbered | Leaves credential stores out of the map by **name** (`.env*`, `_Keys/`, `UserAPI/`, `credentials.json`, `*secret*.json`, `*token*.json`, ...). Content is not opened. |
| `scrub_text` | right after a file is read | Replaces secret-shaped text with `[REDACTED]` before headings or terms are extracted. Line count is preserved, so `line_start` / `line_end` stay correct. |
| term filter | in `extract_terms_from_text` | A credential-shaped candidate, or the `[REDACTED]` marker, never becomes a term. |
| `guard_field` | right before the JSON is written | Every `label` / `aliases` / `keywords` string is checked once more. |

Recognised shapes: well-known key prefixes (Anthropic, OpenAI, GitHub, GitLab, Google, AWS, Slack, Stripe, npm, PyPI, Hugging Face, internal `gbk_` / `apikey_`), JWTs, PEM private-key blocks, `KEY=value` / `"password": "..."` / `비밀번호: ...` assignments, `Bearer` / `Basic` header values, `scheme://user:password@host`, long high-entropy tokens (including 32+ hex) and long base64 blobs.

The map reports what the guard did, without the values:

```json
"stats": {"sheets": 2, "nodes": 9, "edges": 11, "changed_sheets": 2,
          "secret_guard": "v2", "redacted_secrets": 6, "skipped_secret_files": 3}
```

A follow-up red-team pass over the first version closed the paths it had left open:

- **The `cartea` course graph** (`graph.latest.json`) now skips credential stores by name and scrubs text before reading it, like the generic map. Before, `_Keys/` and `credentials.json` were still listed there, and a key in a file name came through.
- **A key in a folder name or in the map title** no longer reaches the map, the Studio HTML or the report.
- **Maps made by earlier builds** are rebuilt when `cartea` opens them. If the source documents are no longer there, the old map is kept with its credentials masked, on disk as well.
- **Labels**: `API 키`, `열쇠`, `비번`, `secret_key`, bold labels (`**비밀번호**: ...`), Markdown table rows and the full-width colon `：`.
- **Shapes and names**: `xai-`, `gsk_`, `AQ.`; `prod.env.txt`, `service-account.json`, `keystore.json`, `비밀번호.md`, copies of `_MCP 열쇠.txt`.
- **Dataset files** (`schema.json`, `slots.json`, a compiled graph) are masked before they become nodes, and the copies `compile` keeps in `.Old/` and `_builtin_sources/` are masked too.
- **A credential folder as the source** (`--source docs/_Keys`) is refused.
- **Values beside a label without `=` or `:`** (`비밀번호 ...`, a value under a `## Token` heading, a table cell, a CSV column) are masked. Of 100 made-up 10-character values per form, all 100 stayed in the map before and 0 to 3 stay now.
- **Final gate**: the finished JSON is checked once more as a whole, so file names and ids pass the same gate as the text.

In `cartea` (engine) the same check is applied to CSV header cells, JSONL field names and backtick keywords collected into `graph.latest.json`.

## Second gate: `cartea-map-guard/2`

A second review with planted fixtures showed that values written **without** `=` or `:` (for example in a heading next to a label), on the line below their label, in tables, or in the map title could still reach the map. `engine_rust/src/map_guard.rs` closes these. It is one file, compiled into both map builders, and runs before `secret_guard`.

- Values next to a label are masked on the same line, in the section below a labelled heading, in tables and in CSV columns.
- Titles, anchors, the atlas, reports, reused maps and older generated copies pass the same gate.
- `.carteaignore` (any folder, one rule per line) leaves more files out. It can only exclude. A denied folder cannot be selected directly as the source.
- The finished map is parsed and checked again. If a secret-like value remains, nothing is written.
- Names that were left out are printed to stderr. The map records `"guard": {"module": "cartea-map-guard/2", ...}`.

**Measured limit:** with random fixtures, about 2-3 in 100 ten-character values next to a label still passed, and short values without any label are not recognised.

## Two layers

`map_guard.rs` (`cartea-map-guard/2`, shared by both map builders) runs first, `secret_guard.rs` second:

- `map_guard` decides which files are opened (deny names, `.carteaignore`) and lists what was left out, masks values beside a label and random-looking strings, does not follow a symlink at the output path, and writes nothing when a secret-like value survives its final check.
- `secret_guard` scrubs the text once more by its own key shapes and labels, and checks terms, labels and the finished JSON.

A map that passed both has `stats.secret_guard: "v2"` and a `guard` object. Lower-case word names such as `nators-security-2nd-keys` stay.

## What it does not do

- It is a heuristic. A short, low-entropy password written with no label next to it (`my pass is tiger`) is not recognised, nor is one told in a sentence (`비밀번호는 ...`). Keep credentials out of documents; the guard is the second line, not the first.
- It does not clean map files nobody opens. **Rebuild every map** made by an earlier build, and treat any key that was in one as exposed: reissue it at the provider.
- The per-file `sha256` is still computed from the original bytes (change detection needs it). Section hashes are computed from the scrubbed text.
- A file whose *name* carries a credential is left out of the map entirely.
- `cartea-find` keeps its own `cartea-sec/1` scrub at index time; only `xai-`, `AQ.`, `_keys`, `userapi` and `계정정보` were added to its lists.
- The guard never prints or logs the value it removed.

## How it is tested

- Unit tests in `secret_guard.rs` (redaction, PEM, JWT, hex, base64, name rules, and a list of ordinary terms that must survive).
- `tests/redteam_map_secrets.rs` in both crates: plants a credential-shaped string in each channel (heading, backtick, corner bracket, env assignment, JSON key, password line, credential folder, key file, file name), builds the map and asserts none is present in the returned JSON or on disk, while ordinary terms and headings remain.
- `engine_rust/tests/redteam_map_gaps.rs`: folder names, titles, the course graph, dataset files and their copies, a credential folder as the source, and maps made by earlier builds. A unit test fails when the two copies of `secret_guard.rs` drift apart.
- All fixtures are assembled at run time, so the repository contains no credential-shaped literal and `pioneer-sec-audit scan .` stays at 0 findings.
