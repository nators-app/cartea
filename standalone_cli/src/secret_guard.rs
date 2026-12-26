//! secret_guard — keeps credentials out of the knowledge map.
//!
//! Why this exists: a map is a *copy* of words taken from the source documents
//! (section headings, `backtick` terms, 「corner-bracket」 terms, JSON keys, CSV
//! headers, file names). A key that is safely kept in `.env` never reaches the map,
//! but a key that someone pasted into a note, a handover sheet or a log does: it is
//! lifted verbatim into `label` / `aliases` / `keywords`, and from there into
//! `cartea.map.json`, the Studio HTML, the report and any index built on top.
//! The map is then shared, committed or handed to an AI, and the key goes with it.
//!
//! What this module does (defender side only):
//!   1. `scrub_text`  — neutralises secret-shaped text before anything is extracted.
//!   2. `is_secret_like` — refuses a single term / header cell.
//!   3. `is_secret_path` — refuses files and folders that exist to hold credentials.
//!   4. `guard_field` — last gate on every string right before it is written.
//!
//! It never prints, logs or returns the value it removed. Pure Rust stdlib, no
//! regex crate, no network, no process spawn. This file is kept byte-identical in
//! `engine_rust/src` and `standalone_cli/src` (each crate is dependency-free).

pub const REDACTED: &str = "[REDACTED]";
pub const GUARD_VERSION: &str = "v1";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct GuardStats {
    /// Secret-shaped pieces replaced by `[REDACTED]` in text that was about to be mapped.
    pub redacted: usize,
    /// Files left out of the map because their name or folder marks them as credential stores.
    pub skipped_files: usize,
}

fn is_tok_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// (prefix, minimum tail length). The prefix must sit at the start of a token.
const PREFIXES: &[(&str, usize)] = &[
    ("sk-ant-", 20),
    ("sk-proj-", 20),
    ("sk_live_", 16),
    ("rk_live_", 16),
    ("sk_test_", 16),
    ("github_pat_", 20),
    ("ghp_", 20),
    ("gho_", 20),
    ("ghu_", 20),
    ("ghs_", 20),
    ("ghr_", 20),
    ("glpat-", 16),
    ("AIza", 30),
    ("xoxb-", 18),
    ("xoxp-", 18),
    ("xoxa-", 18),
    ("xoxs-", 18),
    ("xapp-", 18),
    ("npm_", 30),
    ("pypi-", 30),
    ("gbk_", 8),
    ("apikey_", 8),
];

fn shannon_bits_per_char(s: &str) -> f64 {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for b in bytes {
        counts[*b as usize] += 1;
    }
    let n = bytes.len() as f64;
    let mut h = 0.0f64;
    for c in counts.iter() {
        if *c > 0 {
            let p = *c as f64 / n;
            h -= p * p.log2();
        }
    }
    h
}

fn count_classes(s: &str) -> (usize, usize, usize) {
    let mut digits = 0;
    let mut upper = 0;
    let mut lower = 0;
    for c in s.chars() {
        if c.is_ascii_digit() {
            digits += 1;
        } else if c.is_ascii_uppercase() {
            upper += 1;
        } else if c.is_ascii_lowercase() {
            lower += 1;
        }
    }
    (digits, upper, lower)
}

/// A long run that mixes letters and digits with near-random spread: API keys,
/// access tokens, hex digests used as passwords. Ordinary identifiers
/// (`compile_generic_map_in_root`, `test_case_2024_final`) do not qualify because
/// each `_` / `-` separated part is checked on its own.
fn is_high_entropy_token(tok: &str) -> bool {
    for part in tok.split(|c| c == '_' || c == '-') {
        let len = part.len();
        if len < 20 {
            continue;
        }
        let (digits, upper, lower) = count_classes(part);
        if digits < 3 || upper + lower < 6 {
            continue;
        }
        let bits = shannon_bits_per_char(part);
        let is_hex = part.chars().all(|c| c.is_ascii_hexdigit());
        if is_hex {
            if len >= 32 && bits >= 3.0 {
                return true;
            }
            continue;
        }
        if bits >= 3.6 {
            return true;
        }
    }
    false
}

fn is_known_prefix_token(tok: &str) -> bool {
    for (pfx, min_tail) in PREFIXES {
        if let Some(tail) = tok.strip_prefix(pfx) {
            if tail.len() >= *min_tail {
                return true;
            }
        }
    }
    // Generic "sk-" style key: long tail that contains digits.
    if let Some(tail) = tok.strip_prefix("sk-") {
        if tail.len() >= 20 && tail.chars().any(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    // AWS access key id: exactly 20 upper-case letters / digits.
    if tok.len() == 20
        && (tok.starts_with("AKIA") || tok.starts_with("ASIA"))
        && tok.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return true;
    }
    // Hugging Face style.
    if let Some(tail) = tok.strip_prefix("hf_") {
        if tail.len() >= 24 && tail.chars().any(|c| c.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn is_secret_token(tok: &str) -> bool {
    tok.len() >= 12 && (is_known_prefix_token(tok) || is_high_entropy_token(tok))
}

/// Key names whose value is a credential. The name must end where the separator
/// begins (`token_count = 3` and `tokens: 4096` are not matches).
const ASSIGN_KEYS: &[(&str, bool)] = &[
    // (needle in ASCII lower case, is_password_class)
    ("api_key", false),
    ("api-key", false),
    ("apikey", false),
    ("access_key", false),
    ("accesskey", false),
    ("private_key", false),
    ("client_secret", false),
    ("secret", false),
    ("token", false),
    ("authorization", false),
    ("password", true),
    ("passwd", true),
    ("pwd", true),
    ("비밀번호", true),
    ("암호", true),
];

fn looks_like_placeholder(v: &str) -> bool {
    let lower = v.to_ascii_lowercase();
    if v.contains("::") || v.contains("...") {
        return true;
    }
    if v
        .chars()
        .any(|c| matches!(c, '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '$' | '%'))
    {
        return true;
    }
    if lower.chars().all(|c| c == 'x' || c == '*' || c == '.' || c == '-' || c == '_') {
        return true;
    }
    for p in ["your", "example", "sample", "dummy", "placeholder", "redacted", "none", "null", "true", "false", "string", "env."] {
        if lower.starts_with(p) {
            return true;
        }
    }
    v.contains(REDACTED)
}

fn is_identifier_like(v: &str) -> bool {
    v.chars().all(|c| c.is_ascii_alphabetic() || c == '_' || c == '.')
}

/// Byte ranges in `line` that hold a credential value named by an assignment
/// (`API_KEY=...`, `"token": "..."`, `password: ...`, `Bearer ...`).
fn assignment_value_ranges(line: &str) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    let lower = line.to_ascii_lowercase(); // same byte offsets as `line`
    let bytes = line.as_bytes();

    let try_value = |start: usize, is_pw: bool, out: &mut Vec<(usize, usize)>| {
        let mut i = start;
        while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
            i += 1;
        }
        let mut quote: Option<u8> = None;
        if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`') {
            quote = Some(bytes[i]);
            i += 1;
        }
        let v_start = i;
        while i < bytes.len() {
            let b = bytes[i];
            let stop = match quote {
                Some(q) => b == q,
                None => b == b' ' || b == b'\t' || b == b',' || b == b';' || b == b'"' || b == b'\'' || b == b'`',
            };
            if stop {
                break;
            }
            i += 1;
        }
        let v_end = i;
        if !line.is_char_boundary(v_start) || !line.is_char_boundary(v_end) {
            return;
        }
        let v = &line[v_start..v_end];
        if !v.is_ascii() || v.len() > 512 {
            return;
        }
        let min_len = if is_pw { 6 } else { 8 };
        if v.len() < min_len || looks_like_placeholder(v) {
            return;
        }
        if !is_pw {
            let has_digit = v.chars().any(|c| c.is_ascii_digit());
            if is_identifier_like(v) || !(has_digit || v.len() >= 20) {
                return;
            }
        }
        out.push((v_start, v_end));
    };

    for (needle, is_pw) in ASSIGN_KEYS {
        let mut from = 0usize;
        while let Some(pos) = lower[from..].find(needle) {
            let k_end = from + pos + needle.len();
            from = k_end;
            let mut i = k_end;
            // closing quote of a quoted key name
            while i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'' || bytes[i] == b'`') {
                i += 1;
            }
            while i < bytes.len() && (bytes[i] == b' ' || bytes[i] == b'\t') {
                i += 1;
            }
            if i >= bytes.len() || !(bytes[i] == b':' || bytes[i] == b'=') {
                continue;
            }
            i += 1;
            if i < bytes.len() && bytes[i] == b'>' {
                i += 1;
            }
            try_value(i, *is_pw, &mut out);
        }
    }

    // `Bearer <token>` / `Basic <token>` in copied HTTP headers.
    for needle in ["bearer ", "basic "] {
        let mut from = 0usize;
        while let Some(pos) = lower[from..].find(needle) {
            let v_at = from + pos + needle.len();
            from = v_at;
            let rest = &line[v_at..];
            let len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '+' | '/' | '=' | '~'))
                .count();
            if len >= 16 && rest[..len].chars().any(|c| c.is_ascii_digit()) {
                out.push((v_at, v_at + len));
            }
        }
    }

    // `scheme://user:password@host`
    let mut from = 0usize;
    while let Some(pos) = line[from..].find("://") {
        let a = from + pos + 3;
        from = a;
        let rest = &line[a..];
        let seg_len = rest
            .find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(rest.len());
        let seg = &rest[..seg_len];
        if let Some(at) = seg.rfind('@') {
            if let Some(colon) = seg[..at].find(':') {
                if at > colon + 1 {
                    out.push((a + colon + 1, a + at));
                }
            }
        }
    }

    out
}

/// Byte ranges of bare secret-shaped tokens (known prefixes, high entropy, JWT).
fn token_ranges(line: &str) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    let mut start: Option<usize> = None;
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (i, c) in line.char_indices() {
        if is_tok_char(c) {
            if start.is_none() {
                start = Some(i);
            }
        } else if let Some(s) = start.take() {
            spans.push((s, i));
        }
    }
    if let Some(s) = start {
        spans.push((s, line.len()));
    }

    let mut k = 0usize;
    while k < spans.len() {
        let (s, e) = spans[k];
        let tok = &line[s..e];
        // JWT: three dot-joined base64url parts, the first two starting with "eyJ".
        if tok.starts_with("eyJ") && tok.len() >= 12 && k + 1 < spans.len() {
            let (s2, e2) = spans[k + 1];
            if s2 == e + 1 && line.as_bytes()[e] == b'.' && line[s2..e2].starts_with("eyJ") {
                let mut end = e2;
                if k + 2 < spans.len() {
                    let (s3, e3) = spans[k + 2];
                    if s3 == e2 + 1 && line.as_bytes()[e2] == b'.' {
                        end = e3;
                        k += 1;
                    }
                }
                out.push((s, end));
                k += 2;
                continue;
            }
        }
        if is_secret_token(tok) {
            out.push((s, e));
        }
        k += 1;
    }

    // Standard base64 blobs (with '+' or '/'), e.g. pasted binary keys.
    let mut b_start: Option<usize> = None;
    let check = |s: usize, e: usize, out: &mut Vec<(usize, usize)>| {
        let blob = &line[s..e];
        if blob.len() >= 40 && (blob.contains('+') || blob.contains('/')) && !blob.contains("//") {
            let (d, u, l) = count_classes(blob);
            if d >= 4 && u >= 6 && l >= 6 && shannon_bits_per_char(blob) >= 4.2 {
                out.push((s, e));
            }
        }
    };
    for (i, c) in line.char_indices() {
        let ok = c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=';
        if ok {
            if b_start.is_none() {
                b_start = Some(i);
            }
        } else if let Some(s) = b_start.take() {
            check(s, i, &mut out);
        }
    }
    if let Some(s) = b_start {
        check(s, line.len(), &mut out);
    }
    out
}

fn scrub_line(line: &str, stats: &mut GuardStats) -> String {
    let mut ranges = assignment_value_ranges(line);
    ranges.extend(token_ranges(line));
    if ranges.is_empty() {
        return line.to_string();
    }
    ranges.sort();
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in ranges {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                if e > last.1 {
                    last.1 = e;
                }
                continue;
            }
        }
        merged.push((s, e));
    }
    let mut out = String::with_capacity(line.len());
    let mut cur = 0usize;
    for (s, e) in merged {
        if s < cur || !line.is_char_boundary(s) || !line.is_char_boundary(e) {
            continue;
        }
        out.push_str(&line[cur..s]);
        out.push_str(REDACTED);
        stats.redacted += 1;
        cur = e;
    }
    out.push_str(&line[cur..]);
    out
}

/// Neutralises secret-shaped text. The number of lines is preserved, so line
/// numbers recorded in the map still point at the right place in the source.
pub fn scrub_text(text: &str, stats: &mut GuardStats) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_pem = false;
    for piece in text.split_inclusive('\n') {
        let (line, nl) = match piece.strip_suffix('\n') {
            Some(l) => (l, "\n"),
            None => (piece, ""),
        };
        let (line, cr) = match line.strip_suffix('\r') {
            Some(l) => (l, "\r"),
            None => (line, ""),
        };
        if in_pem {
            if line.contains("-----END ") {
                in_pem = false;
            }
            out.push_str(REDACTED);
        } else if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY") {
            in_pem = !line.contains("-----END ");
            stats.redacted += 1;
            out.push_str(REDACTED);
        } else {
            out.push_str(&scrub_line(line, stats));
        }
        out.push_str(cr);
        out.push_str(nl);
    }
    out
}

/// True when a single candidate (term, alias, header cell) looks like a credential.
pub fn is_secret_like(candidate: &str) -> bool {
    let mut tmp = GuardStats::default();
    let c = candidate.trim();
    if c.is_empty() {
        return false;
    }
    if c.contains("PRIVATE KEY") {
        return true;
    }
    scrub_line(c, &mut tmp) != c
}

/// Last gate for a string that is about to be written into a map.
pub fn guard_field(value: &str, stats: &mut GuardStats) -> String {
    if value.contains('\n') {
        scrub_text(value, stats)
    } else {
        scrub_line(value, stats)
    }
}

/// Folders that exist to hold credentials.
pub fn is_secret_dir_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.as_str(),
        "_keys" | "keys" | "userapi" | "_계정정보" | "계정정보" | "secrets" | "_secrets" | "credentials" | ".ssh" | ".aws" | ".gnupg"
    )
}

/// Files that exist to hold credentials, judged by name only (the content is not opened).
/// Prose and code files (`.md`, `.rs`, ...) are not refused for merely *mentioning* a key in
/// their title — their text is scrubbed instead — unless the name itself carries a credential.
pub fn is_secret_file_name(name: &str) -> bool {
    let lower = name.to_lowercase();
    if lower.starts_with(".env") || lower == "env.txt" || lower == "id_rsa" || lower == "id_ed25519" {
        return true;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) => (s, e.to_ascii_lowercase()),
        None => (name, String::new()),
    };
    let stem_lower = stem.to_lowercase();
    let bare = stem_lower.trim_start_matches('_').trim();
    if matches!(bare, "mcp 열쇠" | "mcp_열쇠" | "mcp 문" | "바깥 접속" | "계정정보" | "userapi") {
        return true;
    }
    let is_data = matches!(ext.as_str(), "json" | "jsonl" | "txt" | "toml" | "yaml" | "yml" | "csv" | "tsv" | "ini" | "xml");
    if is_data {
        for mark in ["credential", "secret", "token", "apikey", "api_key", "api-key", "password", "passwd", "비밀번호", "계정정보"] {
            if stem_lower.contains(mark) {
                return true;
            }
        }
    }
    is_secret_like(stem)
}

/// `rel_path` uses `/` separators and is relative to the scan root.
pub fn is_secret_path(rel_path: &str) -> bool {
    let mut parts: Vec<&str> = rel_path.split(|c| c == '/' || c == '\\').filter(|s| !s.is_empty()).collect();
    let Some(file) = parts.pop() else { return false };
    parts.iter().any(|d| is_secret_dir_name(d)) || is_secret_file_name(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Fixtures are assembled at run time so that no credential-shaped literal sits in this repository.
    fn fake(prefix: &str, tail: &str) -> String {
        format!("{}{}", prefix, tail)
    }

    #[test]
    fn known_prefix_keys_are_redacted_and_line_count_is_kept() {
        let k1 = fake("sk-ant-", "api03-Zx9Qw4Er7Ty2Ui5Op8As1Df");
        let k2 = fake("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4");
        let k3 = fake("gbk_", "4f9a2c7e1b8d3f6a");
        let text = format!("# 넣는 법 {}\n본문 `{}` 그리고 「{}」\n끝 줄\n", k1, k2, k3);
        let mut st = GuardStats::default();
        let out = scrub_text(&text, &mut st);
        assert!(!out.contains(&k1) && !out.contains(&k2) && !out.contains(&k3));
        assert_eq!(out.lines().count(), text.lines().count());
        assert_eq!(st.redacted, 3);
        assert!(out.contains("끝 줄"));
    }

    #[test]
    fn assignments_bearer_url_and_pem_are_redacted() {
        let v1 = fake("Qw4Er7Ty2U", "i5Op8As1Df");
        let v2 = fake("hunter", "2hunter");
        let v3 = fake("abcDEF123456", "ghiJKL7890mn");
        let text = format!(
            "OPENAI_API_KEY={}\n\"password\": \"{}\"\nAuthorization: Bearer {}\ndb = postgres://admin:{}@db.internal/x\n비밀번호: {}\n-----BEGIN RSA {}-----\nMIIabc\n-----END RSA {}-----\n뒤\n",
            v1, v2, v3, v2, v2, "PRIVATE KEY", "PRIVATE KEY"
        );
        let mut st = GuardStats::default();
        let out = scrub_text(&text, &mut st);
        assert!(!out.contains(&v1), "env assignment");
        assert!(!out.contains(&v2), "password / url password / korean password");
        assert!(!out.contains(&v3), "bearer");
        assert!(!out.contains("MIIabc"), "pem body");
        assert!(out.contains("OPENAI_API_KEY=") && out.contains("뒤"));
        assert_eq!(out.lines().count(), text.lines().count());
    }

    #[test]
    fn jwt_hex_and_base64_blobs_are_caught() {
        let jwt = format!("{}.{}.{}", fake("eyJ", "hbGciOiJIUzI1NiJ9"), fake("eyJ", "zdWIiOiIxMjM0In0"), "sIgNaTuRe_p4rt-9xZ");
        let hex = fake("9f86d081884c7d659a2feaa0c55ad015", "a3bf4f1b2b0b822cd15d6c15b0f00a08");
        assert!(is_secret_like(&jwt));
        assert!(is_secret_like(&hex));
        let b64 = fake("Zm9vYmFyQmF6", "MTIzNDU2Nzg5MC9hYmMrZGVmR0hJSktMTU5PUFFS");
        assert!(is_secret_like(&b64));
    }

    #[test]
    fn ordinary_terms_survive() {
        for ok in [
            "compile_generic_map_in_root",
            "key_alias",
            "cartea.map.json",
            "MCP",
            "별칭 사전",
            "token_count = 3",
            "max_tokens: 4096",
            "secret: String,",
            "api_key = os.environ[\"X\"]",
            "password: <your password>",
            "v2.8.1.13",
            "2026-12-27",
            "test_case_number_2024_final_version",
            "SH-0001",
            "TERM-A1B2C3D4E5",
            "API_KEY",
            ".env",
            "암호화: 켜짐상태입니다",
            "https://example.com/docs/page",
            "task-management-system-overview",
        ] {
            assert!(!is_secret_like(ok), "false positive on: {}", ok);
        }
    }

    #[test]
    fn credential_stores_are_refused_by_name() {
        assert!(is_secret_path(".env"));
        assert!(is_secret_path("conf/.env.local"));
        assert!(is_secret_path("_Keys/anything.md"));
        assert!(is_secret_path("a/UserAPI/list.json"));
        assert!(is_secret_path("통합관제 안내/_MCP 열쇠.txt"));
        assert!(is_secret_path("x/client_secret.json"));
        assert!(is_secret_path("x/credentials.json"));
        assert!(is_secret_path("05_프로젝트 목록/_MCP 문.json"));
        assert!(!is_secret_path("0-00BB0036_MCP 열쇠 · 허가서 기록.md"));
        assert!(!is_secret_path("docs/password 정책 안내.md"));
        assert!(!is_secret_path("docs/02 열쇠 쓰는 법.md"));
        assert!(!is_secret_path("src/tokenizer.rs"));
        assert!(!is_secret_path("notes/note1.md"));
    }
}
