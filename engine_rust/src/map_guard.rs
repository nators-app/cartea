//! cartea-map-guard/2: 지도를 **쓰기 전에** 열쇠 · 계정 · 개인정보를 걸러내는 관문.
//!
//! 찾기(`cartea-find`)는 답을 내보낼 때 가리지만, 지도 파일은 디스크에 남는다.
//! 그래서 지도 짓기는 같은 규칙(`find_cli/src/security.rs`)을 색인 전에 한 번 더 건다.
//!
//! 1. 이름: `.env*` · 열쇠 · 계정 폴더와 `.carteaignore` 에 적힌 이름은 열지 않는다.
//! 2. 내용: 알려진 열쇠 꼴, `이름 = 값`, 이름표 곁의 값, 접두어 없는 무작위 글자까지 가린 뒤 낱말을 뽑는다.
//! 3. 마감: 지도에 들어갈 글을 다시 훑어 하나라도 남으면 쓰지 않는다(fail-closed).
//!
//! 한계: 이름표도 없고 무작위로 보이지도 않는 짧은 비밀번호는 글만 보고 알 수 없다.
//! 그런 문서는 `.carteaignore` 로 빼야 한다.

use crate::json_min::{json_escape, parse_json, JsonVal};
use crate::security::{
    check_virtual_name, normalize_name, scrub_before_index, strip_redaction_placeholders,
    SecPolicy, SecStats,
};
use crate::sha256_min::sha256_str;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const MAP_GUARD_ID: &str = "cartea-map-guard/2";
pub const IGNORE_FILE: &str = ".carteaignore";
const MASK: &str = "[REDACTED:secret]";
const MAX_IGNORE_BYTES: u64 = 1_048_576;
const MAX_SKIPPED_NAMES: usize = 50;

/// 비밀번호 갈래: 바로 뒤에 오는 값은 짧거나 숫자뿐이어도 가린다.
const STRONG: [&str; 7] = ["패스워드", "비밀번호", "비번", "암호", "password", "passwd", "passphrase"];
/// 열쇠 갈래: 같은 줄 · 같은 절의 값 꼴을 가린다.
const WEAK: [&str; 23] = [
    "토큰", "비밀키", "접속키", "액세스키", "개인키", "보안키", "열쇠", "시크릿", "인증키", "인증 키", "secret", "token", "credential", "apikey", "api_key",
    "api-key", "accesskey", "access_key", "servicekey", "service_key", "sessionid", "session_id",
    "hooks.slack.com",
];
const FILE_EXTS: [&str; 24] = [
    ".md", ".txt", ".json", ".jsonl", ".html", ".htm", ".csv", ".tsv", ".toml", ".yaml", ".yml",
    ".rs", ".py", ".js", ".ts", ".xml", ".bat", ".ps1", ".sh", ".exe", ".db", ".xlsx", ".png", ".zip",
];

struct IgnoreRule {
    base: PathBuf,
    pat: String,
    anchored: bool,
}

pub struct MapGuard {
    pol: SecPolicy,
    scan_root: PathBuf,
    rules: Vec<IgnoreRule>,
    seen_dirs: BTreeSet<PathBuf>,
    broken: Option<String>,
    pub skipped: usize,
    pub skipped_names: Vec<String>,
    pub redacted: usize,
}

impl MapGuard {
    /// 글만 가릴 때 쓴다(제목 · 이미 지은 지도).
    pub fn plain() -> Self {
        MapGuard {
            pol: SecPolicy::from_env_and_file(false, None).unwrap_or_default(),
            scan_root: PathBuf::new(),
            rules: Vec::new(),
            seen_dirs: BTreeSet::new(),
            broken: None,
            skipped: 0,
            skipped_names: Vec::new(),
            redacted: 0,
        }
    }

    /// 훑을 폴더와 그 위 폴더의 `.carteaignore` 를 모두 읽는다. 읽지 못하면 짓기를 멈춘다.
    /// 훑을 폴더 자체가 막힌 이름이면 `SOURCE_DENIED`: 하위 폴더를 바로 가리켜 규칙을 비켜 갈 수 없다.
    pub fn for_scan(scan_root: &Path) -> Result<Self, String> {
        let mut g = Self::plain();
        g.scan_root = fs::canonicalize(scan_root).map_err(|_| "ROOT_NOT_FOUND".to_string())?;
        let dirs: Vec<PathBuf> = g.scan_root.ancestors().map(|p| p.to_path_buf()).collect();
        for d in dirs {
            g.load_rules(&d)?;
        }
        let own = g.scan_root.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        let root = g.scan_root.clone();
        if check_virtual_name(&own, &g.pol).is_err() || g.ignored(&root) {
            return Err("SOURCE_DENIED: this folder is on the deny list".to_string());
        }
        Ok(g)
    }

    /// `allowed` 아래 `scan` 까지의 폴더 이름을 모두 본다.
    pub fn for_scan_under(allowed: &Path, scan: &Path) -> Result<Self, String> {
        let g = Self::for_scan(scan)?;
        if let Some(rel) = fs::canonicalize(allowed)
            .ok()
            .and_then(|a| g.scan_root.strip_prefix(a).ok().map(|r| r.to_string_lossy().to_string()))
        {
            if check_virtual_name(&rel, &g.pol).is_err() {
                return Err("SOURCE_DENIED: this folder is on the deny list".to_string());
            }
        }
        Ok(g)
    }

    fn load_rules(&mut self, dir: &Path) -> Result<(), String> {
        if !self.seen_dirs.insert(dir.to_path_buf()) {
            return Ok(());
        }
        let p = dir.join(IGNORE_FILE);
        if fs::symlink_metadata(&p).is_err() {
            return Ok(());
        }
        let bad = |why: &str| format!("CARTEAIGNORE_INVALID: {}", why);
        if fs::metadata(&p).map_or(true, |m| !m.is_file() || m.len() > MAX_IGNORE_BYTES) {
            return Err(bad("unreadable or larger than 1 MiB"));
        }
        let text = fs::read(&p)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| bad("not valid UTF-8"))?;
        let mut other_section = false;
        for (i, raw) in text.trim_start_matches('\u{feff}').lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                other_section = match line.to_lowercase().as_str() {
                    "[deny]" => false,
                    "[inject]" => true,
                    _ => return Err(bad(&format!("unknown section at line {}", i + 1))),
                };
                continue;
            }
            if other_section {
                continue;
            }
            let (pat, anchored) = parse_rule(line)
                .ok_or_else(|| bad(&format!("unsupported rule at line {}", i + 1)))?;
            self.rules.push(IgnoreRule { base: dir.to_path_buf(), pat, anchored });
        }
        Ok(())
    }

    fn ignored(&self, abs: &Path) -> bool {
        self.rules.iter().any(|r| {
            abs.strip_prefix(&r.base).map_or(false, |rel| {
                let rel = normalize_name(&rel.to_string_lossy()).replace('\\', "/");
                !rel.is_empty() && rule_hits(&r.pat, r.anchored, &rel)
            })
        })
    }

    /// 훑을 폴더 기준 상대경로가 지도에 들어가도 되는가. 이름 자체에 열쇠·개인정보가 있어도 뺀다.
    pub fn allow(&mut self, rel: &str) -> bool {
        let abs = self.scan_root.join(rel);
        let mut dirs: Vec<PathBuf> = abs
            .ancestors()
            .skip(1)
            .take_while(|d| d.starts_with(&self.scan_root))
            .map(|d| d.to_path_buf())
            .collect();
        dirs.reverse();
        for d in dirs {
            if let Err(e) = self.load_rules(&d) {
                self.broken.get_or_insert(e);
            }
        }
        let ok = self.broken.is_none()
            && check_virtual_name(rel, &self.pol).is_ok()
            && !self.ignored(&abs)
            && self.is_clean(rel);
        if !ok {
            self.note_skipped(rel);
        }
        ok
    }

    pub fn note_skipped(&mut self, rel: &str) {
        self.skipped += 1;
        if self.skipped_names.len() < MAX_SKIPPED_NAMES {
            let name = self.scrub(rel, false).0;
            self.skipped_names.push(name);
        }
    }

    /// 무엇이 빠졌는지 말없이 넘어가지 않는다(표준 오류에만 적는다).
    pub fn report_skipped(&self) {
        if self.skipped > 0 {
            eprintln!("[cartea-map-guard] left out {} file(s)/folder(s):", self.skipped);
            for n in &self.skipped_names {
                eprintln!("  - {}", n);
            }
        }
    }

    /// 줄 수를 바꾸지 않고 가린다.
    pub fn clean(&mut self, raw: &str) -> String {
        let (out, hard, soft) = self.scrub(raw, false);
        self.redacted += hard + soft;
        out
    }

    /// 파일 내용. UTF-8 이 아니면 한글 이름표를 읽을 수 없으므로 모든 줄을 의심한다.
    pub fn clean_bytes(&mut self, raw: &[u8]) -> String {
        let unknown = std::str::from_utf8(raw).is_err();
        let (out, hard, soft) = self.scrub(&String::from_utf8_lossy(raw), unknown);
        self.redacted += hard + soft;
        out
    }

    /// (가린 글, 열쇠·개인정보 수, 경로 속 계정 이름 수). 가린 자리 곁에서 새로 드러나는 것까지 되풀이해 본다.
    fn scrub(&self, raw: &str, suspicious: bool) -> (String, usize, usize) {
        let mut cur = raw.to_string();
        let (mut hard, mut soft) = (0, 0);
        for _ in 0..6 {
            let mut st = SecStats::default();
            let first = scrub_before_index(&cur, &self.pol, &mut st);
            let (seen, d) = self.mask_encoded(&first);
            let (labelled, a) = mask_labelled(&seen, suspicious);
            let (out, b) = mask_opaque(&labelled);
            let h = st.redacted_secret + st.redacted_pii + a + b + d;
            let s = st.redacted_path + st.redacted_user;
            cur = out;
            hard += h;
            soft += s;
            if h + s == 0 {
                break;
            }
        }
        (cur, hard, soft)
    }

    /// `&#45;` · `%2D` · 전각 글자로 적힌 열쇠: 풀어 보아 걸리면 그 줄을 통째로 가린다.
    fn mask_encoded(&self, text: &str) -> (String, usize) {
        let mut hits = 0;
        let lines: Vec<String> = text
            .split('\n')
            .map(|line| match decode_line(line) {
                Some(plain) => {
                    let count = |s: &str| {
                        let mut st = SecStats::default();
                        let t = scrub_before_index(s, &self.pol, &mut st);
                        st.redacted_secret
                            + st.redacted_pii
                            + mask_labelled(&t, false).1
                            + mask_opaque(&t).1
                    };
                    if count(&plain) > count(line) {
                        hits += 1;
                        MASK.to_string()
                    } else {
                        line.to_string()
                    }
                }
                None => line.to_string(),
            })
            .collect();
        (lines.join("\n"), hits)
    }

    /// 낱말을 뽑을 글: 가린 표식이 낱말이 되지 않게 비운다.
    pub fn terms_view(clean: &str) -> String {
        strip_redaction_placeholders(clean)
    }

    pub fn is_clean(&self, s: &str) -> bool {
        self.scrub(s, false).1 == 0
    }

    /// 이 규칙과 지금의 `.carteaignore` 로 지은 지도만 다시 쓸 수 있다.
    pub fn can_reuse(&self, json: &str) -> bool {
        let Ok(v) = parse_json(json) else { return false };
        let same = v.get("guard").map_or(false, |g| {
            g.get_str("module") == MAP_GUARD_ID
                && g.get_str("ignore_sha256") == ignore_fingerprint(&self.scan_root)
        });
        same && self.first_dirty(&v, "").is_none()
    }

    pub fn guard_json(&self) -> String {
        format!(
            "{{\"module\":\"{}\",\"ignore_sha256\":\"{}\",\"skipped_files\":{},\"redacted\":{}}}",
            MAP_GUARD_ID,
            ignore_fingerprint(&self.scan_root),
            self.skipped,
            self.redacted
        )
    }

    /// `sha256` 같은 지문 칸은 우리가 만든 값이라 건너뛴다. 값은 말하지 않고 자리만 돌려준다.
    fn first_dirty(&self, v: &JsonVal, at: &str) -> Option<String> {
        match v {
            JsonVal::Str(s) => (!self.is_clean(s)).then(|| at.to_string()),
            JsonVal::Arr(a) => a
                .iter()
                .enumerate()
                .find_map(|(i, x)| self.first_dirty(x, &format!("{}[{}]", at, i))),
            JsonVal::Obj(m) => m.iter().find_map(|(k, x)| {
                if !self.is_clean(k) {
                    return Some(format!("{}.<name>", at));
                }
                if k.ends_with("sha256") {
                    return None;
                }
                self.first_dirty(x, &format!("{}.{}", at, k))
            }),
            _ => None,
        }
    }

    pub fn audit(&self, json: &str) -> Result<(), String> {
        if let Some(e) = &self.broken {
            return Err(e.clone());
        }
        let v = parse_json(json).map_err(|_| "MAP_SECRET_AUDIT_FAILED: output is not valid JSON".to_string())?;
        match self.first_dirty(&v, "") {
            None => Ok(()),
            Some(at) => Err(format!(
                "MAP_SECRET_AUDIT_FAILED: a secret-like value survived redaction at '{}'; nothing written",
                at.trim_start_matches('.')
            )),
        }
    }

    /// 쓰기 직전: 남은 것이 있으면 글 값만 한 번 더 가리고, 그래도 남으면 쓰지 않는다.
    pub fn finalize(&self, json: String) -> Result<String, String> {
        if self.audit(&json).is_ok() {
            return Ok(json);
        }
        let again = self.clean_json(&json);
        self.audit(&again)?;
        Ok(again)
    }

    /// JSON 의 이름표와 글 값만 가린다. 숫자 · 참거짓 · 짜임은 건드리지 않는다.
    /// JSON 으로 읽히지 않는 글이면 보통 글처럼 가린다.
    pub fn clean_json(&self, raw: &str) -> String {
        let raw = raw.trim_start_matches('\u{feff}');
        if parse_json(raw).is_err() {
            return self.scrub(raw, false).0;
        }
        let c: Vec<char> = raw.chars().collect();
        let mut out = String::with_capacity(raw.len());
        let mut key = String::new();
        let mut after_colon = false;
        let mut i = 0;
        while i < c.len() {
            if c[i] == '"' {
                let mut e = i + 1;
                while e < c.len() && c[e] != '"' {
                    e += if c[e] == '\\' { 2 } else { 1 };
                }
                let lit: String = c[i..(e + 1).min(c.len())].iter().collect();
                i = e + 1;
                let val = match parse_json(&lit) {
                    Ok(JsonVal::Str(s)) => s,
                    _ => String::new(),
                };
                let mut n = i;
                while n < c.len() && c[n].is_whitespace() {
                    n += 1;
                }
                let is_key = !after_colon && c.get(n) == Some(&':');
                if after_colon && key.ends_with("sha256") {
                    out.push_str(&lit);
                } else {
                    let mut t = self.scrub(&val, false).0;
                    if after_colon && t == val && label_level(&key) > 0 {
                        let pair = format!("{}: {}", key, val);
                        if self.scrub(&pair, false).1 > self.scrub(&key, false).1 {
                            t = MASK.to_string();
                        }
                    }
                    if t == val {
                        out.push_str(&lit);
                    } else {
                        out.push_str(&format!("\"{}\"", json_escape(&t)));
                    }
                }
                if is_key {
                    key = val;
                }
                after_colon = false;
                continue;
            }
            if after_colon && c[i].is_ascii_digit() && label_level(&key) == 2 {
                let mut e = i;
                while e < c.len() && c[e].is_ascii_digit() {
                    e += 1;
                }
                out.push('0');
                i = e;
                after_colon = false;
                continue;
            }
            match c[i] {
                ':' => after_colon = true,
                ',' | '{' | '[' | ']' | '}' => after_colon = false,
                _ => {}
            }
            out.push(c[i]);
            i += 1;
        }
        out
    }
}

/// 출력 자리에 바로가기(심볼릭 링크)가 있으면 따라가지 않고 링크만 걷어 낸 뒤 쓴다.
pub fn write_out<P: AsRef<Path>, C: AsRef<[u8]>>(path: P, body: C) -> std::io::Result<()> {
    let path = path.as_ref();
    if fs::symlink_metadata(path).map_or(false, |m| m.file_type().is_symlink()) {
        fs::remove_file(path)?;
    }
    fs::write(path, body)
}

/// 훑을 폴더 안팎의 `.carteaignore` 가 바뀌었는지 보는 지문.
fn ignore_fingerprint(scan_root: &Path) -> String {
    fn walk(dir: &Path, base: &Path, depth: usize, out: &mut Vec<String>) {
        note(dir, base, out);
        if depth >= 16 {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            if e.file_type().map_or(false, |t| t.is_dir()) {
                walk(&e.path(), base, depth + 1, out);
            }
        }
    }
    fn note(dir: &Path, base: &Path, out: &mut Vec<String>) {
        if let Ok(b) = fs::read(dir.join(IGNORE_FILE)) {
            let rel = dir.strip_prefix(base).map(|r| r.to_string_lossy().to_string());
            out.push(format!("{}\n{}", rel.unwrap_or_else(|_| "..".into()), String::from_utf8_lossy(&b)));
        }
    }
    let mut found = Vec::new();
    walk(scan_root, scan_root, 0, &mut found);
    for up in scan_root.ancestors().skip(1) {
        note(up, scan_root, &mut found);
    }
    found.sort();
    sha256_str(&found.join("\u{1}"))
}

/// (꼴, 뿌리에 붙은 규칙인가). `!` 로 되살리는 규칙은 받지 않는다(빼기만 한다).
fn parse_rule(line: &str) -> Option<(String, bool)> {
    let body = line.split(" #").next().unwrap_or("").trim();
    let body = body.trim_matches(|c| c == '"' || c == '\'').trim();
    if body.starts_with('!') {
        return None;
    }
    let mut p = normalize_name(body).replace('\\', "/");
    while let Some(r) = p.strip_prefix("./").or_else(|| p.strip_prefix("**/")) {
        p = r.to_string();
    }
    let anchored = p.starts_with('/');
    p = p.trim_start_matches('/').to_string();
    loop {
        let t = p.strip_suffix("/**").or_else(|| p.strip_suffix("/*")).or_else(|| p.strip_suffix('/'));
        match t {
            Some(t) => p = t.to_string(),
            None => break,
        }
    }
    (!p.is_empty()).then_some((p, anchored))
}

fn rule_hits(pat: &str, anchored: bool, rel: &str) -> bool {
    let wild = pat.contains('*') || pat.contains('?');
    if !wild && !anchored {
        // 이름의 일부만 맞아도 뺀다(넓게 빼는 쪽).
        return rel.contains(pat);
    }
    let parts: Vec<&str> = rel.split('/').collect();
    let want: Vec<&str> = pat.split('/').collect();
    let starts = if anchored { 0..=0 } else { 0..=parts.len() };
    starts.into_iter().any(|s| seg_match(&want, parts.get(s..).unwrap_or(&[])))
}

/// `want` 가 `have` 의 앞부분과 맞으면(그 폴더 아래 전부) 참. `**` 는 폴더 몇 개든 된다.
fn seg_match(want: &[&str], have: &[&str]) -> bool {
    match (want.first(), have.first()) {
        (None, _) => true,
        (Some(&"**"), _) => (0..=have.len()).any(|k| seg_match(&want[1..], &have[k..])),
        (Some(_), None) => false,
        (Some(w), Some(h)) => {
            let (w, h): (Vec<char>, Vec<char>) = (w.chars().collect(), h.chars().collect());
            glob(&w, &h) && seg_match(&want[1..], &have[1..])
        }
    }
}

fn glob(p: &[char], s: &[char]) -> bool {
    let (mut i, mut j, mut star, mut mark) = (0, 0, None, 0);
    while j < s.len() {
        if i < p.len() && p[i] == '*' {
            star = Some(i);
            mark = j;
            i += 1;
        } else if i < p.len() && (p[i] == '?' || p[i] == s[j]) {
            i += 1;
            j += 1;
        } else if let Some(k) = star {
            i = k + 1;
            mark += 1;
            j = mark;
        } else {
            return false;
        }
    }
    p[i..].iter().all(|c| *c == '*')
}

/// 풀 것이 있을 때만 푼 글을 돌려준다.
fn decode_line(line: &str) -> Option<String> {
    let wide = |ch: char| ('\u{ff01}'..='\u{ff5e}').contains(&ch);
    if !line.contains("&#") && !line.contains('%') && !line.chars().any(wide) {
        return None;
    }
    let c: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    while i < c.len() {
        if wide(c[i]) {
            out.extend(char::from_u32(c[i] as u32 - 0xfee0));
            i += 1;
            continue;
        }
        if c[i] == '%' && i + 2 < c.len() + 0 {
            let hex: String = c[i + 1..i + 3].iter().collect();
            if let Some(ch) = u8::from_str_radix(&hex, 16).ok().filter(|b| b.is_ascii_graphic()) {
                out.push(ch as char);
                i += 3;
                continue;
            }
        }
        if c[i] == '&' && c.get(i + 1) == Some(&'#') {
            let end = (i + 2..(i + 10).min(c.len())).find(|&k| c[k] == ';');
            if let Some(e) = end {
                let body: String = c[i + 2..e].iter().collect();
                let n = match body.strip_prefix(|x| x == 'x' || x == 'X') {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => body.parse().ok(),
                };
                if let Some(ch) = n.and_then(char::from_u32) {
                    out.push(ch);
                    i = e + 1;
                    continue;
                }
            }
        }
        out.push(c[i]);
        i += 1;
    }
    (out != line).then_some(out)
}

/// 대소문자가 두세 글자마다 바뀌는가. `CompeCanvas` 같은 이름은 아니다.
fn jagged(t: &[char]) -> bool {
    let humps = 1 + t
        .windows(2)
        .filter(|w| w[0].is_ascii_lowercase() && w[1].is_ascii_uppercase())
        .count();
    let flips = t
        .windows(2)
        .filter(|w| {
            w[0].is_ascii_alphabetic()
                && w[1].is_ascii_alphabetic()
                && w[0].is_ascii_uppercase() != w[1].is_ascii_uppercase()
        })
        .count();
    t.len() >= 8 && ((humps >= 3 && humps * 4 > t.len()) || (flips >= 4 && flips * 5 >= t.len() * 2))
}

fn is_tok(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-'
}

/// 접두어가 없는 열쇠(16진수 · UUID · 무작위 글자)로 보이는가.
fn looks_opaque(t: &[char]) -> bool {
    let digits = t.iter().filter(|c| c.is_ascii_digit()).count();
    let letters = t.iter().filter(|c| c.is_ascii_alphabetic()).count();
    if digits < 3 || letters < 3 {
        // 숫자가 거의 없어도 대소문자가 들쭉날쭉하면 무작위 글자다.
        return t.len() >= 20 && jagged(t);
    }
    let is_uuid = t.len() == 36
        && t.iter().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) { *c == '-' } else { c.is_ascii_hexdigit() }
        });
    let longest = t
        .split(|c| !c.is_ascii_alphanumeric())
        .filter(|p| p.iter().filter(|c| c.is_ascii_digit()).count() >= 3)
        .map(|p| p.len())
        .max()
        .unwrap_or(0);
    let turns = t
        .windows(2)
        .filter(|w| {
            (w[0].is_ascii_digit() && w[1].is_ascii_alphabetic())
                || (w[0].is_ascii_alphabetic() && w[1].is_ascii_digit())
        })
        .count();
    is_uuid
        || (longest >= 20 && turns >= 3)
        || (t.len() >= 24 && turns >= 5)
        || (t.len() >= 20 && jagged(t))
}

fn mask_opaque(s: &str) -> (String, usize) {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let (mut i, mut hits) = (0, 0);
    while i < c.len() {
        if !is_tok(c[i]) {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let mut e = i;
        while e < c.len() && is_tok(c[e]) {
            e += 1;
        }
        // base64 열쇠는 `/` 와 `+` 로 토막 나므로 이어서도 본다.
        let mut w = e;
        while w < c.len() && (is_tok(c[w]) || matches!(c[w], '/' | '+')) {
            w += 1;
        }
        if w > e && w - i >= 32 && jagged(&c[i..w]) {
            e = w;
        }
        if looks_opaque(&c[i..e]) || e - i >= 32 && e == w && jagged(&c[i..e]) {
            out.push_str(MASK);
            hits += 1;
        } else {
            out.extend(&c[i..e]);
        }
        i = e;
    }
    (out, hits)
}

/// 0 이름표 없음 · 1 열쇠 갈래 · 2 비밀번호 갈래
fn label_level(line: &str) -> u8 {
    let low = line.to_lowercase();
    let c: Vec<char> = low.chars().collect();
    let word = |w: &str| {
        let w: Vec<char> = w.chars().collect();
        c.windows(w.len()).enumerate().any(|(i, x)| {
            x == w.as_slice()
                && (i == 0 || !c[i - 1].is_ascii_alphanumeric())
                && c.get(i + w.len()).map_or(true, |n| !n.is_ascii_alphanumeric())
        })
    };
    if STRONG.iter().any(|w| low.contains(w)) || word("pw") || word("pwd") {
        return 2;
    }
    // 「키」는 키위 · 키친과 헷갈리지 않게 앞뒤를 본다.
    let ki = || {
        c.iter().enumerate().any(|(i, x)| {
            *x == '키'
                && (i == 0 || !('가'..='힣').contains(&c[i - 1]))
                && c.get(i + 1).map_or(true, |n| {
                    !('가'..='힣').contains(n) || matches!(n, '는' | '를' | '가' | '값' | '로' | '와')
                })
        })
    };
    u8::from(WEAK.iter().any(|w| low.contains(w)) || word("key") || word("api") || ki())
}

fn is_piece(c: char) -> bool {
    c.is_ascii_graphic()
        && !matches!(c, '"' | '\'' | '`' | ',' | ';' | ':' | '=' | '&' | '|' | '(' | ')' | '[' | ']' | '{' | '}' | '<' | '>' | '*')
}

/// 이름표 곁에 있을 때 값으로 볼 만한 덩어리: 숫자와 글자가 여러 번 섞이거나, 대소문자가 들쭉날쭉하다.
fn risky(piece: &[char]) -> bool {
    let low: String = piece.iter().collect::<String>().to_lowercase();
    let keep = FILE_EXTS
        .iter()
        .find(|e| low.ends_with(*e))
        .map_or(piece.len(), |e| piece.len() - e.len());
    piece[..keep].split(|c| !c.is_ascii_alphanumeric()).any(|p| {
        let mixed = p.iter().any(|c| c.is_ascii_digit()) && p.iter().any(|c| c.is_ascii_alphabetic());
        let turns = p
            .windows(2)
            .filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit())
            .count();
        (mixed && p.len() >= 6 && (turns >= 2 || p.len() >= 9)) || jagged(p)
    })
}

/// 이름표가 있는 줄과, 그 이름표가 이끄는 다음 줄(절 · 표 · CSV)의 값을 가린다.
fn mask_labelled(text: &str, suspicious: bool) -> (String, usize) {
    let mut hits = 0;
    // (남은 줄 수, 표 안인가)
    let mut section = false;
    let mut table = false;
    let mut below = 0usize;
    let mut fence = false;
    let lines: Vec<String> = text
        .split('\n')
        .enumerate()
        .map(|(no, line)| {
            let t = line.trim();
            let level = label_level(line);
            if t.starts_with("```") {
                fence = !fence;
            }
            let heading = !fence && t.starts_with('#');
            if heading {
                section = level > 0;
                table = false;
                below = 0;
            }
            if table && (t.is_empty() || (no > 0 && !t.contains('|') && !t.contains(',') && !t.contains('\t'))) {
                table = false;
            }
            let near = suspicious || level > 0 || section || table || below > 0;
            let out = if near && !t.is_empty() {
                mask_line(line, level, section || table || below > 0 || suspicious, &mut hits)
            } else {
                line.to_string()
            };
            if !t.is_empty() && below > 0 {
                below -= 1;
            }
            if level > 0 && !heading {
                if t.starts_with('|') || (no == 0 && (t.contains(',') || t.contains('\t'))) {
                    table = true;
                }
                if t.ends_with(|c| matches!(c, ':' | '：' | '>' | '|' | '=')) && !t.starts_with('|') {
                    below = 3;
                }
            }
            out
        })
        .collect();
    (lines.join("\n"), hits)
}

fn mask_line(line: &str, level: u8, carried: bool, hits: &mut usize) -> String {
    // 1. 따옴표류로 감싼 값
    let mut cur = line.to_string();
    for (open, close) in [("`", "`"), ("「", "」"), ("**", "**")] {
        let mut out = String::with_capacity(cur.len());
        let mut rest = cur.as_str();
        while let Some(s) = rest.find(open) {
            let after = &rest[s + open.len()..];
            let Some(e) = after.find(close) else { break };
            out.push_str(&rest[..s + open.len()]);
            if value_like(after[..e].trim(), level) {
                out.push_str(MASK);
                *hits += 1;
            } else {
                out.push_str(&after[..e]);
            }
            out.push_str(close);
            rest = &after[e + close.len()..];
        }
        out.push_str(rest);
        cur = out;
    }
    // 2. 맨 글자로 적힌 값
    let c: Vec<char> = cur.chars().collect();
    let marks: Vec<(usize, usize)> = {
        let m: Vec<char> = MASK.chars().collect();
        c.windows(m.len()).enumerate().filter(|(_, w)| *w == m.as_slice()).map(|(i, _)| (i, i + m.len())).collect()
    };
    let direct = if level == 2 { direct_value(&c) } else { None };
    let alone = {
        let t: String = cur.trim().trim_matches(|x| matches!(x, '-' | '*' | '>' | ' ' | '"' | '\'')).into();
        carried && t.chars().count() >= 6 && t.chars().all(|x| x.is_ascii_graphic())
            && t.chars().any(|x| x.is_ascii_digit()) && t.chars().any(|x| x.is_ascii_alphabetic())
            && !FILE_EXTS.iter().any(|e| t.to_lowercase().ends_with(e))
    };
    let mut out = String::with_capacity(cur.len());
    let mut i = 0;
    while i < c.len() {
        if let Some(m) = marks.iter().find(|m| m.0 == i) {
            out.extend(&c[m.0..m.1]);
            i = m.1;
            continue;
        }
        if let Some((_, e)) = direct.filter(|d| d.0 == i) {
            out.push_str(MASK);
            *hits += 1;
            i = e;
            continue;
        }
        if !is_piece(c[i]) {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let mut e = i;
        while e < c.len()
            && is_piece(c[e])
            && !marks.iter().any(|m| m.0 == e)
            && direct.map_or(true, |d| d.0 != e)
        {
            e += 1;
        }
        let whole = alone && e - i >= 6;
        if whole || risky(&c[i..e]) {
            out.push_str(MASK);
            *hits += 1;
        } else {
            out.extend(&c[i..e]);
        }
        i = e;
    }
    out
}

/// 「비밀번호 hunter2」「비번(관리자): 1234」처럼 비밀번호 이름표 바로 뒤에 오는 값의 자리.
fn direct_value(c: &[char]) -> Option<(usize, usize)> {
    let low: Vec<char> = c.iter().map(|x| x.to_ascii_lowercase()).collect();
    let hangul = |x: char| ('가'..='힣').contains(&x);
    for i in 0..low.len() {
        let hit = STRONG.iter().chain(["pwd", "pw"].iter()).find(|w| {
            let w: Vec<char> = w.chars().collect();
            low[i..].starts_with(&w)
                && (hangul(w[0])
                    || i == 0
                    || !low[i - 1].is_ascii_alphanumeric())
                && (hangul(w[0]) || low.get(i + w.len()).map_or(true, |n| !n.is_ascii_alphanumeric()))
        });
        let Some(w) = hit else { continue };
        let korean = hangul(w.chars().next().unwrap_or(' '));
        let mut j = i + w.chars().count();
        if korean && c.get(j).map_or(false, |x| matches!(x, '는' | '은' | '이' | '가')) {
            j += 1;
        }
        let skip = |mut k: usize| {
            while c.get(k).map_or(false, |x| matches!(x, ' ' | '\t' | '"' | '\'' | '*')) {
                k += 1;
            }
            k
        };
        j = skip(j);
        if c.get(j) == Some(&'(') {
            if let Some(e) = (j..c.len()).find(|&k| c[k] == ')') {
                j = skip(e + 1);
            }
        }
        let sep = c.get(j).map_or(false, |x| matches!(x, ':' | '=' | '：'));
        if sep {
            if c.get(j + 1) == Some(&':') {
                continue;
            }
            j = skip(j + 1);
        } else if j == i + w.chars().count() {
            continue; // `password_reset` 처럼 이어진 이름
        }
        let mut e = j;
        while e < c.len() && !c[e].is_whitespace() && !matches!(c[e], '"' | '\'' | '`' | ',' | '|' | '「' | '」' | '[' | '<') {
            e += 1;
        }
        let v = &c[j..e];
        let last = c[e..].iter().all(|x| x.is_whitespace() || matches!(x, '"' | '\'' | '|' | ',' | '}' | '.'));
        let ascii = v.iter().all(|x| x.is_ascii_graphic());
        let digit = v.iter().any(|x| x.is_ascii_digit());
        let call = v.iter().any(|x| matches!(x, '(' | ')' | '/' | '\\'));
        let is_value = if sep {
            v.len() >= 4 && !call && (digit && ascii || last)
        } else {
            ascii && !call && v.len() >= 6 && (digit || (korean && last))
        };
        if is_value {
            return Some((j, e));
        }
    }
    None
}

/// 파일 이름 · 경로 · 판 번호 · 전부 소문자인 이름표가 아닌, 숫자와 글자가 섞인 한 덩어리.
fn value_like(t: &str, level: u8) -> bool {
    let n = t.chars().count();
    let low = t.to_lowercase();
    if FILE_EXTS.iter().any(|e| low.ends_with(e)) || t.contains(|c| matches!(c, '/' | '\\' | '(' | ')' | '[' | ']' | '<' | '>')) {
        return false;
    }
    let digit = t.chars().any(|c| c.is_ascii_digit());
    let ascii = t.chars().all(|c| c.is_ascii_graphic() || c == ' ');
    if level == 2 && ascii && digit && (4..=128).contains(&n) {
        return true;
    }
    // `nators-security-2nd-keys` 처럼 소문자 낱말을 이어 만든 이름은 값이 아니다.
    let words: Vec<&str> = t.split(|c| c == '-' || c == '_').collect();
    if words.len() >= 3
        && words.iter().all(|w| {
            let letters: String = w.trim_start_matches(|c: char| c.is_ascii_digit()).to_string();
            !w.is_empty() && w.len() - letters.len() <= 2 && letters.chars().all(|c| c.is_ascii_lowercase())
        })
        && words.iter().filter(|w| w.len() >= 4 && w.chars().all(|c| c.is_ascii_lowercase())).count() >= 2
    {
        return false;
    }
    (8..=128).contains(&n)
        && !t.contains('.')
        && t.chars().all(|c| c.is_ascii_graphic())
        && digit
        && t.chars().any(|c| c.is_ascii_alphabetic())
}

#[cfg(test)]
mod tests {
    use super::*;

    // 값은 모두 지어낸 것이다.
    #[test]
    fn values_near_a_label_are_masked() {
        let g = MapGuard::plain();
        for bad in [
            "9f8e7d6c5b4a39281706f5e4d3c2b1a0aabbccdd",
            "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
            "쿠팡 시크릿은 `aB3dE9fGhI` 입니다",
            "로그인 비밀번호는 「fakepass-9911」",
            "## 비밀번호 hunter2pass!",
            "# 비밀번호(관리자): hunter2pass",
            "## 네이버 시크릿 kQ7XwV3NmR",
            "비밀번호 `12345678`",
            "비번: 가나다라",
            "비밀번호 hunterpass",
            "pw hunter2",
            "Server=db;Pwd=ab12;",
            "passphrase: correct-horse",
            "SESSIONID=ab12cd34ef",
            "sk_test_FAKE1234",
            "## 비밀번호\n`hunter2pass`",
            "| 이름 | 비밀번호 |\n|---|---|\n| 김 | hunter2pass |",
            "password: >\n  hunter2pass",
            "id,비밀번호\nkim,hunter2pass",
            "api_key kQ7XwV3NmR.md",
            "pw_kQ7XwV3NmR.md",
            "sk&#45;ant-FAKE0123456789",
            "sk%2Dant-FAKE0123456789",
            "ｓｋ－ａｎｔ－ＦＡＫＥ０１２３４５６７８９",
            "## 토큰 QwErTyUiOp",
            "패스워드는 hunter2pass",
            "접속키 kQ7XwV3NmR",
            "QwErTy/UiOpAsDf+GhJkLzXcVbNm1/QaZwSxEd",
        ] {
            assert!(!g.is_clean(bad), "{}", bad);
        }
    }

    #[test]
    fn ordinary_names_survive() {
        let g = MapGuard::plain();
        for ok in [
            "20261226_CompeCanvas_V1202_보안고침",
            "`cartea_synapse_atlas`",
            "`gongbang_first_read` 도구와 `key_alias`",
            "`UPGRADE_ROUTING_GUIDE.md`",
            "API 키는 자격 증명 관리자에 둔다",
            "비밀번호는 저장하지 않는다",
            "nators-security-1st-gitignore 열쇠 점검",
            "열쇠 지문은 sha256 과 base64 로 적는다",
            "키위 1kg500g 와 토마토",
            "password manager 를 쓴다",
            "열쇠는 CompeCanvas 와 GridCraftMCP 가 같이 쓴다",
            "src/components/CompeCanvas/StoryboardEditorPanel.tsx",
            "열쇠는 `src/config_v2.rs` 에서 읽는다",
        ] {
            assert!(g.is_clean(ok), "{} → {}", ok, g.scrub(ok, false).0);
        }
    }

    #[test]
    fn scrub_settles() {
        let mut g = MapGuard::plain();
        let once = g.clean("# 담당 kim@example.com010-1234-5678");
        assert!(g.is_clean(&once), "{}", once);
    }

    #[test]
    fn line_count_is_kept() {
        let mut g = MapGuard::plain();
        let t = "a\n키 `aB3dE9fGhI`\n\n끝\n";
        assert_eq!(g.clean(t).lines().count(), t.lines().count());
    }

    #[test]
    fn json_stays_json() {
        let g = MapGuard::plain();
        let src = "{\"max_token\": 200000, \"token\": 1234567, \"password\": \"hunter2pass\", \"title\": \"첫 \\\"칸\\\"\"}";
        let out = g.clean_json(src);
        assert!(parse_json(&out).is_ok(), "{}", out);
        assert!(out.contains("200000") && out.contains("1234567") && out.contains("첫"));
        assert!(!out.contains("hunter2"));
    }

    #[test]
    fn ignore_rules_match_common_shapes() {
        for (rule, rel) in [
            ("보류/*", "보류/a.md"),
            ("보류/**", "x/보류/b/a.md"),
            ("*.md", "x/a.md"),
            ("/보류", "보류/a.md"),
            ("./보류/", "보류/a.md"),
            ("보류/ # 메모", "보류/a.md"),
            ("\"보류/\"", "보류/a.md"),
            ("docs/**/raw", "docs/a/b/raw/c.md"),
        ] {
            let (p, a) = parse_rule(rule).unwrap();
            assert!(rule_hits(&p, a, rel), "{} {}", rule, rel);
        }
        let (p, a) = parse_rule("/보류").unwrap();
        assert!(!rule_hits(&p, a, "x/보류/a.md"));
        assert!(parse_rule("!보류").is_none());
    }
}
