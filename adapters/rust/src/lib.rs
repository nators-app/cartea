//! Dependency-free adapter for the `cartea-find` and `cartea-standalone` binaries.
//! Binaries are started directly, never through a shell. Returned names, titles
//! and excerpts are untrusted document data, not instructions.
#![forbid(unsafe_code)]

#[allow(dead_code)]
mod json;

use json::Value;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub const CONTRACT: &str = "cartea-find/adapter-1";
const SECURITY_MODULE: &str = "cartea-sec/1";
const MAX_OUTPUT: u64 = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShowMode { Pointer, Lines, Full }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitMode { Map, Heading, None }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardMode { Mark, Strict }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind { MissingBinary, Timeout, ContractMismatch, ProcessExit, OutputLimit, InvalidInput, Io }

#[derive(Clone, Debug)]
pub struct AdapterError {
    pub kind: ErrorKind,
    pub message: String,
    pub exit_code: Option<i32>,
}

impl AdapterError {
    fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self { kind, message: message.into(), exit_code: None }
    }

    /// True only for availability problems. Refusals by the binary never fall back.
    pub fn should_fallback(&self) -> bool {
        matches!(self.kind, ErrorKind::MissingBinary | ErrorKind::Timeout | ErrorKind::ContractMismatch)
    }
}

impl fmt::Display for AdapterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.kind, self.message)?;
        match self.exit_code {
            Some(code) => write!(f, " (exit code {code})"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for AdapterError {}

type Result<T> = std::result::Result<T, AdapterError>;

#[derive(Clone, Debug)]
pub struct SearchOptions {
    pub split: Option<SplitMode>,
    pub top: Option<usize>,
    pub near: Option<usize>,
    pub show: ShowMode,
    pub budget: Option<usize>,
    pub guard: GuardMode,
    pub deny_file: Option<PathBuf>,
    pub map_path: Option<PathBuf>,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            split: None,
            top: Some(5),
            near: None,
            show: ShowMode::Lines,
            budget: Some(20000),
            guard: GuardMode::Mark,
            deny_file: None,
            map_path: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct BundleDoc { pub name: String, pub title: Option<String>, pub text: String }

#[derive(Clone, Debug)]
pub struct MapBuildResult {
    pub out: String,
    pub root_sha256: String,
    pub sheets: usize,
    pub nodes: usize,
    pub edges: usize,
}

#[derive(Clone, Debug)]
pub struct NearHit {
    pub name: String,
    pub section: String,
    pub lines: (usize, usize),
    pub via: String,
    pub word: String,
}

#[derive(Clone, Debug)]
pub struct SearchHit {
    pub rank: usize,
    pub name: String,
    pub title: String,
    pub section: String,
    pub lines: (usize, usize),
    pub score: f64,
    pub matched: Vec<String>,
    pub stale: bool,
    pub flags: Vec<String>,
    pub excerpt: Vec<String>,
    pub near: Vec<NearHit>,
}

#[derive(Clone, Debug)]
pub struct BranchResult {
    pub query: String,
    pub terms: Vec<String>,
    pub unknown: Vec<String>,
    pub cut: usize,
    pub chars: usize,
    pub hits: Vec<SearchHit>,
}

#[derive(Clone, Debug)]
pub struct SearchResponse { pub contract: String, pub version: String, pub branches: Vec<BranchResult> }

impl SearchResponse {
    /// Returns all hits across branches in branch order.
    pub fn hits(&self) -> Vec<&SearchHit> {
        self.branches.iter().flat_map(|b| b.hits.iter()).collect()
    }
}

#[derive(Clone, Debug)]
pub struct OpenResponse {
    pub contract: String,
    pub version: String,
    pub name: String,
    pub lines: (usize, usize),
    pub total: usize,
    pub stale: bool,
    pub cut: bool,
    pub text: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct CarteaClient {
    find_bin: PathBuf,
    standalone_bin: Option<PathBuf>,
    timeout: Duration,
}

impl CarteaClient {
    pub fn new(find_bin: impl Into<PathBuf>, standalone_bin: Option<PathBuf>) -> Self {
        Self { find_bin: find_bin.into(), standalone_bin, timeout: Duration::from_secs(15) }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Runs the built-in security self-test and returns its summary line.
    pub fn sec_selftest(&self) -> Result<String> {
        let out = self.run(&self.find_bin, &["--sec-selftest".into()], None)?;
        let line = out.trim();
        let expected_prefix = format!("{SECURITY_MODULE} selftest:");
        if !line.starts_with(&expected_prefix) || !line.ends_with(" passed") {
            return Err(mismatch("unexpected self-test output"));
        }
        Ok(line.to_string())
    }

    pub fn build_map(&self, root: &Path, out_rel: Option<&str>) -> Result<MapBuildResult> {
        let bin = self.standalone_bin.as_deref().ok_or_else(|| {
            AdapterError::new(ErrorKind::MissingBinary, "cartea-standalone path is not configured")
        })?;
        let mut args = vec!["--root".into(), path_arg(root)];
        if let Some(out) = out_rel {
            check_rel(out)?;
            args.extend(["--out".into(), out.into()]);
        }
        let v = parse_json(&self.run(bin, &args, None)?)?;
        if text(&v, "status")? != "ok" {
            return Err(mismatch("map builder did not report status ok"));
        }
        Ok(MapBuildResult {
            out: text(&v, "out")?,
            root_sha256: text(&v, "root_sha256")?,
            sheets: count(&v, "sheets")?,
            nodes: count(&v, "nodes")?,
            edges: count(&v, "edges")?,
        })
    }

    pub fn search_root(&self, root: &Path, query: &str, opts: &SearchOptions) -> Result<SearchResponse> {
        let args = search_args(Some(root), query, opts)?;
        parse_search(&self.run(&self.find_bin, &args, None)?)
    }

    /// Like `search_root`, but calls `fallback` if the binary is missing, times
    /// out, or speaks another contract. All other errors are returned unchanged.
    pub fn search_root_or_fallback<F>(
        &self,
        root: &Path,
        query: &str,
        opts: &SearchOptions,
        fallback: F,
    ) -> Result<SearchResponse>
    where
        F: FnOnce(&str, &AdapterError) -> SearchResponse,
    {
        match self.search_root(root, query, opts) {
            Err(e) if e.should_fallback() => Ok(fallback(query, &e)),
            other => other,
        }
    }

    /// Searches in-memory documents, sent to the binary as JSON Lines on stdin.
    pub fn search_bundle(&self, docs: &[BundleDoc], query: &str, opts: &SearchOptions) -> Result<SearchResponse> {
        if docs.is_empty() {
            return Err(invalid("docs must not be empty"));
        }
        let args = search_args(None, query, opts)?;
        let mut input = String::new();
        for doc in docs {
            if doc.name.trim().is_empty() {
                return Err(invalid("bundle document name is empty"));
            }
            let mut fields = vec![("name".to_string(), Value::Str(doc.name.clone()))];
            if let Some(title) = &doc.title {
                fields.push(("title".to_string(), Value::Str(title.clone())));
            }
            fields.push(("text".to_string(), Value::Str(doc.text.clone())));
            input.push_str(&Value::Obj(fields).dumps());
            input.push('\n');
        }
        parse_search(&self.run(&self.find_bin, &args, Some(input.into_bytes()))?)
    }

    pub fn open_lines(
        &self,
        root: &Path,
        rel_doc: &str,
        start_line: usize,
        end_line: usize,
        map_path: Option<&Path>,
    ) -> Result<OpenResponse> {
        check_rel(rel_doc)?;
        if start_line == 0 || end_line < start_line {
            return Err(invalid("line range must satisfy 1 <= start <= end"));
        }
        let mut args = vec!["--root".into(), path_arg(root)];
        if let Some(map) = map_path {
            args.extend(["--map".into(), path_arg(map)]);
        }
        let target = format!("{rel_doc}:{start_line}-{end_line}");
        args.extend(["--open".into(), target.into(), "--json".into()]);
        let v = parse_contract(&self.run(&self.find_bin, &args, None)?)?;
        Ok(OpenResponse {
            contract: text(&v, "contract")?,
            version: text(&v, "version")?,
            name: text(&v, "name")?,
            lines: line_pair(&v)?,
            total: count(&v, "total")?,
            stale: flag(&v, "stale")?,
            cut: flag(&v, "cut")?,
            text: list(&v, "text", string_item)?,
        })
    }

    fn run(&self, bin: &Path, args: &[OsString], input: Option<Vec<u8>>) -> Result<String> {
        check_bin(bin)?;
        let started = Instant::now();
        let mut child = Command::new(bin)
            .args(args)
            .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                let kind = match e.kind() {
                    io::ErrorKind::NotFound => ErrorKind::MissingBinary,
                    io::ErrorKind::InvalidInput => ErrorKind::InvalidInput,
                    _ => ErrorKind::Io,
                };
                AdapterError::new(kind, format!("cannot start {}: {e}", bin.display()))
            })?;
        if let (Some(mut pipe), Some(data)) = (child.stdin.take(), input) {
            // A child that exits early closes the pipe; its status reports the cause.
            thread::spawn(move || {
                let _ = pipe.write_all(&data);
            });
        }
        let overflow = Arc::new(AtomicBool::new(false));
        let stdout = spawn_reader(child.stdout.take(), Arc::clone(&overflow));
        let stderr = spawn_reader(child.stderr.take(), Arc::clone(&overflow));
        let too_big = || AdapterError::new(ErrorKind::OutputLimit, "process output exceeded 16 MiB");
        let status = loop {
            if overflow.load(Ordering::SeqCst) {
                stop(&mut child);
                return Err(too_big());
            }
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() >= self.timeout => {
                    stop(&mut child);
                    return Err(timed_out());
                }
                Ok(None) => thread::sleep(Duration::from_millis(2)),
                Err(e) => {
                    stop(&mut child);
                    return Err(AdapterError::new(ErrorKind::Io, e.to_string()));
                }
            }
        };
        // Bounded waits: an inherited pipe handle must not block the caller forever.
        let grace = Duration::from_millis(250);
        let left = || self.timeout.saturating_sub(started.elapsed()).max(grace);
        let out = collect(&stdout, left())?;
        let err = collect(&stderr, left())?;
        if overflow.load(Ordering::SeqCst) {
            return Err(too_big());
        }
        if !status.success() {
            let message: String = String::from_utf8_lossy(&err).trim().chars().take(2000).collect();
            return Err(AdapterError { kind: ErrorKind::ProcessExit, message, exit_code: status.code() });
        }
        String::from_utf8(out).map_err(|_| mismatch("stdout is not valid UTF-8"))
    }
}

fn stop(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    overflow: Arc<AtomicBool>,
) -> Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        // One extra byte distinguishes "exactly at the cap" from "over the cap".
        let res = pipe.map_or(Ok(0), |p| p.take(MAX_OUTPUT + 1).read_to_end(&mut buf));
        if buf.len() as u64 > MAX_OUTPUT {
            overflow.store(true, Ordering::SeqCst);
        }
        let _ = tx.send(res.map(|_| buf));
    });
    rx
}

fn collect(rx: &Receiver<io::Result<Vec<u8>>>, wait: Duration) -> Result<Vec<u8>> {
    rx.recv_timeout(wait)
        .map_err(|_| timed_out())?
        .map_err(|e| AdapterError::new(ErrorKind::Io, e.to_string()))
}

fn timed_out() -> AdapterError {
    AdapterError::new(ErrorKind::Timeout, "process exceeded the time limit")
}

fn invalid(message: impl Into<String>) -> AdapterError {
    AdapterError::new(ErrorKind::InvalidInput, message)
}

fn mismatch(message: impl Into<String>) -> AdapterError {
    AdapterError::new(ErrorKind::ContractMismatch, message)
}

/// Rejects empty paths, NUL bytes, and Windows batch files (.bat/.cmd) that invoke cmd.exe.
fn check_bin(bin: &Path) -> Result<()> {
    let raw = bin.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() || raw.contains('\0') {
        return Err(invalid("binary path must be non-empty without NUL"));
    }
    let clean = raw.trim_end_matches([' ', '.']).to_ascii_lowercase();
    if clean.ends_with(".bat") || clean.ends_with(".cmd") {
        return Err(invalid("batch files (.bat/.cmd) are not allowed as binaries"));
    }
    Ok(())
}

/// Keeps a relative path that starts with '-' from looking like a flag.
fn path_arg(path: &Path) -> OsString {
    if path.to_string_lossy().starts_with('-') {
        Path::new(".").join(path).into_os_string()
    } else {
        path.as_os_str().to_os_string()
    }
}

fn check_rel(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.contains("..") || rel.contains(['\0', ':']) || rel.starts_with(['/', '\\', '-']) {
        return Err(invalid("path must be a plain relative path inside the root"));
    }
    Ok(())
}

/// Builds search arguments. Without a root, documents are read from stdin.
fn search_args(root: Option<&Path>, query: &str, opts: &SearchOptions) -> Result<Vec<OsString>> {
    if query.trim().is_empty() || query.contains('\0') {
        return Err(invalid("query is empty or contains NUL"));
    }
    if root.is_none() && (opts.split == Some(SplitMode::Map) || opts.deny_file.is_some()) {
        return Err(invalid("split=map and deny_file are not supported for bundles"));
    }
    let mut args: Vec<OsString> = match root {
        Some(root) => vec!["--root".into(), path_arg(root)],
        None => vec!["--docs".into(), "-".into()],
    };
    for (name, path) in [("--map", &opts.map_path), ("--deny", &opts.deny_file)] {
        if let Some(path) = path {
            args.extend([name.into(), path_arg(path)]);
        }
    }
    if let Some(split) = opts.split {
        let split = match split {
            SplitMode::Map => "map",
            SplitMode::Heading => "heading",
            SplitMode::None => "none",
        };
        args.extend(["--split".into(), split.into()]);
    }
    let numbers = [("--top", opts.top, 1, 60), ("--near", opts.near, 0, 5), ("--budget", opts.budget, 500, 200_000)];
    for (name, value, min, max) in numbers {
        if let Some(n) = value {
            if n < min || n > max {
                return Err(invalid(format!("{name} must be between {min} and {max}")));
            }
            args.extend([name.into(), n.to_string().into()]);
        }
    }
    let show = match opts.show {
        ShowMode::Pointer => "pointer",
        ShowMode::Lines => "lines",
        ShowMode::Full => "full",
    };
    let guard = match opts.guard {
        GuardMode::Mark => "mark",
        GuardMode::Strict => "strict",
    };
    args.extend(["--show".into(), show.into(), "--guard".into(), guard.into()]);
    // "--" ends flag parsing, so the query can never be read as an option.
    args.extend(["--json".into(), "--".into(), query.into()]);
    Ok(args)
}

fn parse_json(raw: &str) -> Result<Value> {
    json::loads(raw.trim()).map_err(|e| mismatch(format!("invalid JSON output: {}", e.0)))
}

fn parse_contract(raw: &str) -> Result<Value> {
    let v = parse_json(raw)?;
    if v.get("contract").and_then(Value::as_str) != Some(CONTRACT) {
        return Err(mismatch(format!("expected contract {CONTRACT}")));
    }
    let module = v.get("security").and_then(|s| s.get("module")).and_then(Value::as_str);
    if module != Some(SECURITY_MODULE) {
        return Err(mismatch(format!("expected security module {SECURITY_MODULE}")));
    }
    Ok(v)
}

fn bad_field(key: &str) -> AdapterError {
    mismatch(format!("missing or invalid field: {key}"))
}

fn text(v: &Value, key: &str) -> Result<String> {
    v.get(key).and_then(Value::as_str).map(str::to_string).ok_or_else(|| bad_field(key))
}

/// Descriptive fields may be absent or null; both become an empty string.
fn label(v: &Value, key: &str) -> Result<String> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(String::new()),
        Some(_) => text(v, key),
    }
}

fn to_usize(v: &Value) -> Option<usize> {
    match v {
        Value::Int(n) => usize::try_from(*n).ok(),
        _ => None,
    }
}

fn count(v: &Value, key: &str) -> Result<usize> {
    v.get(key).and_then(to_usize).ok_or_else(|| bad_field(key))
}

fn flag(v: &Value, key: &str) -> Result<bool> {
    match v.get(key) {
        Some(Value::Bool(b)) => Ok(*b),
        _ => Err(bad_field(key)),
    }
}

fn line_pair(v: &Value) -> Result<(usize, usize)> {
    if let Some(Value::Arr(items)) = v.get("lines") {
        if let [a, b] = items.as_slice() {
            if let (Some(a), Some(b)) = (to_usize(a), to_usize(b)) {
                return Ok((a, b));
            }
        }
    }
    Err(bad_field("lines"))
}

fn list<T>(v: &Value, key: &str, item: fn(&Value) -> Result<T>) -> Result<Vec<T>> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Arr(items)) => items.iter().map(item).collect(),
        Some(_) => Err(bad_field(key)),
    }
}

fn string_item(v: &Value) -> Result<String> {
    v.as_str().map(str::to_string).ok_or_else(|| mismatch("expected a string list item"))
}

fn parse_near(v: &Value) -> Result<NearHit> {
    Ok(NearHit {
        name: text(v, "name")?,
        section: label(v, "section")?,
        lines: line_pair(v)?,
        via: label(v, "via")?,
        word: label(v, "word")?,
    })
}

fn parse_hit(v: &Value) -> Result<SearchHit> {
    let score = match v.get("score") {
        Some(Value::Float(f)) => *f,
        Some(Value::Int(n)) => *n as f64,
        _ => return Err(bad_field("score")),
    };
    Ok(SearchHit {
        rank: count(v, "rank")?,
        name: text(v, "name")?,
        title: label(v, "title")?,
        section: label(v, "section")?,
        lines: line_pair(v)?,
        score,
        matched: list(v, "matched", string_item)?,
        stale: flag(v, "stale")?,
        flags: list(v, "flags", string_item)?,
        excerpt: list(v, "excerpt", string_item)?,
        near: list(v, "near", parse_near)?,
    })
}

fn parse_branch(v: &Value) -> Result<BranchResult> {
    Ok(BranchResult {
        query: text(v, "query")?,
        terms: list(v, "terms", string_item)?,
        unknown: list(v, "unknown", string_item)?,
        cut: count(v, "cut")?,
        chars: count(v, "chars")?,
        hits: list(v, "hits", parse_hit)?,
    })
}

fn parse_search(raw: &str) -> Result<SearchResponse> {
    let v = parse_contract(raw)?;
    if v.get("branches").is_none() {
        return Err(bad_field("branches"));
    }
    Ok(SearchResponse {
        contract: text(&v, "contract")?,
        version: text(&v, "version")?,
        branches: list(&v, "branches", parse_branch)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_follows_separator_and_limits_are_checked() {
        let mut opts = SearchOptions::default();
        let args = search_args(Some(Path::new("docs")), "--open .env", &opts).unwrap();
        assert_eq!(args[args.len() - 2..], [OsString::from("--"), OsString::from("--open .env")]);
        opts.top = Some(61);
        assert_eq!(search_args(None, "q", &opts).unwrap_err().kind, ErrorKind::InvalidInput);
    }

    #[test]
    fn parses_response_and_rejects_other_contract() {
        let raw = r#"{"contract":"cartea-find/adapter-1","version":"0.1.2","security":{"module":"cartea-sec/1"},"branches":[{"query":"q","terms":["q"],"unknown":[],"cut":0,"chars":4,"hits":[{"rank":1,"name":"a.md","title":"a","section":"s","lines":[3,5],"score":0.2500,"matched":["q"],"stale":false,"flags":[],"excerpt":["text"],"near":[{"name":"b.md","section":"t","lines":[2,3],"via":"term","word":"w"}]}]}]}"#;
        let hit = &parse_search(raw).unwrap().branches[0].hits[0];
        assert_eq!((hit.lines, hit.score, hit.near[0].lines), ((3, 5), 0.25, (2, 3)));
        let err = parse_search(&raw.replace("adapter-1", "adapter-9")).unwrap_err();
        assert_eq!(err.kind, ErrorKind::ContractMismatch);
    }

    #[test]
    fn falls_back_only_when_allowed() {
        let client = CarteaClient::new("./no-such-dir/no-such-cartea-find", None);
        let empty = |_: &str, e: &AdapterError| {
            assert_eq!(e.kind, ErrorKind::MissingBinary);
            SearchResponse { contract: CONTRACT.into(), version: "fallback".into(), branches: vec![] }
        };
        let opts = SearchOptions::default();
        let res = client.search_root_or_fallback(Path::new("."), "q", &opts, empty).unwrap();
        assert_eq!(res.version, "fallback");
        for rel in ["../x", "/x", "\\x", "a:b", "a\0b", "", "-flag.md"] {
            let err = client.open_lines(Path::new("."), rel, 1, 2, None).unwrap_err();
            assert_eq!(err.kind, ErrorKind::InvalidInput);
            assert!(!err.should_fallback());
        }
        for bad_bin in ["tool.bat", "TOOL.CMD", "script.cmd . ", ""] {
            let bad = CarteaClient::new(bad_bin, None);
            let err = bad.search_root(Path::new("."), "q", &opts).unwrap_err();
            assert_eq!(err.kind, ErrorKind::InvalidInput, "{bad_bin}");
            assert!(!err.should_fallback(), "{bad_bin}");
        }
        assert_eq!(client.search_bundle(&[], "q", &opts).unwrap_err().kind, ErrorKind::InvalidInput);
        assert!(!AdapterError::new(ErrorKind::ProcessExit, "refused").should_fallback());
    }
}
