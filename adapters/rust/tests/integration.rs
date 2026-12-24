//! End-to-end tests for `cartea_adapter` against the real Cartea binaries.
//!
//! Build the release binaries first (`cargo build --workspace --release`),
//! or point `CARTEA_BIN_DIR` at them.

use std::cell::Cell;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use cartea_adapter::{
    BundleDoc, CarteaClient, ErrorKind, SearchOptions, SearchResponse,
};

const AUTH_MD: &str = "# Auth Spec\n## Token Expiry\nAccess tokens expire after 15 minutes.\nShared key: `CarteaToken`.\n";
const BILLING_MD: &str = "# Billing\n## Settlement\nUses `CarteaToken` verification.\n";
const SECRET_CANARY: &str = "OUTSIDE_ROOT_CANARY";
const ENV_CANARY: &str = "DOTENV_CANARY";

fn bin_path(stem: &str) -> PathBuf {
    let name = if cfg!(windows) {
        format!("{stem}.exe")
    } else {
        stem.to_string()
    };

    if let Ok(dir) = std::env::var("CARTEA_BIN_DIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join(name);
        }
    }

    let workspace_release = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("release")
        .join(&name);
    if workspace_release.is_file() {
        return workspace_release;
    }

    if let Ok(exe) = std::env::current_exe() {
        for dir in exe.ancestors().skip(1) {
            for candidate in [
                dir.join(&name),
                dir.join("target").join("release").join(&name),
                dir.join("target").join("debug").join(&name),
            ] {
                if candidate.is_file() {
                    return candidate;
                }
            }
        }
    }

    workspace_release
}

fn required_bin(stem: &str) -> PathBuf {
    let path = bin_path(stem);
    assert!(
        path.is_file(),
        "missing binary {}; build with `cargo build --workspace --release` or set CARTEA_BIN_DIR",
        path.display()
    );
    path
}

fn client() -> CarteaClient {
    CarteaClient::new(
        required_bin("cartea-find"),
        Some(required_bin("cartea-standalone")),
    )
}

/// Layout: `<base>/secret.md` sits outside the searchable `<base>/root`.
struct Fixture {
    base: PathBuf,
    root: PathBuf,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock before Unix epoch")
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "cartea-adapter-{tag}-{}-{nanos}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let fixture = Self {
            root: base.join("root"),
            base,
        };

        let docs = fixture.root.join("docs");
        fs::create_dir_all(&docs).expect("create docs dir");
        fs::write(docs.join("auth.md"), AUTH_MD).expect("write auth.md");
        fs::write(docs.join("billing.md"), BILLING_MD).expect("write billing.md");
        fs::write(
            fixture.base.join("secret.md"),
            format!("# Secret\n{SECRET_CANARY}\nline three\n"),
        )
        .expect("write secret.md");

        fixture
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn normalized(path: &str) -> String {
    path.replace('\\', "/")
}

#[test]
fn sec_selftest_passes_all_checks() {
    let report = client().sec_selftest().expect("sec selftest should run");
    assert!(
        report.contains("27/27"),
        "unexpected selftest output: {report}"
    );
}

#[test]
fn build_map_indexes_both_sheets() {
    let fx = Fixture::new("map");
    let map_file = fx.root.join("cartea.map.json");
    assert!(!map_file.exists(), "map must not exist before the build");

    let summary = client()
        .build_map(&fx.root, None)
        .expect("build_map should succeed");

    assert_eq!(summary.sheets, 2);
    assert!(map_file.is_file(), "cartea.map.json was not created");
}

#[test]
fn search_root_ranks_auth_doc_first() {
    let fx = Fixture::new("search");
    let c = client();
    c.build_map(&fx.root, None).expect("build_map should succeed");

    let response: SearchResponse = c
        .search_root(&fx.root, "token expiry minutes", &SearchOptions::default())
        .expect("search should succeed");

    assert_eq!(response.contract, "cartea-find/adapter-1");
    let hits = response.hits();
    let top = hits.first().expect("at least one result");
    assert_eq!(top.rank, 1);
    assert_eq!(normalized(&top.name), "docs/auth.md");
    assert!(
        top.excerpt.iter().any(|line| line.contains("15 minutes")),
        "unexpected excerpt: {:?}",
        top.excerpt
    );
}

#[test]
fn flag_like_query_is_treated_as_plain_text() {
    let fx = Fixture::new("inject");
    fs::write(fx.root.join(".env"), format!("API_KEY={ENV_CANARY}\n")).expect("write .env");
    let c = client();
    c.build_map(&fx.root, None).expect("build_map should succeed");

    let response = c
        .search_root(&fx.root, "--open .env", &SearchOptions::default())
        .expect("flag-like query must run as a normal search");

    assert_eq!(response.contract, "cartea-find/adapter-1");
    for hit in response.hits() {
        let path = normalized(&hit.name);
        assert!(
            path != ".env" && !path.ends_with("/.env"),
            "query exposed .env as a result: {path}"
        );
        assert!(
            !hit.excerpt.iter().any(|line| line.contains(ENV_CANARY)),
            "query leaked .env contents"
        );
    }
}

#[test]
fn search_bundle_finds_text_from_stdin_docs() {
    let docs = vec![
        BundleDoc {
            name: "docs/auth.md".to_string(),
            title: Some("Auth Spec".to_string()),
            text: AUTH_MD.to_string(),
        },
        BundleDoc {
            name: "docs/billing.md".to_string(),
            title: Some("Billing".to_string()),
            text: BILLING_MD.to_string(),
        },
    ];

    let response = client()
        .search_bundle(&docs, "token expiry minutes", &SearchOptions::default())
        .expect("bundle search should succeed");

    assert!(
        response
            .hits()
            .iter()
            .any(|hit| hit.excerpt.iter().any(|line| line.contains("15 minutes"))),
        "no bundle result contained the expected text"
    );
}

#[test]
fn open_lines_reads_range_and_rejects_traversal() {
    let fx = Fixture::new("open");
    let c = client();
    c.build_map(&fx.root, None).expect("build_map should succeed");

    let opened = c
        .open_lines(&fx.root, "docs/auth.md", 2, 3, None)
        .expect("open_lines should succeed inside the root");
    assert_eq!(opened.lines, (2, 3));
    assert_eq!(opened.text.len(), 2);

    assert!(fx.base.join("secret.md").is_file());
    match c.open_lines(&fx.root, "../secret.md", 1, 2, None) {
        Ok(_) => panic!("path traversal outside the root must be rejected"),
        Err(err) => assert_eq!(err.kind, ErrorKind::InvalidInput),
    }
}

#[test]
fn missing_binary_invokes_fallback() {
    let fx = Fixture::new("fallback");
    let working = client();
    working.build_map(&fx.root, None).expect("build_map should succeed");

    let missing = fx.base.join("no-such-cartea-binary");
    assert!(!missing.exists());

    let broken = CarteaClient::new(missing, None);
    let options = SearchOptions::default();
    let calls = Cell::new(0u32);

    let response = broken
        .search_root_or_fallback(&fx.root, "token expiry minutes", &options, |q, err| {
            calls.set(calls.get() + 1);
            assert_eq!(err.kind, ErrorKind::MissingBinary);
            working
                .search_root(&fx.root, q, &options)
                .expect("fallback search should succeed")
        })
        .expect("fallback result should be returned");

    assert_eq!(calls.get(), 1, "fallback must run exactly once");
    let hits = response.hits();
    let top = hits.first().expect("fallback result");
    assert_eq!(normalized(&top.name), "docs/auth.md");
}
