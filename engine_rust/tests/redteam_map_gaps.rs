//! Defender-side red team, second pass: the ways into a map that are not document text.
//! Fixtures are assembled at run time so no credential-shaped literal sits in the repository.

use cartea::generic_map::compile_generic_studio_bundle;
use cartea::KnowledgeGraph;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

fn fake(prefix: &str, tail: &str) -> String {
    format!("{}{}", prefix, tail)
}

fn lab(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("cartea_gap_{}_{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("docs/_Keys")).unwrap();
    d
}

#[test]
fn names_titles_and_the_course_graph_stay_clean() {
    let d = lab("names");
    let docs = d.join("docs");
    let k_dir = fake("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4");
    let k_file = fake("xai-", "Zk93Qm71Xw55Rt02Lp84");
    let k_title = fake("gbk_", "4f9a2c7e1b8d3f6a");
    let k_text = fake("q8Zt31Lm", "Xa7Rt02V");
    fs::create_dir_all(docs.join(&k_dir)).unwrap();
    fs::write(docs.join(&k_dir).join("x.md"), "`inner_word`\n").unwrap();
    fs::write(docs.join(format!("{}.csv", k_file)), "a,b\n1,2\n").unwrap();
    fs::write(docs.join("_Keys/list.md"), "`hidden_word`\n").unwrap();
    fs::write(docs.join("credentials.json"), "{\"hidden_field\": 1}\n").unwrap();
    fs::write(docs.join("a.md"), format!("`normal_word`\nAPI 키: `{}`\n", k_text)).unwrap();
    let hidden = [k_dir.as_str(), &k_file, &k_title, &k_text, "hidden_word", "hidden_field", "_Keys", "credentials.json"];

    let out = d.join("map");
    compile_generic_studio_bundle(&d, &docs, &out, Some(&format!("지도 {}", k_title))).unwrap();
    let mut seen = Vec::new();
    for f in ["cartea.map.json", "index.latest.html", "CARTEA_REPORT.latest.md"] {
        seen.push((f, fs::read_to_string(out.join(f)).unwrap()));
    }
    let mut g = KnowledgeGraph::build_from_files(r#"{"commercial_tables":[]}"#, r#"{"slots":[]}"#).unwrap();
    g.map_meta.map_role = "general".into();
    g.map_meta.strict_isolation = false;
    let root = fs::canonicalize(&d).unwrap();
    g.ingest_external_uploads_sandboxed(&root, &root.join("docs"), &root.join("map"), &[]);
    seen.push(("graph", g.to_cartea_json()));
    seen.push(("graph html", g.to_interactive_html()));
    seen.push(("graph report", g.to_markdown_report()));
    seen.push(("uploads", g.ingested_uploads_json()));
    for (what, text) in &seen {
        for h in hidden {
            assert!(!text.contains(h), "a planted value reached: {}", what);
        }
    }
    assert!(seen[0].1.contains("normal_word") && seen[3].1.contains("a.md"), "ordinary words must stay");
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_map_from_an_earlier_build_is_masked_when_opened() {
    let d = lab("old");
    let k = fake("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4");
    let old = format!(
        "{{\"format\":\"cartea-generic-map-v1\",\"root_sha256\":\"\",\"stats\":{{\"sheets\":1,\"nodes\":1,\"edges\":0}},\"sheets\":[{{\"sheet_no\":1,\"sheet_id\":\"SH-0001\",\"rel_path\":\"a.md\",\"bytes\":1,\"sha256\":\"\"}}],\"nodes\":[{{\"id\":\"N1\",\"kind\":\"term\",\"label\":\"{}\",\"sheet_no\":1}}],\"edges\":[]}}",
        k
    );
    let map = d.join("docs/cartea.map.json");
    fs::write(&map, &old).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut viewer = Command::new(env!("CARGO_BIN_EXE_cartea"))
        .current_dir(&d)
        .args(["gui", "--no-open", "--port", &port.to_string(), "--dir", "./docs"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut page = String::new();
    for _ in 0..100 {
        std::thread::sleep(Duration::from_millis(50));
        if let Ok(mut c) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = write!(c, "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", port);
            let _ = c.read_to_string(&mut page);
            break;
        }
    }
    let _ = viewer.kill();
    let _ = viewer.wait();
    assert!(page.contains("200 OK") && page.contains("SH-0001"), "the earlier map must still open");
    assert!(!page.contains(&k), "an earlier map was served with a planted value");
    assert_eq!(fs::read_to_string(&map).unwrap(), old, "opening must not rewrite the file");
    let (shown, hits) = cartea::secret_guard::guard_rendered_json(&old);
    assert_eq!(hits, 1);
    assert!(!shown.contains(&k));
    let _ = fs::remove_dir_all(&d);
}
