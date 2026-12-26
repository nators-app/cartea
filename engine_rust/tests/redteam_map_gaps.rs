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
    let on_disk = fs::read_to_string(&map).unwrap();
    assert!(!on_disk.contains(&k) && on_disk.contains("SH-0001"), "the file keeps its nodes and loses the value");
    let (shown, hits) = cartea::secret_guard::guard_rendered_json(&old);
    assert_eq!(hits, 1);
    assert!(!shown.contains(&k));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn compile_copies_and_anchors_stay_clean() {
    let d = lab("compile");
    let k_cell = fake("ghp_", "Q1b2C3d4E5f6G7h8I9j0K1l2M3n4");
    let k_col = fake("xai-", "Yk93Qm71Xw55Rt02Lp84");
    let k_old = fake("gbk_", "5f9a2c7e1b8d3f6a");
    fs::create_dir_all(d.join("data")).unwrap();
    fs::create_dir_all(d.join("atlas")).unwrap();
    fs::write(d.join("data/schema.json"), format!(
        "{{\"commercial_tables\":[{{\"table_id\":\"TBL_USERS\",\"domain\":\"{}\",\"sample_columns\":[\"{}\"]}}]}}", k_cell, k_col)).unwrap();
    fs::write(d.join("data/slots.json"),
        "{\"slots\":[{\"slot_id\":\"S01\",\"layer\":1,\"pillar\":\"PRD\",\"title\":\"first_slot\"}]}").unwrap();
    fs::write(d.join("atlas/graph.latest.json"), format!("{{\"nodes\":[],\"old\":\"{}\"}}", k_old)).unwrap();
    let run = |args: &[&str]| Command::new(env!("CARGO_BIN_EXE_cartea")).current_dir(&d).args(args).output().unwrap();

    let r = run(&["compile", "--dir", "atlas"]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert!(d.join("atlas/.Old/graph.prev.json").is_file());
    let _ = run(&["init-map", "--dir", "m", "--id", &k_col, "--title", &format!("map {}", k_cell)]);
    assert!(d.join("m/cartea.anchor.json").is_file());

    let mut stack = vec![d.join("atlas"), d.join("m")];
    let mut files = 0;
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(dir).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() { stack.push(p); continue; }
            let text = String::from_utf8_lossy(&fs::read(&p).unwrap()).to_string();
            files += 1;
            for k in [&k_cell, &k_col, &k_old] {
                assert!(!text.contains(k.as_str()), "a planted value reached: {}", p.display());
            }
        }
    }
    assert!(files > 5);
    assert!(fs::read_to_string(d.join("atlas/graph.latest.json")).unwrap().contains("first_slot"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_credential_folder_cannot_be_the_source() {
    let d = lab("source");
    fs::write(d.join("docs/_Keys/list.md"), "`hidden_word`\n").unwrap();
    for src in ["docs/_Keys"] {
        let r = Command::new(env!("CARGO_BIN_EXE_cartea")).current_dir(&d)
            .args(["build-generic", "--dir", "out", "--source", src]).output().unwrap();
        assert!(!r.status.success(), "{} was mapped", src);
        assert!(!d.join("out/cartea.map.json").exists());
    }
    let keys = d.join("docs/_Keys");
    assert!(compile_generic_studio_bundle(&keys, &keys, &d.join("out2"), None).is_err());
    let _ = fs::remove_dir_all(&d);
}
