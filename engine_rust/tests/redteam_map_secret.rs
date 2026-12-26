//! 방어 레드팀: 지도 파일에 열쇠 · 계정이 남지 않는지 본다. 값은 모두 지어낸 것이고 이어 붙여 만든다.
use cartea::generic_map::{compile_generic_map_in_root, compile_generic_studio_bundle};
use std::process::Command;
use std::fs;
use std::path::{Path, PathBuf};

fn fakes() -> Vec<String> {
    vec![
        format!("{}{}", "AIza", "SyFAKEfake0123456789abcdefFAKE012345"),
        format!("{}{}", "sk-", "ant-FAKE0123456789abcdefFAKE"),
        format!("{}{}", "gbk_", "FAKEfake1234567890"),
        "9f8e7d6c5b4a39281706f5e4d3c2b1a0aabbccdd".to_string(),
        "aB3dE9fGhI".to_string(),
        "fakepass-9911".to_string(),
        "plainfake77".to_string(),
        "kQ7XwV3NmR".to_string(),
        "hunter2pass".to_string(),
    ]
}

fn write(root: &Path, rel: &str, body: &str) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn seed(tag: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("cartea_guard_{}_{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let f = fakes();
    write(&root, "안내.md", &format!(
        "# 제미나이 키 {}\n키는 `{}` 입니다. `남는낱말`\n\n## 쿠팡\n시크릿은 `{}` 이고 짧은 키는 `{}`\n**{}**\n",
        f[0], f[0], f[3], f[4], &f[1][..22]));
    write(&root, "conf.json", &format!("{{\n\"{}\": 1,\n\"정상이름\": 2\n}}\n", f[1]));
    write(&root, "main.py", &format!("key = \"{}\"  # `{}`\n", f[0], f[0]));
    write(&root, ".env", &format!("K={}", f[0]));
    write(&root, "prod.env.txt", "`plainfake77`");
    write(&root, "_MCP 열쇠.txt", &format!("`{}`", f[2]));
    write(&root, "_계정정보/a.md", &format!("# 로그인\n「{}」\n", f[5]));
    write(&root, "UserAPI/a.txt", &format!("`{}`", f[6]));
    write(&root, "_Keys/a.txt", &format!("`{}`", f[6]));
    write(&root, "보류/메모.md", &format!("`{}`", f[6]));
    write(&root, &format!("{}.md", f[1]), "이름에 열쇠가 든 파일");
    write(&root, "머리.md", &format!(
        "## 네이버 시크릿 {}\n\n# 비밀번호(관리자): {}\n\n## 비밀번호\n`{}`\n\n| 이름 | 비밀번호 |\n|---|---|\n| `김` | **{}** |\n",
        f[7], f[8], f[8], f[8]));
    write(&root, &format!("api_key {}.md", f[7]), "이름에 짧은 열쇠");
    write(&root, "안쪽/.carteaignore", "/숨김/*\n");
    write(&root, "안쪽/숨김/a.md", &format!("`{}`", f[6]));
    write(&root, ".carteaignore", "# 빼는 폴더\n보류/\n");
    root
}

fn assert_no_leak(dir: &Path) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            assert_no_leak(&p);
            continue;
        }
        let Ok(t) = fs::read_to_string(&p) else { continue };
        let low = t.to_lowercase();
        for bad in fakes() {
            assert!(!low.contains(&bad.to_lowercase()), "{} 에 가짜 열쇠가 남음", p.display());
        }
    }
}

#[test]
fn studio_bundle_holds_no_secret() {
    let root = seed("studio");
    let out = root.join("cartea_synapse_atlas");
    compile_generic_studio_bundle(&root, &root, &out, None).unwrap();
    assert_no_leak(&out);
    let json = fs::read_to_string(out.join("cartea.map.json")).unwrap();
    assert!(json.contains("남는낱말"));
    let (_, plain) = compile_generic_map_in_root(&root, Some(Path::new("out2/cartea.map.json"))).unwrap();
    assert!(plain.contains("남는낱말"));
    assert_no_leak(&root.join("out2"));
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn knowledge_graph_outputs_hold_no_secret() {
    let root = seed("graph");
    let f = fakes();
    write(&root, "data/schema.json", &format!(
        "{{\"commercial_tables\":[{{\"table_id\":\"TBL_USERS\",\"table_name\":\"{}\",\"columns\":[\"{}\"]}}]}}", f[0], f[3]));
    write(&root, "data/slots.json",
        "{\"slots\":[{\"slot_id\":\"S01\",\"layer\":1,\"pillar\":\"PRD\",\"title\":\"첫 칸\"}]}");
    write(&root, "표.csv", &format!("이름,{}\n1,2\n", f[1]));
    write(&root, "장부.jsonl", &format!("{{\"{}\":1}}\n", f[1]));
    fs::create_dir_all(root.join("atlas")).unwrap();
    write(&root, "atlas/graph.latest.json", &format!("{{\"nodes\":[],\"old\":\"{}\"}}", f[0]));
    let out = Command::new(env!("CARGO_BIN_EXE_cartea"))
        .current_dir(&root)
        .args(["compile", "--dir", "atlas"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(root.join("atlas/.Old/graph.prev.json").is_file());
    assert_no_leak(&root.join("atlas"));
    let _ = fs::remove_dir_all(&root);
}

fn cartea(root: &Path, args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_cartea")).current_dir(root).args(args).output().unwrap()
}

#[test]
fn titles_and_anchors_are_masked() {
    let root = seed("title");
    let t = format!("비밀번호 {}", fakes()[8]);
    let r = cartea(&root, &["init-map", "--dir", "m", "--id", &fakes()[0], "--title", &t]);
    assert!(root.join("m/cartea.anchor.json").is_file(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_no_leak(&root.join("m"));
    let r = cartea(&root, &["build-generic", "--out", "o/cartea.map.json", "--title", &t]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    assert_no_leak(&root.join("o"));
    let _ = cartea(&root, &["atlas-sync"]);
    if let Ok(a) = fs::read_to_string(root.join("cartea.atlas.json")) {
        assert!(!a.contains(&fakes()[8]) && !a.contains(&fakes()[0]));
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn denied_folder_cannot_be_pointed_at_directly() {
    let root = seed("source");
    for src in ["보류", "UserAPI", "안쪽/숨김"] {
        for args in [
            vec!["build-generic", "--dir", "out", "--source", src],
            vec!["build-generic", "--source", src, "--out", "cartea.map.json"],
        ] {
            let r = cartea(&root, &args);
            assert!(!r.status.success(), "{} 이 지도로 만들어짐", src);
        }
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn compile_accepts_numbers_under_token_names() {
    let root = seed("number");
    write(&root, "data/schema.json",
        "{\"commercial_tables\":[{\"table_id\":\"TBL_USERS\",\"table_name\":\"손님\",\"columns\":[\"a\"],\"max_token\":200000}]}");
    write(&root, "data/slots.json",
        "{\"slots\":[{\"slot_id\":\"S01\",\"layer\":1,\"pillar\":\"PRD\",\"title\":\"첫 칸\",\"token\":1234567}]}");
    fs::create_dir_all(root.join("atlas")).unwrap();
    let r = cartea(&root, &["compile", "--dir", "atlas"]);
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
    let _ = fs::remove_dir_all(&root);
}

#[cfg(unix)]
#[test]
fn output_link_is_not_followed() {
    let root = seed("link");
    let outside = std::env::temp_dir().join(format!("cartea_outside_{}", std::process::id()));
    fs::write(&outside, "그대로").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("cartea.map.json")).unwrap();
    let _ = compile_generic_map_in_root(&root, None);
    assert_eq!(fs::read_to_string(&outside).unwrap(), "그대로");
    let _ = fs::remove_file(&outside);
    let _ = fs::remove_dir_all(&root);
}
