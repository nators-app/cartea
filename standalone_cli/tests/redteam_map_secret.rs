//! 방어 레드팀: 지도 파일에 열쇠 · 계정이 남지 않는지 본다. 값은 모두 지어낸 것이고 이어 붙여 만든다.
use cartea_standalone::generic_map::compile_generic_map_in_root;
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
fn map_holds_no_secret_and_keeps_words() {
    let root = seed("standalone");
    let (_, json) = compile_generic_map_in_root(&root, Some(Path::new("out/cartea.map.json"))).unwrap();
    assert_no_leak(&root.join("out"));
    assert!(json.contains("남는낱말") && json.contains("정상이름"));
    assert!(json.contains("cartea-map-guard/2"));
    for name in ["열쇠.txt", "계정정보", "UserAPI", "_Keys", "보류", "prod.env"] {
        assert!(!json.contains(name), "{} 은 지도에 이름도 남지 않아야 함", name);
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn unreadable_ignore_file_stops_the_build() {
    let root = seed("ignore");
    fs::write(root.join(".carteaignore"), [0xff, 0xfe, 0x00]).unwrap();
    assert!(compile_generic_map_in_root(&root, None).is_err());
    assert!(!root.join("cartea.map.json").exists());
    let _ = fs::remove_dir_all(&root);
}
