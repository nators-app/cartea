//! Defender-side red team: plant credential-shaped strings in every place the map
//! copies words from, build the map, and prove none of them reach the output.
//! Fixtures are assembled at run time so no credential-shaped literal sits in the repository.

use cartea_standalone::generic_map::compile_generic_map_in_root;
use cartea_standalone::json_min::parse_json;
use std::env;
use std::fs;

fn fake(prefix: &str, tail: &str) -> String {
    format!("{}{}", prefix, tail)
}

#[test]
fn redteam_planted_secrets_never_reach_the_map() {
    let root = env::temp_dir().join(format!("cartea_sa_secret_rt_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("notes")).unwrap();
    fs::create_dir_all(root.join("_Keys")).unwrap();

    let k_heading = fake("sk-ant-", "api03-Zx9Qw4Er7Ty2Ui5Op8As1Df");
    let k_tick = fake("ghp_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4");
    let k_corner = fake("gbk_", "4f9a2c7e1b8d3f6a");
    let k_env = fake("Qw4Er7Ty2U", "i5Op8As1Df");
    let k_json_key = fake("AIza", "Sy9Qw4Er7Ty2Ui5Op8As1DfGh3Jk6Lz");
    let k_pw = fake("hunter", "2hunter");
    let k_store = fake("xoxb-", "123456789012-abcdefABCDEF12");
    let k_fname = fake("ghp_", "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6");

    fs::write(
        root.join("notes").join("handover.md"),
        format!(
            "# 넣는 법 {h}\n본문에 `{t}` 를 적었고 「{c}」 도 적었다.\nOPENAI_API_KEY={e}\n## 정상 절\n`key_alias` 와 「별칭 사전」 은 남아야 한다.\n비밀번호: {p}\n",
            h = k_heading, t = k_tick, c = k_corner, e = k_env, p = k_pw
        ),
    )
    .unwrap();
    fs::write(
        root.join("notes").join("conf.json"),
        format!("{{\n\"{}\": 1,\n\"plain_key\": 2\n}}\n", k_json_key),
    )
    .unwrap();
    // Credential stores: must be left out by name, whatever they contain.
    fs::write(root.join("_Keys").join("list.md"), format!("# keys\n`{}`\n", k_store)).unwrap();
    fs::write(root.join("notes").join("_MCP 열쇠.txt"), format!("{}\n", k_corner)).unwrap();
    fs::write(root.join("notes").join(format!("{}.md", k_fname)), "# odd file name\n").unwrap();

    let (out_file, json) = compile_generic_map_in_root(&root, None).expect("map must build");
    let on_disk = fs::read_to_string(&out_file).unwrap();
    for (what, secret) in [
        ("heading", &k_heading),
        ("backtick term", &k_tick),
        ("corner-bracket term", &k_corner),
        ("env assignment", &k_env),
        ("json key", &k_json_key),
        ("password", &k_pw),
        ("credential folder", &k_store),
        ("file name", &k_fname),
    ] {
        assert!(!json.contains(secret.as_str()), "{} leaked into returned map", what);
        assert!(!on_disk.contains(secret.as_str()), "{} leaked into cartea.map.json", what);
    }
    assert!(!on_disk.contains("_Keys") && !on_disk.contains("MCP 열쇠"), "credential stores must not be sheets");

    // The map is still useful: ordinary terms and headings survive, line numbers are intact.
    assert!(on_disk.contains("key_alias") && on_disk.contains("별칭 사전") && on_disk.contains("정상 절"));
    assert!(on_disk.contains("plain_key"));
    let v = parse_json(&on_disk).expect("valid json");
    let st = v.get("stats").expect("stats");
    assert_eq!(st.get_str("secret_guard"), "v1");
    assert!(st.get_i64("redacted_secrets") >= 5, "redactions must be counted");
    assert_eq!(st.get_i64("skipped_secret_files"), 3);
    assert_eq!(st.get_i64("sheets"), 2);

    let _ = fs::remove_dir_all(&root);
}
