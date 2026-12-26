# Cartea & Cartea Finder

言語: [English](README.md) | [한국어](README.ko.md) | **日本語** | [Deutsch](README.de.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Engine: Pure Rust Stdlib](https://img.shields.io/badge/Engine-Pure%20Rust%20Stdlib-orange.svg)
![Context Map: Cartea v0.3.1](https://img.shields.io/badge/Context%20Map-Cartea%20v0.3.1-blue.svg)
![Search Shield: cartea-sec/1](https://img.shields.io/badge/Search%20Shield-cartea--sec%2F1-red.svg)
![Adapters: Rust · Python · C#](https://img.shields.io/badge/Adapters-Rust%20%C2%B7%20Python%20%C2%B7%20C%23-purple.svg)

**Cartea** は、プロジェクトの構造を地図にするツールです。付属の **Cartea Finder** を使うと、その地図から必要な情報を検索できます。本体は Rust の標準ライブラリだけで書かれています。

<img src="docs/assets/cartea-overview.svg" width="100%" alt="Cartea の全体像: 地図の作成、Cartea Finder による検索、cartea-sec/1 による保護">

**ダウンロード:** [GitHub Releases](https://github.com/nators-app/cartea/releases)

---

## 1. Cartea と Cartea Finder とは

ファイルが増えるほど、どこに何があり、何と何がつながっているのかは見えにくくなります。Cartea は次の 3 つの役割でこの問題に対処します。

| 役割 | 担当 | 内容 |
|---|---|---|
| 地図の作成 | Cartea | プロジェクトを読み取り、要素とそのつながりを地図にまとめます。 |
| 検索の出口 | Cartea Finder (`cartea-find`) | 作成済みの地図を検索し、必要な情報を取り出します。 |
| セキュリティ | `cartea-sec/1` | 4 層のセキュリティシールドで検索と出力を保護します。 |

### パソコンでの 3 つの使い方

1. **ビルド済みのプログラムを使う:** [Releases](https://github.com/nators-app/cartea/releases) から、お使いの環境に合うファイルをダウンロードします。
2. **ソースからビルドする:** Rust ツールチェーンを用意し、[セクション 6](#6-ビルドとセルフテスト) の手順に従います。
3. **自分のプログラムに組み込む:** [セクション 5](#5-公式アダプター) の Rust、Python、C# 用アダプターを使います。

> [!IMPORTANT]
> **Cartea を Python 版の `graphify` で上書きしないでください。** 両者は別のプログラムです。Cartea の実行ファイルや Cartea が作成した地図を、`graphify` やその出力で置き換えないでください。両方を使う場合は、インストール先と出力先を分けてください。

---

## 2. システム構成

```text
Cartea
|-- cartea             v0.3.1   地図を作成するメインエンジン
|-- cartea-standalone  v0.2.1   単体で動作する CLI
|-- cartea-find        v0.1.3   地図を検索する Cartea Finder
|-- adapters
|   |-- rust                    Rust 用アダプター
|   |-- python                  Python 用アダプター
|   `-- csharp                  C# / Unity 用アダプター
`-- scanner                     秘密情報・履歴検査ゲート (pioneer-sec-audit)
```

各プログラムのバージョンは個別に管理されています。番号が異なっていても問題ありません。

---

## 3. リポジトリの構成とニューロン・シナプス型レイアウト

```text
cartea/
|-- engine_rust/        cartea のソース
|-- standalone_cli/     cartea-standalone のソース
|-- find_cli/           cartea-find のソース
|-- adapters/
|   |-- rust/
|   |-- python/
|   `-- csharp/
|-- scanner/            秘密情報・履歴スキャナー (pioneer-sec-audit)
|-- docs/
|   `-- assets/         図版
|-- README.md
|-- README.ko.md
|-- README.ja.md
|-- README.de.md
`-- LICENSE
```

Cartea は、個々のまとまりをニューロン、その間のつながりをシナプスに見立てて整理します。名前の接頭辞で領域を区別します。

| 接頭辞 | 状態 | 扱い方 |
|---|---|---|
| `s-*` | 通常 | 封印されていない領域です。 |
| `m-*` | 通常 | 封印されていない領域です。 |
| `q-*` | `bbb_sealed` | 封印された領域です。通常の領域と混在させず、手動で封印を外さないでください。 |

---

## 4. Rust プログラムの仕様

3 つのプログラムはいずれも Rust の標準ライブラリだけを使用し、外部クレートに依存しません。

| ソース | コマンド | バージョン | 用途 |
|---|---|---|---|
| `engine_rust` | `cartea` | v0.3.1 | 地図の作成 |
| `standalone_cli` | `cartea-standalone` | v0.2.1 | 単体の CLI としての利用 |
| `find_cli` | `cartea-find` | v0.1.3 | 地図の検索 |

使用できる引数は、各プログラムのヘルプとソースで確認してください。

---

### 地図に秘密情報を入れないための保護（`cartea-map-guard/2`）

地図を作成する前に、`.env` や鍵ファイルを除外し、鍵やパスワードらしい値を伏せ字にします。書き込みの直前にもう一度確認し、疑わしい値が残っていれば何も書き込みません。追加で除外したいものは `.carteaignore` に 1 行ずつ書きます（例: `drafts/`、`*.log`）。

**制限:** ラベルのない短いパスワードは検出できません。そのようなファイルは `.carteaignore` で除外してください。

---

## 5. 公式アダプター

公式アダプターは外部パッケージに依存しません。

| 言語 | フォルダー |
|---|---|
| Rust | [`adapters/rust`](adapters/rust) |
| Python | [`adapters/python`](adapters/python) |
| C# / Unity | [`adapters/csharp`](adapters/csharp) |

以下は、公式のゼロ依存アダプター（`CarteaClient`）を使って地図を作成・検索する最小の例です。本番環境では、カレントディレクトリからの意図しない解決を防ぐため、`cartea-find` と `cartea-standalone` には絶対パスを渡すことを推奨します。

### Rust (`adapters/rust`)

```rust
use std::path::Path;
use cartea_adapter::{CarteaClient, SearchOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = CarteaClient::new("cartea-find", Some("cartea-standalone".into()));
    client.build_map(Path::new("./my_project"), None)?;
    let res = client.search_root(Path::new("./my_project"), "token expiry", &SearchOptions::default())?;
    for hit in res.hits() {
        println!("{}:{}-{} ({})", hit.name, hit.lines.0, hit.lines.1, hit.section);
    }
    Ok(())
}
```

### Python (`adapters/python`)

```python
from cartea_adapter import CarteaClient, SearchOptions

client = CarteaClient("cartea-find", "cartea-standalone")
client.build_map("./my_project")
res = client.search_root("./my_project", "token expiry", SearchOptions(show="lines"))
for hit in res.hits:
    print(f"{hit.name}:{hit.lines[0]}-{hit.lines[1]} ({hit.section})")
```

### C# / Unity (`adapters/csharp`)

次のコードは、外部プロセスを起動できるデスクトップ環境または Unity エディターを対象としています。

```csharp
using Cartea.Adapter;

var client = new CarteaClient("cartea-find", "cartea-standalone");
client.BuildMap("./my_project");
var res = client.SearchRoot("./my_project", "token expiry", new SearchOptions { Show = "lines" }, null);
foreach (var hit in res.Hits)
{
    System.Console.WriteLine(hit.Name + ":" + hit.StartLine + "-" + hit.EndLine);
}
```

---

## 6. ビルドとセルフテスト

### ビルド

Rust と Cargo が必要です。

```bash
git clone https://github.com/nators-app/cartea.git
cd cartea

cargo build --workspace --release
cargo test --workspace --release
```

### セキュリティのセルフテスト

`cartea-find --sec-selftest` は `cartea-sec/1` の 27 項目の保護機能を確認します。

```bash
cargo run --release --manifest-path find_cli/Cargo.toml -- --sec-selftest
```

テストが失敗した場合は、そのビルドを使用せず、出力内容を確認してください。

---

## 7. ライセンスと謝辞

Cartea は [MIT ライセンス](LICENSE) で公開されています。

**謝辞** - Cartea の構造は [Graphify](https://github.com/safishamsi/graphify)（MIT ライセンス）から着想を得ています。Cartea は Rust による独立した実装であり、Graphify のコードは含まれていません。
