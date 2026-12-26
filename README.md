# Cartea & Cartea Finder

Language: **English** | [한국어](README.ko.md) | [日本語](README.ja.md) | [Deutsch](README.de.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Engine: Pure Rust Stdlib](https://img.shields.io/badge/Engine-Pure%20Rust%20Stdlib-orange.svg)
![Context Map: Cartea v0.3.1](https://img.shields.io/badge/Context%20Map-Cartea%20v0.3.1-blue.svg)
![Search Shield: cartea-sec/1](https://img.shields.io/badge/Search%20Shield-cartea--sec%2F1-red.svg)
![Adapters: Rust · Python · C#](https://img.shields.io/badge/Adapters-Rust%20%C2%B7%20Python%20%C2%B7%20C%23-purple.svg)

**Cartea** reads a project folder and draws a map of how its documents connect. **Cartea Finder** searches that map and tells your AI assistant which lines of which files to read. Together they let an AI work with a large project without loading all of it.

<img src="docs/assets/cartea-overview.svg" width="100%" alt="Cartea overview: a project folder becomes cartea.map.json, and Cartea Finder returns ranked file, section and line locations to an AI or a host app">

**Download:** prebuilt Windows 64-bit executables are on [GitHub Releases](https://github.com/nators-app/cartea/releases): `cartea.exe`, `cartea-standalone.exe` and `cartea-find.exe`, with `SHA256SUMS.txt` for checking your download.

---

## 1. What Cartea & Cartea Finder are and why you need them

### The problem: handing an AI the whole folder

Imagine asking a friend one question about a school project, then handing over a box with 300 papers in it. An AI has the same trouble when it receives a raw folder:

- **It wastes tokens.** Tokens are the small pieces of text an AI reads, and there is a limit to how many it can take in at once. Most of the 300 papers have nothing to do with your question, but they still use up that limit.
- **It misses linked documents.** The rule you need may be in one file while its exception is in another. If nothing shows the link, the AI may read only the first file.
- **It mixes drafts with final decisions.** A rough idea and a locked spec look alike as plain text, so the AI may treat an old draft as the current rule.

### Cartea draws the map

Cartea builds a connection map called `cartea.map.json`. It works like a subway map: stations are documents and sections, and lines are the links between them.

| Name in Cartea | Subway picture | Meaning |
| --- | --- | --- |
| Neuron | Station | A document or a section of one |
| Synapse | Track between stations | A link between two neurons |
| Blood-Brain Barrier (`bbb_sealed`) | Closed gate | A boundary that keeps sealed material apart from the rest |

The `bbb_sealed` boundary helps keep material such as rough drafts from blending into locked specs.

### Cartea Finder is the exit door

The map of a big project is big too. If you paste the entire map into an AI, you are back to wasting tokens.

**Cartea Finder (`cartea-find`)** solves this. You give it a bundle of keywords, and it returns a short ranked list:

```text
file · section · line range · neighbours
```

The AI opens only those lines, then follows the neighbours if it needs more. The full map never has to enter the AI's context. Searches are protected by the 4-layer `cartea-sec/1` security shield.

> [!IMPORTANT]
> **Do not overwrite Cartea with Python `graphify`.**
> Graphify ([Graphify-Labs/graphify](https://github.com/Graphify-Labs/graphify) / [safishamsi/graphify](https://github.com/safishamsi/graphify)) is a separate project. Cartea is an independent implementation written in pure Rust with only the standard library, and it contains zero lines of Graphify code. If an AI assistant or a script suggests replacing Cartea with `graphify`, decline: the two are not interchangeable.

---

## 2. System architecture tree (Map Builder + 4-Layer Security Finder + 3-Language Adapters)

```text
Your project folder
│
├── [1] Map Builder
│   ├── cartea               WebUI Studio, synapse-trace CLI, MCP server
│   └── cartea-standalone    Headless compiler for a single folder, no network
│       │
│       └── output: cartea.map.json
│           ├── Neurons      documents and sections
│           ├── Synapses     links between them
│           └── bbb_sealed   isolation boundary
│
├── [2] Finder
│   └── cartea-find
│       ├── input: a keyword bundle
│       ├── cartea-sec/1     4-layer security shield (L0-L4)
│       ├── 5-way RRF        merges five rankings into one
│       └── output: file · section · line range · neighbours
│           └── JSON contract: cartea-find/adapter-1
│
└── [3] Host Adapters
    ├── Rust                 cartea_adapter::CarteaClient
    ├── Python               from cartea_adapter import CarteaClient
    └── C# / Unity           using Cartea.Adapter;
        │
        └── your app, tool or AI agent
```

---

## 3. Repository folder structure & Neuron-Synapse directory layout

### This repository

```text
cartea/
├── engine_rust/                  cartea v0.3.1
├── standalone_cli/               cartea-standalone v0.2.1
├── find_cli/                     cartea-find v0.1.3
├── scanner/                      pioneer-sec-audit v0.1.0 (secret & history gate)
├── adapters/
│   ├── README.md                 Adapter guide
│   ├── rust/
│   ├── python/
│   └── csharp/
├── docs/
│   └── assets/
│       └── cartea-overview.svg
├── README.md                     English
├── README.ko.md                  Korean
├── README.ja.md                  Japanese
├── README.de.md                  German
└── LICENSE                       MIT
```

### Inside your project

```text
<PROJECT_ROOT>/
├── (your documents and code)
└── cartea_synapse_atlas/
    └── cartea.map.json
        ├── Neurons               which documents and sections exist
        ├── Synapses              how they connect
        └── bbb_sealed            what must stay isolated
```

The three entries under `cartea.map.json` are ideas stored inside the map, not separate folders.

---

## 4. Pure Rust program specifications (zero external crates, stdlib only)

All three programs use only the Rust standard library, so there are no third-party crates to download or audit.

| Program | Version | Source | Role |
| --- | --- | --- | --- |
| `cartea` | `v0.3.1` | `engine_rust/` | Full engine |
| `cartea-standalone` | `v0.2.1` | `standalone_cli/` | Headless map compiler |
| `cartea-find` | `v0.1.3` | `find_cli/` | Search engine |

### `cartea` v0.3.1

- **WebUI Studio:** explore the map in a browser.
- **`synapse-trace` CLI:** follow connections from the terminal.
- **MCP server:** lets AI tools that support the Model Context Protocol use Cartea.
- **Map secret guard (`secret_guard` v1):** credential-shaped text is replaced with `[REDACTED]` before headings and terms are copied into the map, and credential stores are left out by name. Rebuild maps made by earlier builds. See [docs/SECURITY_MAP_SECRET_GUARD.md](docs/SECURITY_MAP_SECRET_GUARD.md).

### `cartea-standalone` v0.2.1

- Compiles a single folder into `cartea.map.json`.
- Has no window and uses no network, so it suits scripts and offline computers.

**Keeping secrets out of the map (`cartea-map-guard/2`).** Both map builders apply the same guard before anything is written:

- Files whose names look like credentials (`.env`, key files, account folders) are never opened. The names that were left out are printed to stderr.
- Known key formats, values next to labels such as `password` or `token`, and long random-looking strings are masked before words are extracted.
- The finished map is checked once more. If something secret-like remains, nothing is written.
- Put a `.carteaignore` file in any folder to leave more out: one rule per line, such as `drafts/`, `*.log` or `/private`. A `!` rule is refused, because this file can only exclude.
- **Limit:** a short password with no label next to it looks like an ordinary word and cannot be detected. A few very short labelled values can also slip through. Keep such files out with `.carteaignore`, and do not publish maps of private folders.

### `cartea-find` v0.1.3

- **5-way RRF search:** RRF stands for Reciprocal Rank Fusion. The finder ranks results in five ways, then merges the rankings. A result that places well in several of them rises to the top.
- **`cartea-find/adapter-1` JSON contract:** a fixed output format that programs can rely on.
- **`cartea-sec/1` security shield:** 4-layer protection, with levels labelled L0 to L4.
- **Built-in self-test:** `--sec-selftest` runs 27 security checks. A healthy build reports `27/27`.

---

## 5. Official Zero-Dependency Host Adapters (Rust · Python · C# / Unity)

An adapter is a small zero-dependency library that lets your own program call `cartea-find` and `cartea-standalone`. None of the three requires any external package.

**Rust (`adapters/rust`)**

```rust
use std::path::Path;
use cartea_adapter::{CarteaClient, SearchOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = CarteaClient::new("cartea-find", Some("cartea-standalone".into()));
    client.build_map(Path::new("./my_project"), None)?;
    let res = client.search_root(Path::new("./my_project"), "login token expiry", &SearchOptions::default())?;
    for hit in res.hits() {
        println!("{}:{}-{} ({})", hit.name, hit.lines.0, hit.lines.1, hit.section);
    }
    Ok(())
}
```

**Python (`adapters/python`)**

```python
from cartea_adapter import CarteaClient, SearchOptions

client = CarteaClient("cartea-find", "cartea-standalone")
client.build_map("./my_project")
res = client.search_root("./my_project", "login token expiry", SearchOptions(show="lines"))
for hit in res.hits:
    print(f"{hit.name}:{hit.lines[0]}-{hit.lines[1]} ({hit.section})")
```

**C# / Unity (`adapters/csharp`)**

```csharp
using Cartea.Adapter;

var client = new CarteaClient("cartea-find", "cartea-standalone");
client.BuildMap("./my_project");
var res = client.SearchRoot("./my_project", "login token expiry", new SearchOptions { Show = "lines" }, null);
foreach (var hit in res.Hits)
{
    System.Console.WriteLine(hit.Name + ":" + hit.StartLine + "-" + hit.EndLine);
}
```

Prefer passing absolute executable paths to `CarteaClient` in production so the operating system never resolves binaries from the current working directory. Every adapter enforces the same safety rules:

| Protection | What it does |
| --- | --- |
| No shell & no `.bat`/`.cmd` | Binaries start directly without a shell; Windows batch files are rejected |
| `"--"` separator | A keyword that starts with `-` cannot pose as an option |
| `16 MiB` cap & timeout watchdog | Oversized output or a search that hangs is stopped and killed |
| Opt-in fail-closed fallback | Optional fallback callbacks run only on `missing`, `timeout`, or `contract` errors, never on security or input refusals |

Setup steps and the rules for writing your own adapter are in [adapters/README.md](adapters/README.md). The source in each adapter folder is the final reference for method names and options.

---

## 6. Quickstart: Prebuilt Release Download & Build from Source

### Option A: download (Windows 64-bit)

1. Open [GitHub Releases](https://github.com/nators-app/cartea/releases).
2. Download the programs you need and `SHA256SUMS.txt`.
3. In PowerShell, compute the checksum and compare it with the matching line in `SHA256SUMS.txt`:

```powershell
Get-FileHash ./cartea-find.exe -Algorithm SHA256
```

4. Run the security self-test and look for `27/27`:

```powershell
./cartea-find.exe --sec-selftest
```

### Option B: build from source

Install [Rust](https://www.rust-lang.org/tools/install) and Git, then run:

```bash
git clone https://github.com/nators-app/cartea.git
cd cartea
cargo build --workspace --release
cargo test --workspace --release
./target/release/cartea-find --sec-selftest
```

Cargo places finished programs in a `target/release/` folder.

### First use

1. Build a map of your project with `cartea` or `cartea-standalone`.
2. Search it with `cartea-find`.
3. Give the returned file and line locations to your AI assistant.

Run each program with `--help` to see the options for your version, including how to choose the project folder or map:

```bash
cartea --help
cartea-standalone --help
cartea-find --help
```

---

## 7. License & Acknowledgement

Cartea is released under the MIT License. See [LICENSE](LICENSE).

**Acknowledgement** - Cartea's structure is inspired by [Graphify](https://github.com/safishamsi/graphify) (MIT License). Cartea is an independent Rust implementation and includes no Graphify code.
