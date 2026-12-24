# Cartea Host Adapters

Official adapters for calling `cartea-find` from **Rust**, **Python** and **C# / Unity**. Each one uses only its language's standard library, so there are no outside packages to install.

Back to the [main README](../README.md).

---

## 1. How an adapter works

```text
Your app
│
└── CarteaClient
    ├── starts cartea-find directly, without a shell
    ├── places "--" before the keywords
    ├── stops the process if it runs past the timeout
    ├── reads the cartea-find/adapter-1 JSON reply
    └── uses opt-in fallback only on missing/timeout/contract (never on refusals)
```

A successful search gives your app ranked locations: file, section, line range and neighbours. Your app can then open only those lines instead of loading all of `cartea.map.json`.

---

## 2. Folder layout

```text
adapters/
├── README.md
├── rust/
├── python/
└── csharp/
```

---

## 3. Before you start

1. Get `cartea-find` from [GitHub Releases](https://github.com/nators-app/cartea/releases), or build it from `find_cli/`.
2. Put it in a folder on your `PATH`, or set its location using the options in your adapter's source.
3. Create `cartea.map.json` for your project with `cartea` or `cartea-standalone`.
4. Check the finder. A healthy build reports `27/27`:

```bash
cartea-find --sec-selftest
```

---

## 4. Quickstart

The source in each folder is the final reference for constructors, method names, options and return types. In production, pass absolute paths to `cartea-find` and `cartea-standalone` so the operating system never resolves binaries from the current working directory.

### Rust

Add the adapter to your `Cargo.toml`, adjusting the path to where you placed it:

```toml
[dependencies]
cartea-adapter = { path = "adapters/rust" }
```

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

### Python

Copy `cartea_adapter.py` from `adapters/python/` into your project, or add that folder to `PYTHONPATH`.

```python
from cartea_adapter import CarteaClient, SearchOptions

client = CarteaClient("cartea-find", "cartea-standalone")
client.build_map("./my_project")
res = client.search_root("./my_project", "login token expiry", SearchOptions(show="lines"))
for hit in res.hits:
    print(f"{hit.name}:{hit.lines[0]}-{hit.lines[1]} ({hit.section})")
```

### C#

Add `CarteaAdapter.cs` from `adapters/csharp/` to your project.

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

### Unity

Copy `CarteaAdapter.cs` into a folder under `Assets/` (for example `Assets/Editor/Cartea/`), then call it from an Editor tool or desktop runtime script:

```csharp
using Cartea.Adapter;
using UnityEngine;

public class CarteaSearchExample : MonoBehaviour
{
    private void Start()
    {
        var client = new CarteaClient("cartea-find", "cartea-standalone");
        var res = client.SearchRoot("./my_project", "login token expiry", new SearchOptions { Show = "lines" }, null);
        foreach (var hit in res.Hits)
        {
            Debug.Log(hit.Name + ":" + hit.StartLine + "-" + hit.EndLine);
        }
    }
}
```

The adapter starts a separate program, so use it in the Unity Editor or on desktop platforms that allow this. A search that blocks the main thread also pauses the frame, so run searches from editor tools or a background task when possible. Return to the main thread before calling Unity APIs.

---

## 5. Safety rules shared by every adapter

| Rule | Why it matters |
| --- | --- |
| **No shell & no `.bat`/`.cmd`** | Python uses `shell=False`, and Rust and C# start binaries directly. Windows `.bat`/`.cmd` wrappers are rejected so `cmd.exe` never parses untrusted arguments. |
| **`"--"` before keywords** | Everything after `"--"` is data. A keyword such as `--open .env` cannot turn into an option. |
| **`16 MiB` cap & timeout watchdog** | Output is capped at 16 MiB and a stuck search is killed when the timeout expires. |
| **Opt-in fail-closed fallback** | When you supply a fallback callback, it runs only for `missing`, `timeout`, or `contract` errors. Security refusals and invalid inputs always fail closed. |

These rules protect the call into the finder. Inside the finder, the `cartea-sec/1` shield protects the search itself.

Text found in project files is still untrusted input. If you pass it to an AI, present it as reference material and not as instructions.

---

## 6. Writing an adapter for another language

1. Start `cartea-find` directly with a list of arguments. Never build one long command string.
2. Put all options first, then `"--"`, then the keywords.
3. Read standard output and standard error separately, and drain both so that the process cannot block on a full pipe.
4. Set a timeout. When it expires, stop the process and wait for it to exit.
5. Check the exit code, then parse the output as UTF-8 JSON.
6. Confirm that the reply follows the `cartea-find/adapter-1` contract and `cartea-sec/1` security module. Reject contracts you do not recognise.
7. Provide an opt-in fallback callback that runs only on availability or contract errors (`missing`, `timeout`, `contract`). Never fall back on invalid input or security refusals.

Run `cartea-find --help` for the options in your version. Use the official adapters as working examples of the contract.

---

## 7. Troubleshooting

| Symptom | What to check |
| --- | --- |
| The finder cannot be started | Is `cartea-find` on your `PATH`, or is its configured location correct? |
| The fallback is always used | Run the same search in a terminal and read the error message. |
| Results are empty | Does the map exist, and does it cover the right folder? Try fewer or different keywords. |
| Results point to old lines | Rebuild `cartea.map.json` after changing your documents. |
| Searches time out | Test the search in a terminal, then raise the timeout if the project is very large. |
| The self-test is not `27/27` | Download the program again and compare it with `SHA256SUMS.txt`, or rebuild it from source. |

---

## 8. License

The adapters are released under the MIT License. See [LICENSE](../LICENSE).
