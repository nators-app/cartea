# Cartea & Cartea Finder

Sprache: [English](README.md) | [한국어](README.ko.md) | [日本語](README.ja.md) | **Deutsch**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Engine: Pure Rust Stdlib](https://img.shields.io/badge/Engine-Pure%20Rust%20Stdlib-orange.svg)
![Context Map: Cartea v0.3.1](https://img.shields.io/badge/Context%20Map-Cartea%20v0.3.1-blue.svg)
![Search Shield: cartea-sec/1](https://img.shields.io/badge/Search%20Shield-cartea--sec%2F1-red.svg)
![Adapters: Rust · Python · C#](https://img.shields.io/badge/Adapters-Rust%20%C2%B7%20Python%20%C2%B7%20C%23-purple.svg)

**Cartea** erstellt eine Karte der Struktur deines Projekts. Mit dem zugehörigen **Cartea Finder** durchsuchst du diese Karte und findest die benötigten Informationen. Die Programme sind ausschließlich mit der Rust-Standardbibliothek geschrieben.

<img src="docs/assets/cartea-overview.svg" width="100%" alt="Cartea im Überblick: Karte erstellen, mit Cartea Finder suchen, Schutz durch cartea-sec/1">

**Download:** [GitHub Releases](https://github.com/nators-app/cartea/releases)

---

## 1. Was sind Cartea und Cartea Finder?

Je mehr Dateien ein Projekt enthält, desto schwerer ist zu erkennen, wo etwas liegt und was zusammengehört. Cartea löst dieses Problem mit drei Bausteinen:

| Aufgabe | Zuständig | Beschreibung |
|---|---|---|
| Karte erstellen | Cartea | Liest das Projekt ein und hält Elemente und ihre Verbindungen in einer Karte fest. |
| Suchausgang | Cartea Finder (`cartea-find`) | Durchsucht die fertige Karte und gibt die benötigten Informationen aus. |
| Sicherheit | `cartea-sec/1` | Schützt Suche und Ausgabe mit einem vierschichtigen Sicherheitsschild. |

### Drei Wege, Cartea auf deinem Computer zu nutzen

1. **Fertige Programme verwenden:** Lade unter [Releases](https://github.com/nators-app/cartea/releases) die passende Datei für dein System herunter.
2. **Aus dem Quellcode bauen:** Installiere die Rust-Toolchain und folge den Schritten in [Abschnitt 6](#6-build-und-selbsttest).
3. **In eigene Programme einbinden:** Nutze die Adapter für Rust, Python oder C# aus [Abschnitt 5](#5-offizielle-adapter).

> [!IMPORTANT]
> **Überschreibe Cartea nicht mit dem Python-Programm `graphify`.** Es handelt sich um zwei verschiedene Programme. Ersetze weder die ausführbaren Dateien von Cartea noch die damit erstellten Karten durch `graphify` oder dessen Ausgabe. Wenn du beide verwendest, nutze getrennte Installations- und Ausgabeordner.

---

## 2. Systemarchitektur

```text
Cartea
|-- cartea             v0.3.1   Haupt-Engine zum Erstellen der Karte
|-- cartea-standalone  v0.2.1   Eigenständige CLI
|-- cartea-find        v0.1.3   Cartea Finder zum Durchsuchen der Karte
|-- adapters
|   |-- rust                    Adapter für Rust
|   |-- python                  Adapter für Python
|   `-- csharp                  Adapter für C# / Unity
`-- scanner                     Geheimnis- und Git-Verlaufs-Scanner (pioneer-sec-audit)
```

Die Programme werden unabhängig voneinander versioniert. Unterschiedliche Versionsnummern sind daher normal.

---

## 3. Repository-Struktur und Neuron-Synapsen-Layout

```text
cartea/
|-- engine_rust/        Quellcode von cartea
|-- standalone_cli/     Quellcode von cartea-standalone
|-- find_cli/           Quellcode von cartea-find
|-- adapters/
|   |-- rust/
|   |-- python/
|   `-- csharp/
|-- scanner/            Geheimnis-Scanner (pioneer-sec-audit)
|-- docs/
|   `-- assets/         Grafiken
|-- README.md
|-- README.ko.md
|-- README.ja.md
|-- README.de.md
`-- LICENSE
```

Cartea betrachtet einzelne Einheiten als Neuronen und die Verbindungen dazwischen als Synapsen. Präfixe im Namen unterscheiden die Bereiche:

| Präfix | Status | Umgang |
|---|---|---|
| `s-*` | Normal | Nicht versiegelter Bereich. |
| `m-*` | Normal | Nicht versiegelter Bereich. |
| `q-*` | `bbb_sealed` | Versiegelter Bereich. Nicht mit normalen Bereichen vermischen und die Versiegelung nicht von Hand entfernen. |

---

## 4. Spezifikation der Rust-Programme

Alle drei Programme verwenden nur die Rust-Standardbibliothek und benötigen keine externen Crates.

| Quellcode | Befehl | Version | Zweck |
|---|---|---|---|
| `engine_rust` | `cartea` | v0.3.1 | Karte erstellen |
| `standalone_cli` | `cartea-standalone` | v0.2.1 | Nutzung als eigenständige CLI |
| `find_cli` | `cartea-find` | v0.1.3 | Karte durchsuchen |

Die verfügbaren Argumente findest du in der Hilfe und im Quellcode des jeweiligen Programms.

---

### Schutz vor Geheimnissen in der Karte (`cartea-map-guard/2`)

Vor dem Erstellen der Karte werden `.env`- und Schlüsseldateien ausgelassen und Werte maskiert, die wie Schlüssel oder Passwörter aussehen. Direkt vor dem Schreiben wird erneut geprüft; bleibt ein verdächtiger Wert übrig, wird nichts geschrieben. Weitere Ausnahmen stehen zeilenweise in `.carteaignore` (z. B. `drafts/`, `*.log`).

**Grenze:** Ein kurzes Passwort ohne Bezeichnung daneben wird nicht erkannt. Solche Dateien bitte über `.carteaignore` ausschließen.

---

## 5. Offizielle Adapter

Die offiziellen Adapter kommen ohne externe Pakete aus.

| Sprache | Ordner |
|---|---|
| Rust | [`adapters/rust`](adapters/rust) |
| Python | [`adapters/python`](adapters/python) |
| C# / Unity | [`adapters/csharp`](adapters/csharp) |

Die folgenden Minimalbeispiele zeigen, wie die offiziellen Adapter (`CarteaClient`) eine Projektkarte erstellen und durchsuchen. Übergebe im Produktivbetrieb absolute Dateipfade zu `cartea-find` und `cartea-standalone`, damit das Betriebssystem keine Programme aus dem aktuellen Arbeitsverzeichnis startet.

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

Dieser Code ist für Desktop-Umgebungen oder den Unity-Editor gedacht, in denen externe Prozesse gestartet werden können.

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

## 6. Build und Selbsttest

### Build

Benötigt werden Rust und Cargo.

```bash
git clone https://github.com/nators-app/cartea.git
cd cartea

cargo build --workspace --release
cargo test --workspace --release
```

### Sicherheits-Selbsttest

`cartea-find --sec-selftest` prüft die 27 Schutzfunktionen von `cartea-sec/1`.

```bash
cargo run --release --manifest-path find_cli/Cargo.toml -- --sec-selftest
```

Wenn ein Test fehlschlägt, verwende diesen Build nicht und prüfe die Ausgabe.

---

## 7. Lizenz und Danksagung

Cartea steht unter der [MIT-Lizenz](LICENSE).

**Danksagung** - Die Struktur von Cartea ist von [Graphify](https://github.com/safishamsi/graphify) (MIT-Lizenz) inspiriert. Cartea ist eine unabhängige Rust-Implementierung und enthält keinen Graphify-Code.
