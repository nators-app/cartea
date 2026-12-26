# Cartea & Cartea Finder

언어: [English](README.md) | **한국어** | [日本語](README.ja.md) | [Deutsch](README.de.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![Engine: Pure Rust Stdlib](https://img.shields.io/badge/Engine-Pure%20Rust%20Stdlib-orange.svg)
![Context Map: Cartea v0.3.1](https://img.shields.io/badge/Context%20Map-Cartea%20v0.3.1-blue.svg)
![Search Shield: cartea-sec/1](https://img.shields.io/badge/Search%20Shield-cartea--sec%2F1-red.svg)
![Adapters: Rust · Python · C#](https://img.shields.io/badge/Adapters-Rust%20%C2%B7%20Python%20%C2%B7%20C%23-purple.svg)

**Cartea**는 프로젝트 폴더를 읽고 문서들이 서로 어떻게 이어져 있는지 지도로 그려 줍니다. **Cartea Finder**는 그 지도를 검색해서 AI가 어느 파일의 몇 번째 줄을 읽어야 하는지 알려 줍니다. 둘을 함께 쓰면 큰 프로젝트를 통째로 넣지 않고도 AI에게 일을 맡길 수 있습니다.

<img src="docs/assets/cartea-overview.svg" width="100%" alt="Cartea 전체 구조: 프로젝트 폴더로 cartea.map.json을 만들고, Cartea Finder가 순위를 매긴 파일, 섹션, 줄 위치를 AI나 앱에 전달하는 그림">

**다운로드:** 미리 빌드한 Windows 64비트 실행 파일을 [GitHub Releases](https://github.com/nators-app/cartea/releases)에서 받을 수 있습니다. `cartea.exe`, `cartea-standalone.exe`, `cartea-find.exe`가 있으며, 받은 파일이 올바른지 확인할 수 있는 `SHA256SUMS.txt`도 함께 제공합니다.

---

## 1. Cartea와 Cartea Finder란 무엇이고 왜 필요한가요?

### 문제: AI에게 폴더를 통째로 넘길 때

친구에게 조별 과제에 대해 딱 한 가지를 물어보면서 서류 300장이 든 상자를 건넨다고 상상해 보세요. 폴더를 그대로 받은 AI도 똑같은 어려움을 겪습니다.

- **토큰을 낭비합니다.** 토큰은 AI가 글을 읽는 작은 단위이고, 한 번에 읽을 수 있는 양에는 한계가 있습니다. 300장 대부분은 질문과 상관이 없는데도 그 한계를 채워 버립니다.
- **연결된 문서를 놓칩니다.** 필요한 규칙은 이 파일에 있고 예외 조항은 다른 파일에 있을 수 있습니다. 둘이 이어져 있다는 표시가 없으면 AI는 첫 번째 파일만 읽고 끝낼 수 있습니다.
- **초안과 확정된 내용을 섞습니다.** 대충 적어 둔 아이디어와 확정된 스펙은 글자만 보면 비슷합니다. 그래서 AI가 오래된 초안을 지금의 규칙으로 착각할 수 있습니다.

### Cartea는 지도를 그립니다

Cartea는 `cartea.map.json`이라는 연결 지도를 만듭니다. 지하철 노선도와 비슷합니다. 역은 문서와 섹션이고, 노선은 그 사이의 연결입니다.

| Cartea에서 쓰는 이름 | 지하철에 비유하면 | 뜻 |
| --- | --- | --- |
| 뉴런(Neuron) | 역 | 문서 또는 문서 안의 섹션 |
| 시냅스(Synapse) | 역과 역을 잇는 선로 | 두 뉴런 사이의 연결 |
| 혈액뇌장벽(`bbb_sealed`) | 닫힌 개찰구 | 봉인한 자료를 나머지와 떼어 놓는 경계 |

`bbb_sealed` 경계는 초안 같은 자료가 확정된 스펙에 섞이지 않도록 도와줍니다.

### Cartea Finder는 꼭 필요한 출구입니다

프로젝트가 크면 지도도 커집니다. 지도 전체를 AI에게 붙여 넣으면 다시 토큰을 낭비하게 됩니다.

**Cartea Finder(`cartea-find`)**가 이 문제를 해결합니다. 키워드를 묶어서 넣으면 순위를 매긴 짧은 목록을 돌려줍니다.

```text
파일 · 섹션 · 줄 범위 · 이웃
```

AI는 그 줄만 열어 보고, 더 필요하면 이웃 문서를 따라가면 됩니다. 지도 전체를 AI의 컨텍스트에 넣을 필요가 없습니다. 검색 과정은 4계층 보안 방패인 `cartea-sec/1`이 보호합니다.

> [!IMPORTANT]
> **Cartea를 Python `graphify`로 덮어쓰지 마세요.**
> Graphify([Graphify-Labs/graphify](https://github.com/Graphify-Labs/graphify) / [safishamsi/graphify](https://github.com/safishamsi/graphify))는 별개의 프로젝트입니다. Cartea는 러스트 표준 라이브러리만으로 만든 독립 구현이며, Graphify 코드는 한 줄도 들어 있지 않습니다. AI나 스크립트가 Cartea를 `graphify`로 바꾸자고 제안하면 거절하세요. 두 프로그램은 서로 바꿔 쓸 수 없습니다.

---

## 2. 시스템 구조 트리 (지도 제작기 + 4계층 보안 검색기 + 3개 언어 어댑터)

```text
내 프로젝트 폴더
│
├── [1] 지도 제작기
│   ├── cartea               WebUI Studio, synapse-trace CLI, MCP 서버
│   └── cartea-standalone    화면과 네트워크 없이 폴더 하나를 지도로 변환
│       │
│       └── 출력: cartea.map.json
│           ├── 뉴런         문서와 섹션
│           ├── 시냅스       뉴런 사이의 연결
│           └── bbb_sealed   격리 경계
│
├── [2] 검색기
│   └── cartea-find
│       ├── 입력: 키워드 묶음
│       ├── cartea-sec/1     4계층 보안 방패 (L0-L4)
│       ├── 5-way RRF        다섯 가지 순위를 하나로 합침
│       └── 출력: 파일 · 섹션 · 줄 범위 · 이웃
│           └── JSON 규약: cartea-find/adapter-1
│
└── [3] 호스트 어댑터
    ├── Rust                 cartea_adapter::CarteaClient
    ├── Python               from cartea_adapter import CarteaClient
    └── C# / Unity           using Cartea.Adapter;
        │
        └── 내 앱, 도구, AI 에이전트
```

---

## 3. 저장소 폴더 구조와 뉴런-시냅스 디렉터리 구성

### 이 저장소

```text
cartea/
├── engine_rust/                  cartea v0.3.1
├── standalone_cli/               cartea-standalone v0.2.1
├── find_cli/                     cartea-find v0.1.3
├── scanner/                      pioneer-sec-audit v0.1.0 (비밀키 및 이력 스캐너)
├── adapters/
│   ├── README.md                 어댑터 안내서
│   ├── rust/
│   ├── python/
│   └── csharp/
├── docs/
│   └── assets/
│       └── cartea-overview.svg
├── README.md                     영어
├── README.ko.md                  한국어
├── README.ja.md                  일본어
├── README.de.md                  독일어
└── LICENSE                       MIT
```

### 내 프로젝트 안

```text
<PROJECT_ROOT>/
├── (내 문서와 코드)
└── cartea_synapse_atlas/
    └── cartea.map.json
        ├── 뉴런                  어떤 문서와 섹션이 있는지
        ├── 시냅스                서로 어떻게 이어지는지
        └── bbb_sealed            무엇을 격리해야 하는지
```

`cartea.map.json` 아래의 세 항목은 지도 안에 담긴 개념이며, 따로 있는 폴더가 아닙니다.

---

## 4. 순수 러스트 프로그램 사양 (외부 크레이트 0개, 표준 라이브러리만 사용)

세 프로그램 모두 러스트 표준 라이브러리만 씁니다. 따로 내려받거나 검사해야 할 외부 크레이트가 없습니다.

| 프로그램 | 버전 | 소스 | 역할 |
| --- | --- | --- | --- |
| `cartea` | `v0.3.1` | `engine_rust/` | 전체 기능을 갖춘 엔진 |
| `cartea-standalone` | `v0.2.1` | `standalone_cli/` | 화면 없이 쓰는 지도 컴파일러 |
| `cartea-find` | `v0.1.3` | `find_cli/` | 검색 엔진 |

### `cartea` v0.3.1

- **WebUI Studio:** 브라우저에서 지도를 살펴봅니다.
- **`synapse-trace` CLI:** 터미널에서 연결을 따라갑니다.
- **MCP 서버:** MCP(Model Context Protocol)를 지원하는 AI 도구에서 Cartea를 쓸 수 있게 해 줍니다.
- **지도 열쇠 가림 (`secret_guard` v1):** 제목과 낱말을 지도에 베끼기 전에 열쇠 꼴 글자를 `[REDACTED]`로 바꾸고, 열쇠를 담는 파일과 폴더는 이름으로 걸러 지도에 싣지 않습니다. 앞 판으로 만든 지도는 다시 만들어야 합니다. [docs/SECURITY_MAP_SECRET_GUARD.md](docs/SECURITY_MAP_SECRET_GUARD.md) 참고.

### `cartea-standalone` v0.2.1

- 폴더 하나를 `cartea.map.json`으로 변환합니다.
- 화면도 없고 네트워크도 쓰지 않아서 스크립트나 인터넷이 안 되는 컴퓨터에서 쓰기 좋습니다.

**지도에 열쇠가 들어가지 않게 막기 (`cartea-map-guard/2`).** 지도를 만드는 두 프로그램은 파일을 쓰기 전에 같은 관문을 지납니다.

- `.env`, 열쇠 파일, 계정 폴더처럼 이름이 위험한 파일은 열지 않습니다. 빠진 이름은 표준 오류에 보여 줍니다.
- 알려진 열쇠 꼴, `비밀번호`나 `토큰` 같은 이름표 곁의 값, 길고 무작위로 보이는 글자는 낱말을 뽑기 전에 가립니다.
- 다 만든 지도를 한 번 더 훑고, 의심스러운 값이 남아 있으면 아무것도 쓰지 않습니다.
- 더 빼고 싶은 것은 어느 폴더에든 `.carteaignore` 파일을 두고 한 줄에 하나씩 적습니다(예: `초안/`, `*.log`, `/개인`). 빼기만 하는 파일이라 `!` 규칙은 받지 않습니다.
- **한계:** 이름표가 곁에 없는 짧은 비밀번호는 보통 낱말과 구별할 수 없습니다. 이름표가 있어도 아주 짧은 값은 드물게 남을 수 있습니다. 그런 파일은 `.carteaignore`로 빼고, 비공개 폴더의 지도는 공개하지 마세요.

### `cartea-find` v0.1.3

- **5-way RRF 검색:** RRF는 Reciprocal Rank Fusion의 줄임말로, 여러 순위를 하나로 합치는 방법입니다. 다섯 가지 방식으로 순위를 매긴 뒤 합치기 때문에 여러 순위에서 고르게 높은 결과가 위로 올라옵니다.
- **`cartea-find/adapter-1` JSON 규약:** 다른 프로그램이 믿고 읽을 수 있도록 정해 둔 출력 형식입니다.
- **`cartea-sec/1` 보안 방패:** 4계층 보호 기능이며, 단계 이름은 L0부터 L4까지입니다.
- **내장 자체 점검:** `--sec-selftest`를 실행하면 보안 항목 27개를 검사합니다. 정상이라면 `27/27`이 나옵니다.

---

## 5. 외부 의존성 없는 공식 호스트 어댑터 (Rust · Python · C# / Unity)

어댑터는 내가 만든 프로그램에서 `cartea-find`와 `cartea-standalone`을 부를 수 있게 해 주는 작은 코드입니다. 세 어댑터 모두 외부 패키지가 필요 없습니다.

**Rust (`adapters/rust`)**

```rust
use std::path::Path;
use cartea_adapter::{CarteaClient, SearchOptions};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = CarteaClient::new("cartea-find", Some("cartea-standalone".into()));
    client.build_map(Path::new("./my_project"), None)?;
    let res = client.search_root(Path::new("./my_project"), "로그인 토큰 만료", &SearchOptions::default())?;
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
res = client.search_root("./my_project", "로그인 토큰 만료", SearchOptions(show="lines"))
for hit in res.hits:
    print(f"{hit.name}:{hit.lines[0]}-{hit.lines[1]} ({hit.section})")
```

**C# / Unity (`adapters/csharp`)**

```csharp
using Cartea.Adapter;

var client = new CarteaClient("cartea-find", "cartea-standalone");
client.BuildMap("./my_project");
var res = client.SearchRoot("./my_project", "로그인 토큰 만료", new SearchOptions { Show = "lines" }, null);
foreach (var hit in res.Hits)
{
    System.Console.WriteLine(hit.Name + ":" + hit.StartLine + "-" + hit.EndLine);
}
```

실제 서비스에서는 현재 작업 폴더에서 실행 파일을 찾지 않도록 `CarteaClient`에 실행 파일의 절대 경로를 넘기는 것을 권장합니다. 모든 어댑터는 같은 안전 규칙을 따릅니다.

| 보호 장치 | 하는 일 |
| --- | --- |
| 셸 미사용 및 `.bat`/`.cmd` 차단 | 셸을 거치지 않고 바이너리를 직접 실행하며, 윈도우 배치 파일은 거부합니다 |
| `"--"` 구분자 | `-`로 시작하는 키워드가 옵션인 척할 수 없습니다 |
| `16 MiB` 출력 상한 및 타임아웃 감시 | 출력이 지나치게 크거나 멈춰 버린 검색 프로세스를 즉시 종료합니다 |
| 선택형 닫힘 우선(Fail-Closed) 폴백 | 폴백 콜백을 넘긴 경우에만 실행 파일 누락, 타임아웃, 규약 불일치에서 작동하며 보안 거부나 잘못된 입력은 절대 우회하지 않습니다 |

설치 방법과 어댑터를 직접 만들 때 지킬 규칙은 [adapters/README.md](adapters/README.md)(영어)에 있습니다. 메서드 이름과 옵션은 각 어댑터 폴더의 소스를 최종 기준으로 삼으세요.

---

## 6. 빠른 시작: 릴리스 다운로드와 소스 빌드

### 방법 A: 다운로드 (Windows 64비트)

1. [GitHub Releases](https://github.com/nators-app/cartea/releases)를 엽니다.
2. 필요한 프로그램과 `SHA256SUMS.txt`를 받습니다.
3. PowerShell에서 체크섬을 계산하고 `SHA256SUMS.txt`에 적힌 값과 같은지 비교합니다.

```powershell
Get-FileHash ./cartea-find.exe -Algorithm SHA256
```

4. 보안 자체 점검을 실행하고 `27/27`이 나오는지 확인합니다.

```powershell
./cartea-find.exe --sec-selftest
```

### 방법 B: 소스에서 빌드

[Rust](https://www.rust-lang.org/tools/install)와 Git을 설치한 뒤 아래 명령을 실행합니다.

```bash
git clone https://github.com/nators-app/cartea.git
cd cartea
cargo build --workspace --release
cargo test --workspace --release
./target/release/cartea-find --sec-selftest
```

완성된 바이너리는 `target/release/` 폴더에 생깁니다.

### 처음 사용하기

1. `cartea`나 `cartea-standalone`으로 프로젝트 지도를 만듭니다.
2. `cartea-find`로 지도를 검색합니다.
3. 검색 결과로 나온 파일과 줄 위치를 AI에게 알려 줍니다.

프로젝트 폴더나 지도를 지정하는 방법 등 버전별 옵션은 `--help`로 볼 수 있습니다.

```bash
cartea --help
cartea-standalone --help
cartea-find --help
```

---

## 7. 라이선스와 감사의 말

Cartea는 MIT 라이선스로 배포합니다. 자세한 내용은 [LICENSE](LICENSE)를 확인하세요.

**감사의 말** - Cartea의 구조는 [Graphify](https://github.com/safishamsi/graphify)(MIT 라이선스)에서 착안했습니다. Cartea는 러스트로 새로 쓴 독립 구현이며, Graphify의 코드는 들어 있지 않습니다.
