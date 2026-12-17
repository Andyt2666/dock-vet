# dock-vet

**Zero-dependency static Dockerfile, Compose, BuildKit Stage-DAG, and build-context forensic auditor.**  
**零外部依赖的 Dockerfile、Docker Compose、BuildKit 多阶段依赖图（Stage-DAG）与构建上下文（Build Context）静态安全与性能审计引擎。**

[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Runtime Dependencies](https://img.shields.io/badge/dependencies-zero%20stdlib-brightgreen.svg)](#installation--quick-start)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

---

## Motivation & Overview / 项目背景与定位

Container build pipelines frequently suffer from silent security risks, cache invalidation, and image bloat:
- Running containers as `root`, baking credentials into `ENV`/`ARG`/`RUN`, mounting `/var/run/docker.sock`, or using `privileged: true` in Compose.
- Placing `COPY . .` ahead of `pip install` / `npm ci` / `apt-get install`, causing every source edit to bust the dependency cache across downstream stages.
- Forgetting `.dockerignore` (or miswriting negation rules), silently uploading `.git`, `node_modules`, `.venv`, and `.env` secrets into the Docker daemon context.
- Leaving unreachable build stages or installing `gcc`/`build-essential` directly in the final runtime stage.

`dock-vet` solves these in a **100% Python standard-library** package (no `PyYAML`, no Docker daemon required) with **51 deterministic rules** across **7 categories** (`SEC`, `SUP`, `CAC`, `BLT`, `COR`, `CMP`, `CTX`), BuildKit Stage-DAG analysis, `.dockerignore` simulation, and **5 report formats** (`terminal`, `json`, `markdown`, `sarif`, `html`).

---

## Key Features / 核心特性

1. **Lossless Dockerfile / Containerfile AST Parser (`dockerfile_parser.py`)**
   - Supports `# syntax=...` and `# escape=\` / `` ` `` parser directives, multi-line continuations with inline comments, BuildKit heredocs (`RUN <<EOF`, `RUN <<-EOF`, `COPY <<EOF`), JSON exec form vs shell form, and `--mount=type=cache|secret|bind,...` flags.
   - Tracks global vs stage-scoped `ARG`, `USER` inheritance across `FROM <stage>`, and inline suppressions (`# dock-vet: ignore=RULE_ID`, `# dock-vet: ignore-file=RULE_ID`).

2. **POSIX Shell Tokenizer & Package-Manager Analyzer (`shell_ast.py`)**
   - Splits `RUN` scripts across `&&`, `||`, `;`, `|`, and quotes to inspect `apt-get`/`apt`, `apk`, `pip`/`uv`, `conda`/`mamba`, `npm`/`yarn`/`pnpm`, `go`, `cargo`, `curl|sh`, `sudo`, `chmod 777`, TLS bypass flags, and embedded secrets.

3. **BuildKit Multi-Stage DAG & Cache-Invalidation Blast Radius (`dag.py`)**
   - Builds the directed dependency graph across `FROM <stage>`, `COPY --from=<stage|image>`, and `--mount=...,from=<stage>`.
   - Detects cyclic stage dependencies, undefined stage references, and unreachable dead stages (with `--target` support).
   - Computes the **Cache-Invalidation Blast Radius** for every `COPY`/`ADD` layer, flagging broad copies (`COPY . .`) placed upstream of dependency installation.

4. **Exact `.dockerignore` Matcher & Build-Context Scanner (`dockerignore.py`)**
   - Implements Docker `.dockerignore` matching semantics (`**`, `*`, `?`, `[abc]`, `!` negation overrides) with negation-safe directory pruning.
   - Audits the build context for missing `.dockerignore`, unignored `.env`/`.pem`/`.key` secrets, `.git`/`__pycache__`/`node_modules`/`.venv` bloat, and `>10 MiB` files, emitting concrete `.dockerignore` recommendations.

5. **Pure-Python YAML 1.2 Parser & Compose Auditor (`yaml_mini.py`, `rules_compose.py`)**
   - Parses `compose.yaml` / `docker-compose.yml` without `PyYAML` — supporting anchors (`&x`), aliases (`*x`), merge keys (`<<: *x`), flow sequences/maps, multiline block scalars (`|`, `>`), and exact line-number tracking.
   - Checks `privileged`, dangerous Linux `cap_add`, host namespaces, `docker.sock` mounts, sensitive host bind paths, hardcoded secrets, missing resource limits / `healthcheck` / `no-new-privileges`, `0.0.0.0` DB port exposure, and circular `depends_on` graphs.

6. **5 Output Formats & CI Integration (`reporters.py`)**
   - **Terminal**: Colorized summary with 0–100 health score, `A`–`F` grade, Stage DAG edges, and remediation tips.
   - **JSON**: Complete machine-readable AST/DAG/context/findings payload.
   - **Markdown**: Ready for GitHub PR comments and CI job summaries.
   - **SARIF 2.1.0**: Direct upload to GitHub Code Scanning.
   - **Interactive HTML**: Single-file dark-mode dashboard with **inline SVG Stage-DAG** visualization and live severity/text filtering.

---

## Directory Structure / 目录结构

```text
dock-vet/
├── .gitignore
├── LICENSE
├── README.md
├── environment.yml
├── pyproject.toml
├── src/
│   └── dock_vet/
│       ├── __init__.py
│       ├── __main__.py
│       ├── cli.py                # CLI subcommands: scan, context, graph, rules, explain
│       ├── dag.py                # BuildKit Stage-DAG & cache-invalidation blast radius
│       ├── dockerignore.py       # .dockerignore matcher & build-context bloat/secret scanner
│       ├── dockerfile_parser.py  # Lossless Dockerfile AST parser (directives, heredocs, mounts)
│       ├── engine.py             # Unified discovery, suppressions, scoring & orchestration
│       ├── models.py             # Strongly typed dataclasses & severity/category enums
│       ├── reporters.py          # Terminal, JSON, Markdown, SARIF 2.1.0, HTML+SVG formatters
│       ├── rules_compose.py      # 13 Docker Compose security & reliability rules (DV-CMP-*)
│       ├── rules_dockerfile.py   # 35 Dockerfile rules (DV-SEC/SUP/CAC/BLT/COR-*)
│       ├── shell_ast.py          # POSIX shell splitter & package-manager analyzer
│       └── yaml_mini.py          # Pure-Python YAML 1.2 subset parser with line map
└── tests/
    ├── test_cli.py
    ├── test_dag.py
    ├── test_dockerfile_parser.py
    ├── test_dockerignore_context.py
    ├── test_engine_reporters.py
    ├── test_rules_dockerfile.py
    ├── test_shell_ast.py
    └── test_yaml_compose.py
```

---

## Installation & Quick Start / 安装与快速开始

### Option 1: Conda Environment (Recommended)

```bash
conda env create -f environment.yml
conda activate dock-vet
pip install -e . --no-deps
```

### Option 2: Direct Editable Install / Run from Source

```bash
pip install -e .
# Or without installing:
PYTHONPATH=src python -m dock_vet scan .
```

---

## Usage Examples / 使用示例

### 1. Audit an entire project directory (Dockerfiles + Compose + Build Context)

```bash
dock-vet scan .
```

Export an interactive HTML report with SVG Stage DAGs, or SARIF 2.1.0 for CI:

```bash
dock-vet scan . --format html -o dock-vet-report.html
dock-vet scan . --format sarif -o dock-vet-report.sarif --fail-on HIGH
```

Target a specific BuildKit stage and filter noise:

```bash
dock-vet scan ./Dockerfile --target runtime --ignore DV-SUP-002,DV-COR-009 --min-severity LOW
```

### 2. Inspect BuildKit Stage DAG & Cache-Invalidation Blast Radius

```bash
dock-vet graph ./Dockerfile
dock-vet graph ./Dockerfile --target builder --format json
```

### 3. Audit Build Context & `.dockerignore` Coverage

```bash
dock-vet context .
dock-vet context . --format json
```

### 4. Browse & Explain Built-in Rules (51 Rules)

```bash
dock-vet rules
dock-vet explain DV-CAC-001
```

### 5. Inline Suppressions / 行内忽略规则

In a `Dockerfile`:

```dockerfile
# dock-vet: ignore-file=DV-SUP-002
FROM python:3.13.5-slim

# dock-vet: ignore=DV-COR-001
CMD python -m my_service
```

In a `compose.yaml`:

```yaml
services:
  worker:
    # dock-vet: ignore=DV-CMP-008
    image: python:3.13.5-slim
```

### 6. Python API Usage

```python
from dock_vet import Severity, audit_target

result = audit_target(".", min_severity=Severity.LOW)
print(f"Score: {result.score}/100 (Grade {result.grade})")
for finding in result.findings:
    print(finding.rule_id, finding.file_path, finding.start_line, finding.message)
```

---

## Testing / 运行测试

```bash
pytest -v
```

All 19 test suites cover Dockerfile directives/heredocs, POSIX shell splitting, BuildKit Stage-DAG reachability & cycles, `.dockerignore` globs & negations, pure-Python YAML anchors/merges, Compose rules, Dockerfile security/cache/bloat rules, all 5 output reporters, and CLI exit codes.

---

## License / 开源协议

[MIT License](LICENSE) © 2026 Andyt2666
