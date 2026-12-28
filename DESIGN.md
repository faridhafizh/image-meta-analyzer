# DESIGN.md — Standar Engineering Referensi (Universal)

> **Versi:** 3.1.0 · **Terakhir diperbarui:** 2026-12-28
> **Pasangan wajib:** `AGENTS.md` (ringkasan operasional untuk AI coding agent).
> **Tujuan:** Menjaga kode di berbagai jenis repositori (Web, API, CLI, Mobile, Systems, Data/ML) tetap konsisten, aman, mudah dibaca, teruji, dan terasa seperti ditulis satu engineer profesional.

---

## Daftar Isi

0. Keyword Aturan & Prioritas
1. Filosofi Inti
2. Standar Global (Lintas Bahasa)
3. Struktur Repositori & Folder (Multi-Ekosistem)
4. Konvensi Penamaan
5. Standar per Bahasa & Domain
6. Arsitektur, Desain Fungsi & Kontrak Data
7. Komentar, Dokumentasi, Error Handling & Observabilitas
8. Testing & Quality Gates
9. Keamanan & Privasi
10. Dependency, Package Manager & Konfigurasi
11. Git, Branching & Commit
12. Tooling, CI/CD & Automasi
13. Lampiran Khusus: Notebook & Pipeline Data (Colab / ML / Media)
14. Definition of Done
15. Lampiran: Template Wajib

---

## 0. Keyword Aturan & Prioritas

| Keyword | Arti |
|---|---|
| **WAJIB** | Tidak boleh dilanggar. Pelanggaran = hasil ditolak. |
| **DILARANG** | Tidak boleh dilakukan, kecuali pengecualian yang tertulis pada aturan itu sendiri atau izin eksplisit user. |
| **DISARANKAN** | Default yang benar; boleh menyimpang jika ada alasan teknis yang jelas. |
| **BOLEH** | Opsional, sesuai konteks. |

**Urutan prioritas saat aturan bertabrakan:**
1. Instruksi eksplisit user pada task saat ini.
2. Konvensi yang sudah mapan dan konsisten di repo ini.
3. `AGENTS.md` dan dokumen ini (`DESIGN.md`).
4. Default model / pengetahuan umum.

---

## 1. Filosofi Inti

1. **Kode dibaca 10x lebih sering daripada ditulis.** Tulis untuk pembaca berikutnya.
2. **Profesional = membosankan dan bisa ditebak.** Masalah serupa menghasilkan pola serupa.
3. **KISS & YAGNI.** Solusi paling sederhana yang benar menang; jangan bangun abstraksi untuk kebutuhan yang belum ada.
4. **DRY dengan Rule of Three.** Duplikasi 2x masih boleh; duplikasi ke-3 WAJIB diekstrak.
5. **Explicit over implicit & Fail fast.** Validasi di boundary, gagal cepat dengan pesan jelas.
6. **Perubahan minimal (Surgical Changes).** Sentuh hanya file yang diperlukan task; jangan menyelipkan refactor massal di luar scope.

---

## 2. Standar Global (Lintas Bahasa)

| Aspek | Standar |
|---|---|
| Encoding / Line ending | UTF-8 tanpa BOM · LF (`\n`) · tepat satu newline di akhir file |
| Indentasi | 4 spasi (Python, Rust, Java/Kotlin, C#), 2 spasi (JS/TS/JSON/YAML/HTML/CSS/MD), Tab (`Makefile`, Go via `gofmt`) |
| Panjang baris | 88 (Python), 100 (TS/JS/Rust/Java/Kotlin/MD), tanpa batas kaku di Go (`gofmt`) |
| Bahasa artefak | **Inggris** untuk semua identifier, komentar, commit, error message, dan dok teknis |
| Waktu & tanggal | ISO 8601 UTC (`2026-12-19T08:30:00Z`); tanggal di nama file: `YYYY-MM-DD` |
| Versi & Commit | SemVer 2.0.0 · Conventional Commits 1.0.0 · Keep a Changelog |

---

## 3. Struktur Repositori & Folder (Multi-Ekosistem)

- Root repo HANYA untuk file meta/config, termasuk config tool yang memang harus di root (`vite.config.ts`, `build.rs`, `clippy.toml`) (`README.md`, manifest bahasa, `.gitignore`, `AGENTS.md`, `DESIGN.md`, `Makefile`, dst).
- DILARANG folder sampah: `misc/`, `stuff/`, `new/`, `final/`, `backup/`, `test123/`.
- DILARANG circular import. Data, model binary, build artifacts, dan output generated WAJIB masuk `.gitignore`.

### 3.1 Python (`src`-layout — Library / CLI / API)
```text
project-name/
├── src/project_name/
│   ├── __init__.py
│   ├── __main__.py        # entrypoint: python -m project_name
│   ├── config.py          # konfigurasi terpusat (env dibaca sekali di sini)
│   ├── core/              # logika domain murni, tanpa I/O
│   ├── services/          # orkestrasi use-case (I/O + domain)
│   ├── io/                # baca/tulis file, network, subprocess, db
│   └── utils/             # generik murni lintas domain (opsional)
├── tests/                 # mirror struktur src/
├── docs/adr/              # catatan keputusan arsitektur
├── .env.example
├── .editorconfig
├── .gitattributes
├── .gitignore
├── pyproject.toml
├── AGENTS.md
├── DESIGN.md
└── README.md
```

### 3.2 Web / TypeScript (Frontend / Fullstack)
```text
project-name/
├── src/
│   ├── app/               # routing / entrypoint framework
│   ├── features/          # grouped by feature (components/, hooks/, api.ts, types.ts)
│   ├── shared/            # komponen UI & util lintas feature
│   └── lib/               # klien eksternal (db, http, storage)
├── tests/
├── public/
├── package.json
└── tsconfig.json          # "strict": true
```

### 3.3 Go (Service / CLI)
```text
project-name/
├── cmd/<app-name>/        # entrypoint main.go tipis
├── internal/              # kode privat aplikasi (domain, service, repository/transport)
├── pkg/                   # library publik yang aman diimpor pihak luar (opsional)
├── api/                   # OpenAPI / Protobuf schema (opsional)
├── go.mod
└── go.sum
```

### 3.4 Rust (Service / CLI / Library)
```text
project-name/
├── src/
│   ├── main.rs            # entrypoint binary tipis
│   ├── lib.rs             # root module library
│   ├── config.rs
│   ├── domain/            # logika murni
│   └── adapters/          # I/O, db, http
├── tests/                 # integration tests; unit test tetap inline (#[cfg(test)])
├── clippy.toml
├── Cargo.toml
└── Cargo.lock
```

### 3.5 Monorepo (Multi-Service / Polyglot)
- Gunakan `apps/` untuk deployable services/frontend dan `packages/` untuk library bersama.
- Setiap app/package WAJIB memiliki manifest, test, dan batas dependensi yang jelas.

---

## 4. Konvensi Penamaan

- Semua nama dalam **bahasa Inggris**. Deskriptif, bisa diucapkan, bisa di-grep.
- DILARANG singkatan non-standar (yang boleh: `id`, `url`, `api`, `db`, `io`, `ctx`, `err` di Go).
- Fungsi = diawali **kata kerja** (`fetch_record`, `writeOutput`). Class/Struct = **kata benda** (hindari `Manager`/`Helper` tanpa konteks domain).
- Boolean = prefix `is_` / `has_` / `can_` / `should_` (TS/Go/Rust: `isReady`, `hasAccess`). Hindari nama negatif (`is_not_ready`).
- Koleksi = plural (`file_paths`, `items`). Satuan eksplisit di suffix (`_seconds`, `_ms`, `_bytes`, `_utc`, `_path`).

| Elemen | Python | TypeScript / JS | Go | Rust |
|---|---|---|---|---|
| File / folder | `snake_case` | `kebab-case` (`PascalCase.tsx` utk React) | `snake_case` | `snake_case` |
| Class / Struct / Type | `PascalCase` | `PascalCase` | `PascalCase` (export) / `camelCase` | `PascalCase` |
| Fungsi / variabel | `snake_case` | `camelCase` | `PascalCase` (export) / `camelCase` | `snake_case` |
| Konstanta / env var | `UPPER_SNAKE` | `UPPER_SNAKE` | `PascalCase` / `UPPER_SNAKE` (env) | `UPPER_SNAKE` |
| Test | `test_<unit>_<scenario>` | `*.test.ts` | `Test<Unit>_<Scenario>` (`*_test.go`) | `#[test] fn <unit>_<scenario>` |
| Branch git | `kebab-case` | `kebab-case` | `kebab-case` | `kebab-case` |

---

## 5. Standar per Bahasa & Domain

### 5.1 Python
- WAJIB PEP 8, PEP 257 (Google-style docstring), PEP 484 (type hints pada semua fungsi publik beserta return type).
- WAJIB `pathlib.Path`, f-string, `with` context manager, `dataclass` / `pydantic` untuk data terstruktur lintas modul.
- WAJIB guard `if __name__ == "__main__":` untuk script yang bisa dieksekusi.
- DILARANG mutable default arg (`def f(x=[])`), wildcard import (`from x import *`), dan `print()` di kode library (output CLI di entrypoint BOLEH).

### 5.2 TypeScript / JavaScript
- WAJIB `strict: true`. DILARANG `any`; gunakan `unknown` + type narrowing / schema validator (`zod`).
- WAJIB `const` secara default, `===`/`!==`, `async/await`, explicit return type pada fungsi yang di-export.
- Prefer named exports kecuali framework mewajibkan default export.

### 5.3 Go
- WAJIB lolos `gofmt` dan `go vet`.
- WAJIB oper `context.Context` sebagai parameter pertama pada fungsi I/O atau operasi yang bisa dibatalkan.
- WAJIB bungkus error dengan konteks (`fmt.Errorf("load config: %w", err)`). DILARANG mengabaikan error (`_ = ...`) tanpa alasan eksplisit.

### 5.4 Rust
- WAJIB lolos `cargo fmt` dan `cargo clippy -- -D warnings`.
- Gunakan `Result<T, E>` dan `Option<T>`. DILARANG `.unwrap()` / `.expect()` di kode produksi. `.expect()` BOLEH hanya untuk invariant yang terbukti, dengan pesan yang menjelaskan invariant tersebut. Di test, keduanya BOLEH (lihat template 15.7).
- DILARANG blok `unsafe` tanpa komentar `// SAFETY:` yang menjelaskan kenapa aman.

### 5.5 SQL & Database
- Keyword UPPERCASE, identifier `snake_case`, WAJIB parameterized query (DILARANG string concatenation untuk query).
- Setiap perubahan skema WAJIB berupa file migrasi bernomor/timestamped yang dijalankan dan dilacak oleh migration tool. DILARANG mengubah migrasi yang sudah pernah diterapkan; buat migrasi baru.

### 5.6 Shell Scripting
- WAJIB `set -euo pipefail`, quote semua variabel (`"$path"`), lolos `shellcheck`.

### 5.7 Backend / API Contract
- Endpoint RESTful menggunakan kata benda jamak (`/v1/users/{id}`).
- Gunakan status code HTTP yang tepat (`200`, `201`, `204`, `400`, `401`, `403`, `404`, `409`, `422`, `429`, `500`).
- Respons error konsisten: pilih satu format per API, yaitu RFC 9457 (`application/problem+json`: `type`, `title`, `status`, `detail`, `instance`) **atau** envelope `{ "error": { "code", "message", "details" } }`, tanpa membocorkan stack trace ke client.

### 5.8 Frontend / UI
- WAJIB menangani state: `loading`, `empty`, `error`, dan `success`.
- WAJIB memperhatikan aksesibilitas dasar (semantic HTML, label form, keyboard navigation, kontras warna).

---

## 6. Arsitektur, Desain Fungsi & Kontrak Data

- **Layering:** `entrypoint/transport → services/use-cases → core/domain ← io/adapters`. `core/` DILARANG mengimpor `io/`.
- **Konfigurasi:** Dibaca dan divalidasi **sekali** saat startup (`config`), lalu dioper sebagai parameter/dependency.
- **Guard Clause:** WAJIB early return untuk menghindari nesting dalam.
- **Magic Number:** WAJIB dijadikan konstanta bernama (`MAX_RETRIES = 3`, `REQUEST_TIMEOUT_SECONDS = 15`).
- **Concurrency:** Hindari shared mutable state. Gunakan timeout dan cancellation context di setiap goroutine/task/promise.

**Guideline ukuran (DISARANKAN — bukan batas kaku):**
- Fungsi idealnya ≤ 50 baris, parameter ≤ 4 (jika lebih, pertimbangkan struct/dataclass/options object), nesting ≤ 3, file ≤ 400 baris.
- *Pengecualian:* Jangan memecah fungsi secara paksa atau membuat abstraksi tak perlu jika justru membuat alur logika lebih sulit diikuti.

---

## 7. Komentar, Dokumentasi, Error Handling & Observabilitas

- **Komentar:** Jelaskan **WHY**, bukan WHAT. Hapus commented-out code. `TODO` wajib berformat `TODO(owner): alasan`.
- **Docstring:** Google style (Python), TSDoc (TS), doc comment standar (Go/Rust) pada modul, class/struct, dan fungsi publik. (Opsional untuk `tests/`).
- **Error Handling:**
  - DILARANG menelan error (`except: pass`, `catch {}`).
  - Tangkap exception/error spesifik; gunakan error chaining (`raise DomainError(...) from exc`).
  - Pesan error WAJIB actionable (apa yang gagal + konteks/input mana).
  - WAJIB timeout pada operasi network/subprocess. Retry hanya untuk error transien dengan exponential backoff, jitter, & batas maksimum.
- **Observabilitas & Logging:**
  - Gunakan logger terstruktur (`JSON` di production, human-readable di dev) dengan level `DEBUG`, `INFO`, `WARNING`, `ERROR`.
  - Sertakan `request_id` / `trace_id` untuk alur antar-layanan.
  - DILARANG log secret, token, password, atau PII (data pribadi sensitif).

---

## 8. Testing & Quality Gates

- Framework: `pytest` (Python), `vitest`/`jest` (TS), `go test` (Go), `cargo test` (Rust). Pola **AAA** (Arrange–Act–Assert).
- **Piramida Testing:** Mayoritas Unit Test (cepat, terisolasi), secukupnya Integration Test (DB/API/IO), sedikit E2E Test (alur kritis).
- **Deterministik:** Seed random, mock external network call, DILARANG `sleep` sebagai sinkronisasi.
- Gunakan table-driven / `parametrize` test untuk variasi input. Bug fix WAJIB disertai regression test.
- Target coverage ≥ 80% pada logika inti; DILARANG test palsu (`assert True`).

**4 Quality Gates:** (1) Formatter tanpa diff, (2) Linter nol error, (3) Type checker/compiler nol error, (4) Test suite hijau.

---

## 9. Keamanan & Privasi

- DILARANG secret di kode, notebook, atau git history. Gunakan env / secret manager.
- Validasi dan sanitasi semua input eksternal di boundary (termasuk ukuran payload & rate limit untuk API).
- `subprocess` / `exec`: WAJIB list argumen; DILARANG `shell=True` dengan interpolasi string.
- Path dari input eksternal WAJIB di-resolve dan diverifikasi masih di dalam base directory yang diizinkan (anti path traversal).
- Gunakan `tempfile` untuk file sementara. HTTPS/TLS saja; DILARANG menonaktifkan verifikasi sertifikat.
- Terapkan prinsip *least privilege* untuk hak akses database, API key, dan container user.

---

## 10. Dependency, Package Manager & Konfigurasi

- Satu manifest per ekosistem (`pyproject.toml`, `package.json`, `go.mod`, `Cargo.toml`). Commit lockfile.
- WAJIB gunakan package manager yang sesuai lockfile repo (`uv`, `poetry`, `npm`, `pnpm`, `go`, `cargo`). DILARANG install global liar.
- Dev dependency dipisah dari runtime dependency.
- Verifikasi nama package benar-benar ada di registry sebelum digunakan (anti-halusinasi & anti-typosquatting).
- Semua path relatif terhadap satu `BASE_DIR` / working directory yang dapat dikonfigurasi.

---

## 11. Git, Branching & Commit

- **Conventional Commits:** `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `perf`, `build`, `ci`, `style`, `revert`. Breaking change ditandai `!` atau footer `BREAKING CHANGE:`.
- Subject ≤ 72 karakter, imperative mood, bahasa Inggris, tanpa titik akhir.
- Commit atomik: satu perubahan logis per commit.
- Branch naming: `feat/<slug>`, `fix/<slug>`, `chore/<slug>`.
- DILARANG commit: data mentah, model binary, build output, `.env`, `node_modules/`, `__pycache__/`, `.venv/`.

---

## 12. Tooling, CI/CD & Automasi

- Gunakan `Makefile` atau task runner standar sebagai antarmuka tunggal untuk developer dan CI/CD.
- Pipeline CI minimal WAJIB menjalankan 4 Quality Gates (format check, lint, typecheck/build, test) pada setiap Pull Request.

Contoh untuk Python + `uv` (indentasi resep WAJIB Tab). Ganti perintahnya sesuai ekosistem. CI menjalankan `make check`, yang tidak mengubah file.

```makefile
.PHONY: setup format lint typecheck test check

setup:     ## install dependencies
	uv sync

format:    ## fix lint issues and format all code
	uv run ruff check --fix .
	uv run ruff format .

lint:      ## verify formatting and lint rules
	uv run ruff format --check .
	uv run ruff check .

typecheck: ## run static type checker
	uv run mypy src

test:      ## run test suite
	uv run pytest -q

check: lint typecheck test ## run all quality gates
```

---

## 13. Lampiran Khusus: Notebook & Pipeline Data (Colab / ML / Media)

> *Berlaku HANYA untuk repositori data science, ML, Colab, atau pipeline pemrosesan media.*

### 13.1 Notebook
- Notebook = **orkestrasi + narasi** (< 200 baris idealnya). Logika reusable tinggal di `src/`.
- **Restart & Run All WAJIB berhasil** dari nol tanpa hidden state.
- Urutan cell baku: `Setup (install pinned)` → `Config (BASE_DIR & env)` → `Import src/` → `Run` → `Export`.
- Secret via `userdata` (Colab) / env. DILARANG hardcode `/content/...`.

### 13.2 Pipeline
- Stage baku: **ingest → validate → process → export**.
- WAJIB idempoten & resumable (checkpoint per item; kegagalan di item #57 tidak menghapus hasil item #1–56).
- `data/raw/` immutable. Output final ke `data/processed/` dengan nama file deterministik & slugified (`{source_id}_{variant}_{YYYY-MM-DD}.ext`).
- Untuk output Markdown hasil generasi pipeline, DISARANKAN menyertakan YAML front matter (`source_id`, `model`, `created_utc`).

---

## 14. Definition of Done

- [ ] Struktur folder & penamaan mengikuti `AGENTS.md` / `DESIGN.md`.
- [ ] Quality gates (format, lint, typecheck/build, test) lolos — atau keterbatasan runtime dilaporkan jujur.
- [ ] Tidak ada placeholder, dead code, debug print, secret, atau absolute path hardcode.
- [ ] Edge case dan error path kritis sudah ditangani & dites.
- [ ] `README.md` / `.env.example` / docstring diperbarui jika perilaku atau konfigurasi berubah.
- [ ] Penyimpangan dari standar (jika ada) dilaporkan secara eksplisit.

---

## 15. Lampiran: Template Wajib

### 15.1 `.editorconfig`
```ini
root = true

[*]
charset = utf-8
end_of_line = lf
insert_final_newline = true
trim_trailing_whitespace = true
indent_style = space
indent_size = 4

[*.{js,ts,jsx,tsx,json,yml,yaml,html,css,md}]
indent_size = 2

[*.go]
indent_style = tab

[Makefile]
indent_style = tab
```

### 15.2 `.gitattributes`
```text
* text=auto eol=lf
*.png binary
*.jpg binary
*.mp3 binary
*.wav binary
*.pdf binary
*.bin binary
```

### 15.3 `.gitignore` (Dasar Universal)
```gitignore
# Environment & Secrets
.env
.env.*
!.env.example

# OS & Editor
.DS_Store
Thumbs.db
.vscode/
.idea/

# Python
*.egg-info/
coverage/
.coverage
__pycache__/
*.py[cod]
.venv/
.pytest_cache/
.ruff_cache/
.mypy_cache/

# Node / Web
node_modules/
dist/
build/
.next/

# Go / Rust
/bin/
/target/

# Data & Logs
logs/
*.log
data/raw/
data/interim/
data/processed/
```

### 15.4 `pyproject.toml` (Python Minimal)
```toml
[project]
name = "project-name"
version = "0.1.0"
requires-python = ">=3.11"
dependencies = []

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"

[dependency-groups]
dev = ["ruff>=0.5", "mypy>=1.10", "pytest>=8"]

[tool.ruff]
line-length = 88
target-version = "py311"

[tool.ruff.lint]
select = ["E", "F", "I", "UP", "B", "SIM"]

[tool.mypy]
strict = true

[tool.pytest.ini_options]
testpaths = ["tests"]
```

### 15.5 `tsconfig.json` (TypeScript Minimal)

Untuk proyek yang memakai bundler. Untuk Node.js tanpa bundler, gunakan `"module"` dan `"moduleResolution": "NodeNext"`.

```json
{
  "compilerOptions": {
    "target": "ES2022",
    "module": "ESNext",
    "moduleResolution": "bundler",
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "noEmit": true,
    "skipLibCheck": true,
    "esModuleInterop": true
  },
  "include": ["src", "tests"]
}
```

### 15.6 Template ADR (`docs/adr/0001-title.md`)
```markdown
# ADR-0001: Decision Title
Status: Accepted | Date: 2026-12-19

## Context
Masalah dan batasan yang memicu keputusan ini.

## Decision
Keputusan yang diambil dalam 1–2 kalimat tegas.

## Consequences
Konsekuensi positif, negatif, dan trade-off.
```

### 15.7 Rust: lint anti-`unwrap`

Tambahkan ke `Cargo.toml`:
```toml
[lints.clippy]
unwrap_used = "deny"
```

`clippy.toml` di root:
```toml
allow-unwrap-in-tests = true
```

---

## Changelog

### 3.1.0 - 2026-12-28
- Perbaikan template `pyproject.toml` (build system, dev dependency group) dan `Makefile`.
- Penyelarasan aturan Rust, migrasi SQL, format error API, dan definisi DILARANG.
- Penambahan template lint Rust.
