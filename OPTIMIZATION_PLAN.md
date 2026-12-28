# Rencana Optimasi Ukuran & Performa — image-meta-analyzer

Status: **implemented** (2026-12-28) — see "Results" at the end of this document.
Ditulis setelah analisa kode pada 2026-12-28.

## Keputusan yang disepakati

| Aspek | Keputusan |
|---|---|
| Prioritas | Seimbang: ukuran turun besar tanpa korban kecepatan terasa |
| Agresivitas | Agresif, Fase 1–3 (termasuk header parser manual menggantikan crate `image` di build default) |
| Fitur/format yang dipotong | **Tidak ada** — semua format (JPEG/PNG/GIF/WEBP/TIFF/BMP/HEIC/JPEG2000) dan hash SHA-256+MD5 tetap di build default |
| Scope saat ini | Dokumen rencana ini saja; implementasi menunggu review |

## Analisa awal (fakta dari kode)

- Rust CLI, 6 file di `src/` (±2.780 baris): `analyzer.rs` 1.022, `security.rs` 992,
  `ai.rs` 283, `report.rs` 232, `main.rs` 209, `hash.rs` 45.
- `Cargo.lock` berisi 202 packages (termasuk deps transitif `tract-onnx`).
  `cargo tree --depth 1` (default): chrono, clap 4.6, colored 2.2, hex, humansize,
  image 0.25.10, kamadak-exif, md-5, rayon, regex 1.13, serde, serde_json, sha2.
  Dengan `--features ai` hanya bertambah `tract-onnx 0.23.11` — pemisahan ini sudah benar.
- Belum ada baseline terukur: tidak ada `target/` di repo ini, dan `cargo` tidak ada
  di `PATH` (ada di `%USERPROFILE%\.cargo\bin\cargo.exe`).
- Release profile saat ini hanya `opt-level = 3` + `strip = true`.

### Pendorong ukuran binary (hipotesis, wajib diverifikasi di Fase 0)
1. **`image`** — terbesar. Di build default hanya dipakai untuk dimensi header-only
   (`analyzer.rs:178`, `into_decoder().dimensions()` + `color_type()`). Decode piksel
   penuh hanya terjadi untuk fitur `ai` (`analyzer.rs:394+`, `ai.rs:206`).
   PNG text chunk sudah di-parse manual (`collect_png_text`), jadi polanya terbukti.
2. **`regex`** — hanya 4 pattern (`security.rs:836-847`), masing-masing hanya dipanggil
   `.find()` sekali per string. `LazyLock` sudah dipakai dengan benar.
3. **`clap`** — derive macro + fitur default (color/help/suggestions/error-context).
4. **`chrono`** — hanya `Utc::now().to_rfc3339()` (`analyzer.rs:359`) dan parse 3 format
   tanggal (`security.rs:481-489`). Fitur default chrono ikut terbawa.
5. **`colored`, `humansize`, `hex`** — trivial, masing-masing bisa diganti manual singkat.
   Catatan: `colored` yang dipakai di `main.rs`/`report.rs` (29 call site) punya perilaku
   hormat `NO_COLOR`/TTY yang harus direplikasi.
6. **`serde`/`serde_json`, `rayon`, `kamadak-exif`, `sha2`, `md-5`** — dipertahankan
   (inti JSON, paralel batch, EXIF, hash sesuai keputusan "tidak ada yang dipotong").

### Hotspot performa yang terlihat dari kode
1. `analyzer.rs` — satu `File` dibuka sekali (bagus), tapi di-seek berulang:
   sniff 16 byte → hash full-file → dimensi (`ImageReader` baru) → EXIF → PNG chunks.
   Pass dimensi bisa memakai byte yang sudah dibaca untuk sniff/perluasan header.
2. `analyzer.rs:209-285` — `value_str.clone()` di hampir setiap match arm EXIF,
   dan `display_value().with_unit().to_string()` per field. Setengahnya bisa dihindari.
3. `main.rs:164-168` — seluruh report JSON ditahan di `Vec`, lalu
   `serde_json::to_string_pretty` membuat satu String raksasa di memori, baru ditulis.
4. `main.rs:111` — `rayon::ThreadPoolBuilder` selalu dibangun, termasuk untuk 1 file.
5. `hash.rs` — membaca dari `File` mentah (unbuffered) 64 KiB per `read`.
6. `ai.rs:206` — `resize_exact` atas gambar ter-decode penuh; mahal untuk foto besar.
7. `security.rs` relatif ringan: `check_suspicious_fields` iterate `raw_exif` sekali
   (`:676`), sisanya per-field kecil. Jangan dioptimasi sebelum profiling membuktikan.

## Fase 0 — Baseline (prasyarat semua fase)

- [ ] Build release default & `--features ai`; catat ukuran binary (MB, 2 desimal).
- [ ] `cargo bloat --release` (atau `twiggy`) untuk ranking kontribusi per crate —
      ini yang mengkonfirmasi/membantah hipotesis di atas sebelum Fase 2–3 menyentuh kode.
- [ ] Siapkan corpus uji: beberapa file per format (JPEG/PNG/GIF/WEBP/TIFF/BMP/HEIC/JPEG2000),
      termasuk satu foto besar (±20 MP) dan PNG dengan tEXt (sudah ada fixture test).
- [ ] Benchmark kasar: waktu wall menjalankan binary atas corpus (batch) dan 1 file besar,
      `--jobs 1` dan default. Simpan sebagai angka pembanding tiap fase.
- [ ] Golden output: JSON untuk corpus (kecuali `analysis_timestamp`) dan teks `--help`,
      untuk diff regresi tiap fase.

## Fase 1 — Release profile saja (nol perubahan kode, risiko terendah)

Di `Cargo.toml` `[profile.release]` tambahkan:

```toml
opt-level = 3        # tetap (seimbang)
lto = "fat"
codegen-units = 1
panic = "abort"      # CLI: tidak perlu unwind; periksa dulu unwrap/expect di jalur non-test
strip = true         # sudah ada
```

- [ ] Audit fitur default yang tak terpakai: `cargo tree -f "{p} {f}"`;
      kandidat: `clap` matikan `color` (warna kita urus sendiri sejak Fase 2),
      `chrono` turunkan ke `default-features = false` bila Fase 2b belum dilakukan.
- [ ] Verifikasi: `cargo test`, `cargo test --features ai`, ukuran binary sebelum/sesudah,
      waktu build (LTO fat memperlambat build secara nyata — trade-off yang diterima).
- [ ] Kriteria lanjut: ukuran turun terukur; tidak ada perubahan output JSON/teks.

## Fase 2 — Hapus dependensi kecil dengan pengganti manual

Urutan dari paling aman. Masing-masing satu commit terpisah + test ekuivalensi.

1. **`hex`** → `encode_lower()` manual (+test vektor yang sama seperti `hash.rs`).
2. **`humansize`** → `format_size()` manual, DECIMAL (basis 1000), format harus sama
   dengan output sekarang (mis. `4.2 MB`) — golden test dari Fase 0.
3. **`colored`** → modul `style.rs` baru: helper ANSI untuk warna yang dipakai
   (red, green, yellow, bright_red, cyan, white, bold, underline, truecolor oranye).
   Wajib meniru semantik `colored`: nonaktif bila bukan TTY atau `NO_COLOR` ter-set.
   Call site di `main.rs`/`report.rs` tidak berubah bentuknya (wrapper kecil).
4. **`chrono`** → dua fungsi manual:
   - Format timestamp: `SystemTime::now()` → `YYYY-MM-DDTHH:MM:SS+00:00` via algoritme
     civil-from-days (~30 baris). Perhatikan: format `to_rfc3339()` chrono saat ini
     memakai `+00:00`, bukan `Z` — pertahankan agar JSON tidak berubah bentuk.
   - Parse 3 format di `security.rs:481` menjadi `i64` epoch detik
     (days-from-civil), menggantikan `NaiveDateTime` + `num_hours()`.
   - Test: vektor tanggal yang dikenal (termasuk kabisat) + test `TIME-003/TIME-004`
     yang sudah ada harus tetap hijau tanpa perubahan.
5. **`regex`** → scanner manual untuk 4 pattern (semua call site hanya `.find()`):
   - `PHONE_RE` `\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b`
   - `EMAIL_RE` `\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b`
   - `NAME_RE` `\b[A-Z][a-z]+ [A-Z][a-z]+\b`
   - `VERSION_RE` `\b[\w\s]+\d+\.\d+\b` (hasil `.find()` dipakai sebagai detail di `:425`)
   - Risiko utama: semantik word-boundary & greedy harus identik. Tambahkan
     characterization test dari call site yang ada (`PII-010`, `TIME-*` tidak terpengaruh,
     `check_software_fingerprint`) sebelum menghapus crate. Bila manual terbukti rapuh,
     fallback yang diterima: `regex-lite` (API sama, jauh lebih kecil) — keputusan
     berdasarkan hasil test ekuivalensi, bukan tebakan.
6. **`clap`** (optional dalam fase ini): pertahankan derive; cukup audit fitur default
   di Fase 1. Penggantian arg-parse manual ditunda — gain-nya kecil dibanding risiko
   mengubah teks `--help`/pesan error. Evaluasi ulang hanya bila `cargo bloat` Fase 0
   menunjukkan clap dominan.

## Fase 3 — Potongan besar & optimasi hot path

### 3a. Header parser dimensi manual → `image` hanya untuk fitur `ai`

- [ ] Modul baru `src/dimensions.rs`: parse dari byte header (tanpa decode):
  - JPEG: scan marker segment sampai SOF0/SOF1/SOF2 (0xC0/0xC1/0xC2) → width/height.
  - PNG: IHDR (width/height/bit depth/color type di offset 16–26).
  - GIF: logical screen descriptor (LE u16 di offset 6 dan 8).
  - BMP: DIB header (width/height di offset 18/22, versi BITMAPCOREHEADER di 18).
  - TIFF: IFD0 tag 256/257 (ImageWidth/Length), ikuti pola `collect_png_text` yang ada.
  - WEBP: chunk VP8 / VP8L / VP8X sesuai varian.
  - HEIC & JPEG2000: saat ini `into_decoder()` dari crate `image` juga gagal
    (width/height tetap 0) — parser manual cukup mengembalikan 0, perilaku sama.
- [ ] `color_mode`: saat ini `format!("{:?}", decoder.color_type())` (mis. `Rgb8`, `Rgba8`).
      Manual mapping dari header harus menghasilkan string yang sama untuk format/format
      umum (PNG color type × bit depth, JPEG komponen 1/3/4, dst). Ini titik risiko
      kompatibilitas terbesar — golden diff Fase 0 menentukan diterima/tidaknya.
- [ ] Jadikan `image` optional:
  `image = { ..., optional = true }` dan `ai = ["dep:tract-onnx", "dep:image"]`.
  `run_ai_classification` sudah ter-gate `#[cfg(feature = "ai")]` — tinggal sesuaikan.
- [ ] Pindahkan `image` ke `[dev-dependencies]` untuk test yang men-encode PNG
  (`analyzer.rs:960`) agar test tidak berubah. Dev-deps tidak masuk binary release.
- [ ] Kegagalan parse manual = dimensi 0, sama seperti perilaku `if let Ok(...)` saat ini.

### 3b. Aliran data & I/O

- [ ] Satu `BufReader` berkapasitas besar (mis. 128–256 KiB) dipakai bergantian untuk
      hash, EXIF, PNG text (sekarang tiga pembacaan terpisah + hash unbuffered).
- [ ] Pass dimensi memakai buffer header yang dibaca sekalian dengan sniff 16 byte
      (JPEG butuh scan sampai SOF — baca melalui `BufReader` yang sama, tanpa seek ulang).
- [ ] Kurangi clone EXIF: untuk tag yang cocok dengan field terstruktur, clone sekali
      untuk `raw_exif` **atau** pindahkan kepemilikan ke struct dan clone hanya untuk map —
      pilih satu arah yang menghilangkan clone di match arm (`analyzer.rs:216-285`).
- [ ] JSON streaming: ganti `to_string_pretty(&all_reports)` + `fs::write` dengan
      `serde_json::to_writer_pretty(BufWriter)` ke stdout/file. Urutan output tetap
      sesuai urutan input (hasil rayon tetap dikumpulkan dulu; yang hilang adalah
      String raksasa kedua di memori).
- [ ] Lewati pembuatan `rayon::ThreadPoolBuilder` bila hanya 1 file.
- [ ] Fitur `ai`: pertimbangkan tract dengan 1 thread saat rayon juga aktif
      (oversubscription), dan `thumbnail()` sebagai pengganti `resize_exact` —
      hanya bila benchmark Fase 0/3 menunjukkan decode+resize dominan; catat bahwa
      perubahan metode resize dapat menggeser probabilitas di dekat threshold.

### 3c. Yang sengaja TIDAK disentuh
- `kamadak-exif`, `rayon`, `serde(_json)`, `sha2`, `md-5` dipertahankan.
- `check_suspicious_fields`/regex call site tidak di-refactor tanpa bukti profil.
- Perilaku error & exit code (`main.rs`) tidak berubah.

## Verifikasi tiap fase (gate)

1. `cargo fmt --check && cargo clippy && cargo test && cargo test --features ai`
2. Diff golden JSON corpus (abaikan `analysis_timestamp`) — harus identik,
   kecuali perbedaan yang disengaja dan didokumentasikan (mis. `color_mode` TIFF).
3. Tabel ukuran binary: baseline (Fase 0) vs sesudah Fase 1, 2, 3 — dicatat di PR/commit.
4. Benchmark corpus: batch default jobs & 1 foto besar; tidak boleh lebih lambat
   dari baseline secara material (toleransi noise mesin ±5%).

## Risiko & rollback

- Tiap fase = commit terpisah; Fase 2 item 5 (`regex`) dan Fase 3a (`image`) adalah
  yang paling berisiko (semantik regex, string `color_mode`) — keduanya punya golden
  test sebagai rem darurat; bila diff muncul, fase itu dibatalkan tanpa memengaruhi fase lain.
- `panic = "abort"` (Fase 1): bila ada jalur yang mengandalkan `catch_unwind`/unwind
  (tidak terlihat di kode saat ini), kembalikan ke default dan pertahankan LTO saja.
- Estimasi keuntungan sengaja tidak ditulis sebagai angka MB: `cargo bloat` Fase 0
  yang akan memberi angka, karena `image`+decodernya adalah dugaan dominan yang
  belum terukur di mesin ini.

## Results (2026-12-28)

| Build | Baseline | Optimized |
|---|---|---|
| default release | 8,810,496 bytes (8.40 MB) | 940,032 bytes (0.90 MB), **-89.3%** |
| --features ai release | not measured | 21,249,536 bytes (20.27 MB) |

- Golden JSON for an 11-file corpus (JPEG/PNG x4/GIF/BMP x2/WEBP x2/TIFF) is byte-identical to the baseline binary except nalysis_timestamp (dimensions, color_mode, hashes, size_human all match).
- Batch wall time on the same corpus: 0.117s baseline -> 0.055s optimized.
- Gates: cargo fmt, cargo clippy --all-targets -D warnings (default and --features ai), cargo test (37 passed), cargo test --features ai (37 passed).
- Deviations from this plan: AI resize/thumbnail and tract threading were left unchanged (no profiling evidence); clap derive was kept (only the color feature was dropped). Known approximation: manual dimension parsing maps TIFF/BMP color modes for common cases only; unsupported variants fall back to 0 dimensions like the previous decoder-error path.

