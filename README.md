# rust_dedublicator_hex

Universal, zero-dependency, bounded-RAM streaming deduplicator in Rust for massive newline-delimited fixed-width hex datasets (MD5/UUID 32-hex, EVM/Ethereum 40-hex, Solana/SHA-256 64-hex, SHA-512 128-hex, or any even width from 8 to 512 hex chars).

## Architecture

Every stage and option is decoupled and independently configurable:

```
src/
├── main.rs            # Thin CLI entrypoint
├── lib.rs             # Reusable library crate exports
├── cli.rs             # CLI parser, validation, English --help & --version
├── config.rs          # Typed configs (HexWidth, OnFullPolicy, FilterConfig, MemoryConfig, ...)
├── hex.rs             # Arbitrary-width hex codec (optional 0x prefix, lower/upper casing)
├── bijection.rs       # Lossless byte-slice permutations (specialized 32B + 4-round Feistel)
├── filter.rs          # Optional composable filters (min/max zeros, strip-0x, trim, strict)
├── format.rs          # Human formatting and dependency-free JSON summary serializer
├── sys.rs             # Linux mmap, 2 MiB THP, multi-NUMA interleave, /proc/meminfo, fadvise
├── table/
│   ├── mod.rs         # Shard geometry (TableLayout)
│   └── swiss.rs       # Lock-free 65,536-shard SwissTable (SSE2 + 16-ahead prefetch)
└── pipeline/
    ├── mod.rs         # 3-phase orchestrator & RunSummary
    ├── reader.rs      # Streaming chunk reader + --hex-len auto detector
    ├── parser.rs      # Multi-threaded line filter, hex decoder, and shard router
    ├── worker.rs      # Shard-owner workers (Phase 1 fill, Phase 2 policy, Phase 3 dump)
    ├── writer.rs      # Buffered output writers with buffer recycling
    └── progress.rs    # Live throughput & ETA reporter
```

### Three-Phase Bounded-RAM Execution

1. **Phase 1 — Stream & Fill:** Streams the input in large sequential chunks, applies optional filters, decodes `2*K` hex characters into `K` raw bytes, applies an invertible bijection, and inserts into a pre-allocated 65,536-shard SwissTable (`(K - 1)` bytes/slot: 2 bytes implicit in the 16-bit shard index + 1-byte SwissTable control tag).
2. **Phase 2 — Capacity Policy (`--on-full`):** When the RAM set reaches its configured load-factor ceiling (default `87.5%`), it freezes read-only and follows `--on-full`:
   - `spill` (default when `-1/--overflow` is passed): checks all remaining records and writes non-matching items to `--overflow` (strictly disjoint from `--unique`).
   - `drop`: checks remaining records and discards/counts non-matching items.
   - `stop`: stops reading immediately and proceeds to Phase 3.
   - `error` (default without `--overflow`): aborts with a non-zero exit code so data is never silently lost.
3. **Phase 3 — Dump:** If `-2/--unique` is specified, scans all shards in parallel, applies the exact inverse bijection, and writes deduplicated hex lines (truncating or appending via `--append-unique`).

### Capacity Reference (500 GiB RAM Budget)

| Dataset Type | Hex Width | Raw Bytes | Slot Size | Max Unique in 500 GiB (`87.5%`) |
| --- | --- | --- | --- | --- |
| MD5 / UUID | `32` | `16 B` | `15 B` | ~31.2 billion |
| EVM / Ethereum | `40` | `20 B` | `19 B` | ~24.6 billion |
| Solana / SHA-256 | `64` | `32 B` | `31 B` | ~15.1 billion |
| SHA-512 | `128` | `64 B` | `63 B` | ~7.4 billion |

## Build

Requires 64-bit Linux and Rust 1.87+ (zero external crates):

```bash
cargo build --release
```

Note: `.cargo/config.toml` enables `-C target-cpu=native` for local builds. For portable cross-host binaries, override with `RUSTFLAGS="" cargo build --release`.

## Usage

```bash
# Inspect all options
./target/release/rust_dedublicator_hex --help

# 1) Terabyte 64-hex dataset with 500 GiB RAM, overflow spill, and zero filter
./target/release/rust_dedublicator_hex \
  -i addresses.txt -1 overflow.txt -2 unique.txt \
  --ram-gib 500 --max-zeros 40

# 2) Deduplicate the overflow file and append directly into unique.txt
./target/release/rust_dedublicator_hex \
  -i overflow.txt -2 unique.txt --append-unique --ram-gib 60

# 3) Optional 0x prefix handling (independent for reading and writing)
#    Strip 0x/0X on read if present (mixed bare + 0x accepted), write bare hex:
./target/release/rust_dedublicator_hex evm.txt -2 evm_bare.txt --strip-0x
#    Read bare or 0x hex, write with 0x prefix (and optional uppercase):
./target/release/rust_dedublicator_hex evm.txt -2 evm_0x.txt --strip-0x --prefix-0x --uppercase

# 4) Stream from a compressed pipe (stats-only JSON, works with --hex-len auto)
./target/release/rust_dedublicator_hex <(zcat hashes.txt.gz) --ram-gib 32 --json --quiet

# 5) Dry-run memory and capacity plan
./target/release/rust_dedublicator_hex addresses.txt --ram-gib 500 --dry-run
```

## Testing

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release
```
