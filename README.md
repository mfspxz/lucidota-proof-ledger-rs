# Proof Ledger (Rust)

`pl` is a Rust library and command-line program for recording and checking structured receipts and deriving ledger projections. This repository is a development source snapshot, not a statement of production acceptance.

## Build from a clean checkout

The native crate depends on the public Lucidota organelle host and manifest libraries. Its Cargo manifest expects this exact sibling layout:

```text
workspace/
  organelles/
  proof-ledger/
    rs/
```

```sh
mkdir -p proof-ledger
git clone https://github.com/mfspxz/lucidota-proof-ledger-rs.git proof-ledger/rs
git clone https://github.com/mfspxz/lucidota-organelles.git organelles
git -C organelles checkout b5a0f4b149e58ec8c37aca15995075768b0c9356
cd proof-ledger/rs
rustup toolchain install 1.101.0 --profile minimal
cargo +1.101.0 check --all-targets --locked
cargo +1.101.0 test --locked --test projection_incremental t010_1_differential
```

The locked all-target check and four synthetic incremental projection differential tests were exercised locally with the pinned sibling dependency. Other suites, operational integrations, and full release acceptance remain unverified here.

See [INTEGRATION-NOTES.md](INTEGRATION-NOTES.md) for the historical source notes. This snapshot does not currently include a root LICENSE file or a package license declaration; do not infer redistribution terms from the repository name.
