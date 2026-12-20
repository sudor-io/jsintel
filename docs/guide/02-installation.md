# Installation

## Release binary

Download the archive for your platform from the [Releases page](https://github.com/sudor-io/jsintel/releases), extract it and place `jsintel` on your `PATH`.

| Platform | Archive |
|---|---|
| Linux x86-64 / ARM64 | `.tar.gz` |
| macOS Intel / Apple Silicon | `.tar.gz` |
| Windows x86-64 / ARM64 | `.zip` |

```bash
tar -xzf jsintel-<version>-<target>.tar.gz
sudo mv jsintel-<version>-<target>/jsintel /usr/local/bin/
```

## Build from source

Requires Rust 1.85 or newer ([rustup](https://rustup.rs)).

```bash
git clone https://github.com/sudor-io/jsintel
cd jsintel
cargo install --path crates/jsintel-cli --locked
```

## Verify

```bash
jsintel --version
```

## Optional: version database

The version database improves library version detection. JSIntel works without it.

Download `jsintel-versions-v2.vdb.xz` and its `.sha256` file from the Releases page, then:

```bash
sha256sum -c jsintel-versions-v2.vdb.xz.sha256
xz -d jsintel-versions-v2.vdb.xz
export JSINTEL_LIB_DB=$PWD/jsintel-versions-v2.vdb
```

Add the `export` line to your shell profile to make it permanent, or pass `--lib-db PATH` on each run.
