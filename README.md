# omniflow-cli

Local-first Rust foundation for the PR.SOCIAL CLI, aimed at Linux and Android Termux.

## Overview

This repository is a Cargo workspace for a personal, local-first automation tool. The command-line entry point is the `prsocial` binary. Shared crates define a typed runtime boundary and implement policy-checked HTTP, HTML extraction, platform paths, and headless Chromium operations.

The CLI on this branch is an early foundation build. Running `prsocial` prints a status line and exits. Workflow commands, a durable store, and wiring from the CLI into the runtime library are still ahead.

## Features

These capabilities exist in the current source:

- **CLI binary (`prsocial`).** Builds from `crates/cli` and currently prints `prsocial core foundation`.
- **Frozen runtime contracts.** `prsocial-contracts` defines the `Runtime` trait plus typed HTTP, HTML extract, browser, artifact, session, network-policy, and secret types. Header values, request bodies, and session snapshots are redacted in `Debug` output.
- **Deny-by-default network policy.** The default policy allows no schemes, hosts, ports, public destinations, or private addresses until trusted configuration enables them. Workflow constraints can only narrow that policy.
- **HTTP runtime.** `prsocial-runtime` sends `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, and `DELETE` requests through a validating DNS resolver, enforces redirect and decoded body-size limits, keeps an in-memory cookie jar, and can load an extra CA bundle.
- **HTML extraction.** CSS selectors pull text from an HTML document, with result-count and value-size limits.
- **Headless browser runtime.** Chromium-family browsers (major version 105 or later) can be driven for open, navigate, click, fill, press, wait, extract, screenshot, snapshot, and close. Browser traffic goes through a local policy proxy. Production construction currently refuses browser launch until network-policy enforcement is verified.
- **Linux and Termux paths.** Runtime platform detection uses `HOME` and XDG directories, recognizes Termux, and creates private `prsocial` data, config, and cache directories.
- **Safety defaults.** Workspace lints forbid `unsafe` code.

## Requirements

- Linux, or Android with Termux
- Rust, as declared by the workspace:
  - `rust-version = "1.85"` in `Cargo.toml`
  - `rust-toolchain.toml` pins `1.85.0` with `rustfmt` and `clippy`
- A C toolchain (needed to build bundled SQLite and native crypto crates)
- Optional, for the browser runtime: Chromium, Chrome, or a compatible binary at major version 105+

`prsocial-cli` builds with the pinned 1.85.0 toolchain. Building the full workspace, including `prsocial-runtime`, currently needs a newer compiler: `scraper` 0.29 uses language features that 1.85.0 does not accept. A full workspace build was verified with Rust 1.101.0.

## Installation

Clone the repository and build from source. There is no published crates.io, Homebrew, or other package channel in this repository.

```sh
git clone https://github.com/selneker/omniflow-cli.git
cd omniflow-cli
cargo build -p prsocial-cli
```

The debug binary is `target/debug/prsocial`.

Install the binary into Cargo’s bin directory:

```sh
cargo install --path crates/cli
```

That installs an executable named `prsocial`.

To build every crate, use a compiler that can compile the runtime dependencies:

```sh
cargo build --workspace
```

## Usage

The CLI currently accepts no subcommands or flags. Any arguments are ignored, and the process prints the same status line.

```sh
cargo run -p prsocial-cli
```

Verified output:

```text
prsocial core foundation
```

The same output is produced by `prsocial`, `prsocial --help`, and `prsocial workflow list`.

Useful development commands:

```sh
cargo test -p prsocial-contracts
cargo test -p prsocial-runtime --lib
```

Browser integration tests under `crates/runtime/tests` require the `browser-test-enforcement` feature and a debug build with `--cfg prsocial_test_enforcement`. Those tests read `PRSOCIAL_TEST_BROWSER`.

## Configuration

The `prsocial` binary currently reads no environment variables and no config files.

The runtime library uses these values when it is constructed:

| Variable | Role |
| --- | --- |
| `HOME` | Required. Base for default data, config, and cache paths. |
| `XDG_DATA_HOME` | Data root. Default: `$HOME/.local/share`. Runtime uses `$XDG_DATA_HOME/prsocial`. |
| `XDG_CONFIG_HOME` | Config root. Default: `$HOME/.config`. Runtime uses `$XDG_CONFIG_HOME/prsocial`. |
| `XDG_CACHE_HOME` | Cache root. Default: `$HOME/.cache`. Runtime uses `$XDG_CACHE_HOME/prsocial`. |
| `PRSOCIAL_BROWSER_PATH` | Explicit Chromium/Chrome executable. |
| `CHROME` | Fallback browser executable if `PRSOCIAL_BROWSER_PATH` is unset. |
| `TERMUX_VERSION`, `TERMUX__PREFIX`, `PREFIX` | Termux detection and browser search under the Termux prefix. |
| `PATH` | Search path for `chromium`, `chromium-browser`, `google-chrome-stable`, `google-chrome`, and `chrome`. |

Programmatic runtime startup (`RuntimeConfig`) also accepts an optional browser path, an extra CA bundle path, and `browser_allow_no_sandbox` (off by default; enabling it prints a warning).

Trusted network settings live in `TrustedNetworkConfig` in the contracts crate. Nothing in the current CLI loads that config from disk.

## Project structure

```text
.
├── Cargo.toml                 # Workspace manifest
├── LICENSE                    # MIT license
├── rust-toolchain.toml        # Pinned Rust 1.85.0 toolchain
├── crates/
│   ├── cli/                   # `prsocial` binary
│   ├── contracts/             # Runtime trait, DTOs, network policy, secrets
│   ├── core/                  # Core engine skeleton
│   └── runtime/               # HTTP, HTML, browser, and platform runtime
```

| Crate | Package | Role |
| --- | --- | --- |
| `crates/cli` | `prsocial-cli` | Command-line binary `prsocial` |
| `crates/contracts` | `prsocial-contracts` | Core/runtime boundary types |
| `crates/core` | `prsocial-core` | Foundation skeleton for the core engine |
| `crates/runtime` | `prsocial-runtime` | Local HTTP, HTML, browser, and platform implementation |

## Roadmap

The tree still has clear unfinished parts:

- Replace the CLI stub with a real command surface. `clap` is already a dependency of `prsocial-cli` and is unused.
- Implement `prsocial-core` beyond the current foundation skeleton.
- Connect the CLI to core and runtime so HTTP, extract, and browser operations can run as user commands.
- Verify browser network-policy enforcement in production so browser launch can proceed.
- Finish remaining runtime work noted in code, including the DNS worker pool (`F-04`).
- Align the pinned 1.85.0 toolchain with the compiler version required to build `prsocial-runtime`.

## Contributing

1. Fork the repository and create a branch from `main`.
2. Keep changes focused. Match the existing crate boundaries: contracts stay free of I/O engines, runtime stays free of workflow and SQLite state.
3. Format and lint with the pinned toolchain:

   ```sh
   cargo fmt --all
   cargo clippy --workspace --all-targets
   ```

4. Run the tests that match the crates you touched, then open a pull request.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).

## Author

Selneker Dino — [GitHub](https://github.com/selneker) · [X @selneker](https://x.com/selneker)
