# Silent Payments Dev Kit

> [!WARNING]
> SPDK currently relies on cryptography that is not professionally reviewed. Be mindful of this when using SPDK with real funds.

SPDK is a library that can be used to build silent payment-based wallets. It consists of these crates:

- **spdk-core**, an internal library that is used for organizing crates within this workspace.
  - Defines the unified chain-monitor surface (`spdk_core::monitor`): a pull-shaped block-data core (`ChainMonitorCore`), ONE unified event surface (inherent methods on `MonitorSession` / `FrigateMonitor` + `MonitorEvent`) with explicit capabilities, and the shared event contract (`spdk-core/src/monitor/CONTRACT.md`) that every backend implements.
  - Defines a `ChainBackend` trait — the INTERNAL raw chain-data leg (block filters, tweak indexes, UTXO sets) that `monitor::LocalScanCore` wraps into the unified pull core. It is not part of the consumer API (ruling D-A): consumers build monitors through the `monitor` surface, and the `anyhow` → `ChainError` mapping lives exactly at that boundary. (The former `Updater` trait no longer exists — updates flow as `MonitorEvent`s on the unified surface.)
- **backend-blindbit-v1**, a chain backend that implements a [bip352 light client](https://github.com/setavenger/BIP0352-light-client-specification). `BlindbitMonitor` binds it to the unified monitor surface.
- **silentpayments**, the cryptography library that implements silent-payment related operations. Note: although this library passes the test vectors from the BIP, it is not professionally reviewed for security.
- **spdk-wallet**, a high-level crate that implements a `Client` and re-exports the monitor surface (`spdk_wallet::monitor`) and the backends behind features (`backend-blindbit-v1`, `local-scanner`, `frigate`).

## How to use

If you want to build a silent payments wallet, add **spdk-wallet** to your Cargo.toml:

```toml
[dependencies]
spdk-wallet = { git = "https://github.com/cygnet3/spdk", branch = "master" }
```

The other crates don't need to be imported directly.
By default, this library will use **backend-blindbit-v1** as a chain backend and enable the local scanner.

## Monitoring the chain

Monitors are built through `spdk_wallet::monitor` — see the crate-level
compile test in **spdk-wallet** and the runnable examples
(`spdk-wallet/examples/blindbit_monitor.rs`,
`scanners/remote/frigate/examples/frigate_monitor.rs`).
Migrating from the deprecated `FrigateScanner`/`Scanner` APIs is documented
in [MIGRATION.md](MIGRATION.md).

## Examples

SPDK is currently being used by [Dana](https://github.com/cygnet3/danawallet), a flutter-based silent payments wallet.
