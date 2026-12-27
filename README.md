# lw-updater

Shared hardened one-click updater crate for LunarWerx Rust desktop apps.

## Features

- **Minimal dependencies**: `serde`, `serde_json`, `sha2`, `ed25519-dalek` (`default-features = false`), and `windows` on Windows. No `reqwest`, no `tokio`. Uses OS `curl` / `curl.exe` with `CREATE_NO_WINDOW`, `--proto =https`, `--proto-redir =https`, `--tlsv1.2`, `--max-filesize`, and bounded timeouts.
- **Zero local state/log files**: No `.json` or `.txt` files are ever created by this crate. Callers own any throttling or history in memory or SQLite.
- **Strict origin lock**: Downloads and `.sig` assets must come from `https://github.com/{owner}/{repo}/releases/download/...` with path-traversal and credential-character rejection.
- **Native architecture detection**: Uses `GetNativeSystemInfo` on Windows so x64-on-ARM64 installs upgrade to ARM64 automatically.
- **Cryptographic verification**: Mandatory `sha256:` digest verification plus two-key (or multi-key) Ed25519 signature ring verification over exact downloaded bytes (128-char hex `.sig`).
- **Anti-downgrade PE version binding**: Reads `VS_VERSIONINFO` on Windows and requires `stamped == advertised && stamped > current`.
- **Locked read-only staging**: Writes with `share_mode(0)`, closes, re-opens read-only with `FILE_SHARE_READ`, and re-verifies through the held handle. Never holds write access across `ShellExecuteW("runas")`, preventing `SE_ERR_SHARE`.
- **Pending rename check**: Parses `PendingFileRenameOperations` / `PendingFileRenameOperations2` including embedded NULs in `REG_MULTI_SZ`, while ignoring parked top-level `.oldN` images.
- **Cross-process lock**: `Local\<mutex_name>` mutex prevents concurrent downloads/installs.
- **Two apply modes**:
  - `ApplyMode::ElevatedSetup { flags }` — silent elevated Inno/NSIS setup via `ShellExecuteW("runas")`, keeping the read-only staging lock and mutex held on success.
  - `ApplyMode::SelfSwap` — safe rename-aside (`.prev`) swap + relaunch for standalone/portable/user-dir executables, with `can_write_install_dir()` helper for automatic selection.
- **Installing by itself**: `install_quietly()` puts a new version (and its command line tool) in place while copies run. They carry on; `waiting_version()` tells them that the next start is a newer one. A new file has to answer `--version` before the old one gives way.
- **Program Files**: `daily::start()` has Windows run the program once a day with the rights to update itself, so nobody is asked. It refuses a program that ordinary users could change.

## License

Dual-licensed under `MIT OR Apache-2.0`.
