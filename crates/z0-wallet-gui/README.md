# z0-wallet-gui

The z0 desktop wallet: a Slint user interface over `z0-wallet`. It ships with a built-in node
and the provers, so a user can send, receive and stake without running other software.

## Structure

1. `src/main.rs` and `ui/*.slint`: the only toolkit-specific code.
2. The library: the parts of the shell that are not drawing code and can be tested without a
   display (`bundle`, `instance`, `format`, `secret`, `schedule`, `settings`, `tray`, `model`,
   `qr`, `worker`, `platform`).
3. `worker`: the background thread that owns the wallet and talks to z0d.

## Build

`cargo build --release -p z0-wallet-gui`. Packages for Linux, Windows and macOS:
`packaging/desktop/build.sh`. Slint is used under its royalty-free licence; the attribution is
shown in the About page and in `packaging/desktop/THIRD-PARTY.txt`.

## Tests

`cargo test -p z0-wallet-gui`.
