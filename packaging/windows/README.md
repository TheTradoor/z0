# Windows service notes

Status: notes only. z0d does not run on Windows yet: it reads `/dev/urandom` (`z0d.rs`), which
phase 2 replaces with `getrandom` (mainnet plan 3.1 item 4). Everything below is the target.

## Plan

1. **Self-registration.** `z0d service install --network main` and `z0d service uninstall`,
   using the `windows-service` crate (no NSSM or other wrapper in the release). The service
   entry point calls the same `main` path as the console run and stops cleanly on
   `SERVICE_CONTROL_STOP` and `SERVICE_CONTROL_SHUTDOWN` (flush the block store and journal,
   as on SIGTERM).
2. **Account.** A virtual service account, `NT SERVICE\z0d-main` (one per network), not
   `LocalSystem`. Virtual accounts need no password and get their own SID for ACLs.
   Equivalent command for testing, before self-registration exists:
   ```
   sc.exe create z0d-main binPath= "\"C:\Program Files\z0\z0d.exe\" C:\ProgramData\z0\main 127.0.0.1:9930 0.0.0.0:9931" obj= "NT SERVICE\z0d-main" start= auto
   sc.exe failure z0d-main reset= 86400 actions= restart/10000/restart/10000/restart/60000
   sc.exe sidtype z0d-main unrestricted
   ```
3. **Data.** `%PROGRAMDATA%\z0\<network>` for the service (`C:\ProgramData\z0\main`), with an
   ACL granting only `NT SERVICE\z0d-main` and `Administrators`:
   ```
   icacls C:\ProgramData\z0\main /inheritance:r /grant:r "NT SERVICE\z0d-main:(OI)(CI)F" "Administrators:(OI)(CI)F"
   ```
   A user-run node uses `%LOCALAPPDATA%\z0\<network>` (not `%APPDATA%`, which roams).
4. **RPC token.** The cookie file is the Windows equivalent of mode 0600 only with an explicit
   ACL: z0d must create `rpc-token` and `p2p-identity` with a DACL for its own SID and
   Administrators, not inherit one (plan 3.1 item 6). The wallet RPC service reads the token
   through a group grant (`z0-rpc` local group) or `--rpc-token-file` pointing at a copy.
5. **Wallet RPC and explorer.** Same pattern, `NT SERVICE\z0-wallet-rpc-main` and
   `NT SERVICE\z0-explorer-main`, dependent on the node service
   (`sc.exe config ... depend= z0d-main`). The wallet passphrase must not be in the service's
   command line or environment (both are readable by administrators' tools): use a file with an
   ACL for the service SID only, or DPAPI-protected storage.
6. **Firewall.** The installer adds an inbound rule for the P2P port only
   (`netsh advfirewall firewall add rule name="z0d main" dir=in action=allow protocol=TCP localport=9931 program="C:\Program Files\z0\z0d.exe"`).
   RPC ports stay on 127.0.0.1.
7. **Logs.** stderr to a rotating file under the data directory (`tracing`, phase 2), plus
   start, stop and fatal errors to the Windows Event Log.
8. **Installer.** MSI (WiX) or Inno Setup, Authenticode-signed, installs to
   `C:\Program Files\z0\`, registers the services stopped (the user starts them, or the GUI
   starts its own managed node instead, plan 3.5), and removes them on uninstall while keeping
   `C:\ProgramData\z0` unless asked.
