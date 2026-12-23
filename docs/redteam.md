# rsvault red team

Attacker-style review of rsvault, written from the code and `docs/agents.md`. Each finding records its status: fixed, or accepted with a debt row.

## Threat model

### Product
Windows-only Rust CLI + per-machine service. A vault is a password-locked file. "On" decrypts it and mounts it
as an NTFS folder or drive letter; "off" leaves only the opaque file. A LocalSystem service (installed by the MSI)
owns the mount. Members of the local group `rsvault Users` drive it; the vault password gates the plaintext.

Since v0.1.3 the account that installed rsvault is also granted directly on the pipe and the `allowed-user` marker.
Read "member" below to include that account. The elevated run recorded here predates this grant.

### Assets
- A1 Vault plaintext (the mounted NTFS contents).
- A2 The master key / per-sector keys and the user password.
- A3 Another user's vault data and its availability (one machine, many local accounts).
- A4 SYSTEM code execution (the service runs as LocalSystem).

### Attackers
- T1 A local non-admin account **outside** `rsvault Users` (no vault password, no group, not the installing user).
- T2 A local non-admin account **inside** `rsvault Users` (may drive the service; no other user's password).
- T3 Someone with write access to a victim's vault file (e.g. a shared/removable path), still no password.
- No remote attacker: the product claims loopback only. No admin attacker: the review assumes the attacker cannot elevate.

### Trust boundaries / entry points
- B1 CLI (runs as the user) -> service (LocalSystem) over named pipe `\\.\pipe\rsvault` (one JSON line each).
- B2 The data plane: the service serves the decrypted vault over an **iSCSI target on 127.0.0.1** (ports 3260-3269).
- B3 The vault file on disk (header + XTS data area).
- B4 The MSI installer and the GitHub release pipeline.
- B5 The per-user registry `%APPDATA%\rsvault\vaults.toml` and the client-supplied `app_dir` in the `on` request.

### What the product claims
"Password-locked"; off leaves "only an opaque file"; only `rsvault Users` and the installing user may use the service; the vault "must never
be reachable off this machine"; the pipe check stops another user squatting the pipe to collect passwords.

## Findings

### RT-01 Unauthenticated iSCSI data plane exposes the decrypted vault to every local user
- Severity: **critical** (A1/A3: reads another user's vault plaintext with no password and no group membership).
- Attacker: T1 (any local account, group or not). Precondition: the victim vault is on.
- Code: `src/iscsi/mod.rs` binds the target on `127.0.0.1` (reachable by every local process, not just the
  Windows initiator); `src/iscsi/login.rs` accepts `AuthMethod=None` and only refuses CHAP/digests;
  `src/iscsi/login.rs` (`check_identity`) requires only that *some* `InitiatorName` was sent, with no
  allow-list; `src/iscsi/connection.rs` serves `SCSI_COMMAND` reads/writes in a Normal session;
  `src/server.rs` serves the `EncryptedDevice` (decrypted sectors) and spawns one thread per TCP connection
  over the **same** shared device (`src/iscsi/mod.rs`), so a second, attacker-owned connection reads the same
  plaintext. The target name is not even secret: a discovery session answers `SendTargets` with the IQN
  (`src/iscsi/connection.rs`).
- Attack steps: while a victim has a vault on, connect a plain TCP socket to each of `127.0.0.1:3260..=3269`; send an
  iSCSI login (`AuthMethod=None`, any `InitiatorName`, `TargetName=iqn.2026-12.local.rsvault:<name>`); issue
  `READ(10)` from LBA 0. The reply is the decrypted NTFS volume. Writes (`WRITE(10)`) are accepted the same way.
- Evidence: `cargo test --test redteam rt_01 -- --ignored` fails with
  `RT-01: an unauthenticated loopback initiator logged in and read vault plaintext`. The existing
  `tests/loopback.rs::normal_session_writes_with_r2t_and_reads_back` already shows an arbitrary initiator reading
  and writing the target with no credential. The service-level case `scripts/redteam/cases/RT-01-iscsi-data-plane.ps1`
  has an outsider account read the NTFS boot sector of a member's on vault.
- Suggested fix: do not expose the plaintext over a network protocol that any local user can reach. Options: require
  per-session mutual CHAP with a secret only the service and its own initiator connection share; bind to a path/ACL
  the OS restricts to SYSTEM; or drive the mount through a mechanism without a local TCP listener. At minimum, reject
  any connection whose peer is not the service's own initiator.
- PoC: `tests/redteam.rs::rt_01_iscsi_data_plane_requires_authentication` (proven) and
  `scripts/redteam/cases/RT-01-iscsi-data-plane.ps1` (service, elevated runner). Status: fixed. **proven**.
- Fix: normal sessions need one-way CHAP (hand-written MD5, `src/iscsi/chap.rs`) with a fresh 96-bit
  secret per `on` that only the service's initiator connection gets; a login cannot leave the security stage
  before CHAP succeeds. Tests: `tests/redteam.rs::rt_01_iscsi_data_plane_requires_authentication` (no longer
  ignored), `tests/loopback.rs` CHAP login and refusal tests, `chap::tests` (RFC 1321 vectors). The elevated
  RT-01 case and a real `on` through the Microsoft initiator (which proves the initiator accepts this CHAP) are confirmed in the elevated run below.

### RT-02 A local user can exhaust the fixed loopback port range and block vaults from turning on
- Severity: **medium** (A3: lasting denial of service on other users' `on`).
- Attacker: T1/T2. Precondition: the attacker holds the ports before and during a victim's `on`.
- Code: `src/server.rs` fixes the range `VAULT_PORTS = 3260..=3269` (10 ports, publicly bindable, not privileged on
  Windows); `src/server.rs` (`bind_free_port`) tries each and returns "N vaults are on; turn one off first"
  when all are taken; `src/iscsi/mod.rs` binds with no `SO_REUSEADDR`, so an existing bind wins.
- Attack steps: from any account, open and hold `TcpListener` on `127.0.0.1:3260`..`:3269`. A victim's
  `rsvault on` then fails for every vault until the attacker releases the ports.
- Evidence: by code reading; the error path and fixed range are in `server.rs`.
- Suggested fix: bind an OS-chosen ephemeral port (port 0) per vault and discover it internally instead of a fixed,
  user-bindable range; treat the listener as owned by the service, not a guessable public port.
- PoC: none: a live demonstration needs the ports held from a separate account's process concurrently with a member
  `on` (cross-process orchestration beyond one `RunAs` round-trip); the missing bound is visible in code.
  Status: accepted (debt, `docs/debt.md`): a lasting denial of service of `on`, no data access. **by code reading**.

### RT-03 Vault data area has no integrity; a byte flip is read back silently
- Severity: **low** (A1 integrity: silent corruption/alteration, but only for an attacker who already has file write).
- Attacker: T3 (write access to the vault file; normally another user lacks it).
- Code: `src/vault/crypto.rs` encrypts the data area with AES-256-XTS only (no per-sector MAC);
  `src/vault/mod.rs` reads/writes sectors with no authentication tag. The header *is* AEAD-authenticated
  (`src/vault/crypto.rs`), so the protection is asymmetric: header tampering is caught, data tampering is not.
- Attack steps: flip any byte in the file at/after `DATA_OFFSET` (1 MiB). On the next unlock the affected sector
  decrypts to different bytes with no error; the user cannot tell the vault was altered.
- Evidence: `cargo test --test redteam rt_03 -- --ignored` fails with
  `RT-03: a flipped ciphertext byte in the data area was read back without detection (XTS has no integrity)`.
- Suggested fix: this is the standard XTS limitation; if the product implies tamper protection, document that it
  provides confidentiality, not integrity, for the data area (authenticated storage would need a different layout).
- PoC: `tests/redteam.rs::rt_03_data_area_detects_tampering`. Status: accepted (by design: XTS gives confidentiality,
  not integrity; see Security notes). The test stays ignored. **proven**.

### RT-04 Unauthenticated KDF cost parameters allow an unlock-time resource blow-up
- Severity: **medium** (A3: CPU/memory DoS on unlock; needs the unlikely precondition of header write access).
- Attacker: T3. Precondition: write access to the vault header.
- Code: `src/vault/crypto.rs` caps `m_cost` at `4*1024*1024` KiB = **4 GiB**, `t_cost`/`p_cost` at 64;
  `src/vault/crypto.rs` reads those from the header and runs Argon2id with them; `src/vault/mod.rs`
  derives the KEK (running Argon2) *before* the AEAD tag can be verified, so the attacker-chosen cost always runs. The
  service (`on`) runs this as SYSTEM.
- Attack steps: rewrite the header's Argon2 params to the maximum in range; the victim's (or the service's) next
  unlock allocates up to 4 GiB and spins Argon2id before failing the tag.
- Evidence: by code reading; bounds and ordering are in `crypto.rs`/`vault/mod.rs`.
- Suggested fix: cap `m_cost` far lower (e.g. tens/low-hundreds of MiB) for unlocking an untrusted header, and/or
  store the intended cost outside the attacker's reach; reject headers whose cost exceeds a sane ceiling.
- PoC: none: running it would allocate ~4 GiB, so it was not run. Status: accepted (debt, `docs/debt.md`).
  **by code reading**.

### RT-05 The SYSTEM service launches helper executables by bare name
- Severity: **low** (A4 hardening: no default-reachable path, but a weak link if the service's search path is ever
  influenced).
- Attacker: T1/T2 only if they can place a binary earlier in the service's search order (not possible by default).
- Code: `src/automount.rs` runs `reg.exe` by bare name inside the service (LocalSystem) around every `on`;
  `src/service.rs` runs `sc.exe` by bare name. By contrast `wix/setup.ps1` correctly uses absolute
  `System32` paths. `src/storage.rs` uses WMI, not a spawned binary.
- Attack steps: none by default (a service's working directory and PATH are system-owned); the risk is latent.
- Suggested fix: invoke `reg.exe`/`sc.exe` via an absolute `%SystemRoot%\System32` path, as `setup.ps1` does.
- PoC: none: demonstrating it would require altering the machine PATH/working directory (a change to the machine).
  Status: accepted (debt, `docs/debt.md`): latent hardening, no default-reachable path. **by code reading**.

### RT-06 The hidden `serve-plain` command ships in the release binary
- Severity: **low** (hardening / extra attack surface).
- Attacker: T1 (runs it as themselves).
- Code: `src/cli.rs` keeps `ServePlain` (hidden) in the shipped CLI; `src/main.rs` serves an arbitrary
  file **unencrypted** as an iSCSI disk on 127.0.0.1 with no auth. It is not behind a build feature.
- Attack steps: `rsvault serve-plain <file> --port <p>` exposes any file the caller can open over loopback iSCSI;
  it adds a second unauthenticated loopback target to the machine.
- Suggested fix: gate `serve-plain` behind a dev-only `cfg(debug_assertions)` or a cargo feature so it is absent
  from release builds.
- PoC: none: it is a blocking server with no security boundary of its own; the surface is visible in code.
  Status: fixed. **by code reading**.
- Fix: `serve-plain` is removed; `iscsi::serve` requires a CHAP credential, so no unauthenticated
  target mode is left. Test: the RT-01 tests above (no caller of an unauthenticated mode remains).

### RT-07 The service enforces group membership but not per-user ownership
- Severity: **medium** (A3: a group member unmounts or enumerates another member's vault; the CLI's per-user guard is
  bypassable via the pipe).
- Attacker: T2 (any `rsvault Users` member). Precondition: a victim member has a vault on.
- Code: the service keeps one global table keyed by name for all users (`src/service.rs`,
  `mounted: Mutex<BTreeMap<String, VaultServer>>`); `off` detaches purely by name with no ownership check
  (`src/service.rs`, `src/ipc.rs` `Off { name }`); `status` returns every on vault's name across users
  (`src/service.rs`). The CLI's `off`/`status` look only at the caller's own registry
  (`src/main.rs`, `pick_on_vault`), so the per-user view is a CLI convention, not a service guarantee: a
  member can send a raw `{"op":"off","name":"<other>"}` line to the pipe (the pipe DACL admits the whole group,
  `src/ipc.rs`) and bypass it.
- Attack steps: a member opens `\\.\pipe\rsvault`, sends `{"op":"status"}` to learn other members' on-vault names,
  then `{"op":"off","name":"<victim's>"}` to unmount a vault they do not own (risking data loss if the victim is
  mid-write).
- Evidence: `scripts/redteam/cases/RT-07-cross-member-off.ps1` (two members; the second turns off the first's vault
  via a direct pipe request and the first's `status` then shows it off).
- Suggested fix: record the owning user's SID with each on vault and, in the service, authorize `off`/`status` per
  owner (impersonate the client and compare), not merely by group membership; scope `status` to the caller.
- PoC: `scripts/redteam/cases/RT-07-cross-member-off.ps1`. Status: fixed. **by code reading** (case contract written;
  confirmed in the elevated run below).
- Fix: `off` and `status` impersonate the caller and open the vault's volume root, whose DACL RT-08
  limits to the owner; a non-owner's `off` gets "not on" and detaches nothing, and `status` lists only the
  caller's vaults. Tests: `service::tests::off_detaches_only_a_vault_the_caller_owns_or_one_that_is_not_on`,
  `service::tests::status_lists_only_owned_vaults`; the RT-07 case now also checks a raw `status`. The elevated run below confirms it.

## Checked, no finding
- Pipe anti-squat holds: the service creates `\\.\pipe\rsvault` as a protected first instance and fails if squatted
  (`src/service.rs`); the CLI resolves the service pid and refuses to send a password unless the pipe's server
  pid matches (`src/ipc.rs`); if the service is down the CLI errors before connecting.
- Group check is enforced server-side by opening the restricted marker (group and installing user) while impersonating the client, on top of the
  pipe DACL (`src/service.rs`).
- No SYSTEM path-confusion in `on`: the service reads the registry, opens the vault file and checks the mount folder
  all while impersonating the client, so it never touches a path the client could not (`src/service.rs`).
- Mount-folder path swaps: an earlier version of this list called this closed, which was wrong, see RT-11 and RT-13.
- The vault header is AEAD-authenticated with every field as AAD, so header tampering reads back as `wrong_password`
  (`src/vault/crypto.rs`, `src/vault/header.rs`).
- SID handling is injection-safe: `validate_sid`/`pipe_sddl` reject anything that could break the SDDL string
  (`src/ipc.rs`; the MSI's install step re-validates, `wix/setup.ps1`).
- IPC is bounded and leak-resistant: message and password size caps, `Debug` redacts the password, parse errors do
  not echo input (`src/ipc.rs`).
- The registry rejects relative paths, duplicate name/file/mount (case-insensitive) and unknown fields; names are
  constrained to `a-z0-9-` so they cannot inject an IQN, path or NTFS label (`src/registry.rs`).
- iSCSI deferred PDUs are capped, so a peer withholding Data-Out cannot grow memory without limit
  (`src/iscsi/connection.rs`). PDU size before login was not bounded in v0.1.0, see RT-12.
- SCSI range checks refuse reads/writes past the disk and into the backup-header region
  (`src/iscsi/scsi.rs`, `src/vault/mod.rs`).
- `create` writes both headers last, so an interrupted fill cannot leave an unlockable partial file
  (`src/vault/mod.rs`).
- Release pipeline pins the WiX toolset by SHA-256, checks the tag matches `Cargo.toml`, and attests both artifacts
  (`scripts/install-wix.ps1`, `.github/workflows/release.yml`).
- `setup.ps1` uses absolute system binaries, validates both SIDs, and restricts the marker ACL to SYSTEM, admins and
  the group (`wix/setup.ps1`).

## Triage

Policy: critical and high findings are fixed; medium and low findings go to `docs/debt.md` and
[SECURITY.md](../SECURITY.md). `known` rows are items the attacker was not told about; `triage` is a finding raised
during triage.

Verification of every critical and high:
- RT-01 reproduced: `mise exec -- cargo test --test redteam rt_01 -- --ignored` fails with `RT-01: an unauthenticated
  loopback initiator logged in and read vault plaintext` (log line `login: iqn.attacker:evil (Normal session)`).
  Traced: `login.rs` answers `AuthMethod=None`, `check_identity` has no allow-list, and `connection.rs` `login()`
  accepts any stage transition, so a Normal session can go straight to full feature phase.
- RT-07 re-rated **medium -> high**, traced: `Host::off` (`src/service.rs`) detaches by name with no caller identity
  and `Host::status` lists every key. Detach runs `MSFT_Disk.Offline`, a forced dismount that invalidates the
  owner's open handles, so a file being written is left truncated: that changes another user's vault data.
- RT-08 (new, critical) by code trace: `format_disk` and `attach` (`src/mount.rs`) format the volume as SYSTEM and
  add the access path; no step sets the root DACL. A newly formatted NTFS volume gets the Windows default root DACL
  (Administrators and SYSTEM full, `Authenticated Users` modify, `BUILTIN\Users` read and execute, inherited by
  every file). Not reproduced here: no spare volume on this machine and mounting needs elevation. The default DACL is
  from Windows behaviour, not observed on this build; the elevated case below proves or refutes it.

| RT | Source | Severity | Decision | Reason |
|---|---|---|---|---|
| RT-01 | attacker + known (iSCSI target has no authentication, incl. the window before the initiator connects) | critical | fix | Reproduced. Any local account reads and writes the decrypted volume. "First expected login wins" is rejected: ports are predictable, so an attacker polling 3260-3269 wins the race between bind and `Connect`. Fix is one-way CHAP. |
| RT-02 | attacker | medium | debt | Lasting DoS of `on`, no data access. Cheap fix after v0.1.0: bind port 0 and pass the chosen port to `add_portal`/`connect_target`. |
| RT-03 | attacker | low | by design | XTS has no per-sector integrity (accepted by design). SECURITY.md states "confidentiality, not integrity". |
| RT-04 | attacker | medium | debt | Confirmed caps (`crypto.rs` `MAX_M_COST_KIB` 4 GiB, t/p 64). Precondition is weaker than stated: a member can use their own crafted vault, and `Host::on` holds the global `mounted` lock through `vault::unlock`, so every member's on/off/status blocks for the run. Still DoS only: medium. Debt: lower caps for unlock, run the KDF outside the lock. |
| RT-05 | attacker | low | debt | No default-reachable path; service PATH and cwd are system-owned. Use `%SystemRoot%\System32` paths for `reg.exe` and `sc.exe`. New spawns added by the fixes use absolute paths. |
| RT-06 | attacker | low | fix (with RT-01) | Same root cause as RT-01 (unauthenticated loopback target). The RT-01 fix makes the target API require a CHAP credential, so keeping `serve-plain` would mean keeping an unauthenticated mode alive for a debugging tool. Remove it. |
| RT-07 | attacker + known (global mounted map) | high (was medium) | fix | See verification above. The suggested "impersonated open of the vault file path" is rejected: the service opens the vault with std's default share mode (read, write, delete), so the owner can rename the file and lose their own `off`, anyone can then create a file at the old path, and file read access is not ownership (vaults outside the profile are readable by `Users` by default). |
| RT-08 | triage | critical | fix | Any local account, member or not, reads an on vault's files through its access path, the drive letter (global namespace) or `\\?\Volume{GUID}`. Claim broken: "only rsvault Users may use the service; the password gates the plaintext". |
| K-pipe | known (pipe DACL `GRGW` lets members create pipe instances) | medium | debt | Traced `ipc::request`: the CLI checks `server_process_id` before its first write, so a rogue instance gets no password, and with no write it cannot impersonate (members also lack `SeImpersonatePrivilege`). What remains is a member DoS: their instances take connections and the CLI refuses them. Fix later: client opens with `GENERIC_READ \| FILE_WRITE_DATA` and the DACL drops `FILE_APPEND_DATA` for the group. |
| K-marker | known (client check is an impersonated marker open, not a SID compare) | low | debt | The kernel access check against a group-and-installing-user DACL is the access test; it honours deny-only and restricted tokens. Risk is only the marker ACL drifting, which needs an admin (trusted). Keep the debt row. |
| K-log | known (`service.log` never rotates) | medium | debt | Only members and the installing user reach the pipe, but each request appends a line in `%ProgramFiles%\rsvault`, so a member can fill the system drive: lasting DoS. The log is readable by `Users` through the install folder ACL and lists vault names and client pids (low leak). Fix later: cap size and roll once. |

## Re-check

Independent re-check of every `fixed` finding against the unfixed baseline build: root cause, test, and
variants. Case files were parsed with the PowerShell parser (0 errors each); none were run (no elevation).

| RT | Verdict | Evidence |
|---|---|---|
| RT-01 | closed | Root cause removed: `choose_auth` (`src/iscsi/login.rs`) gives a normal session CHAP or nothing, and `grant_transit` holds or fails every stage change before `Exchange` reaches `Authenticated`; `serve`/`serve_until` require a `Chap`. Variants tried in `tests/redteam.rs::rt_01_variants`, all refused with no plaintext read: `AuthMethod=None` from the security stage, a held transit followed by a SCSI read, discovery then `SessionType=Normal`, a wrong secret, `CHAP_R` before `CHAP_A`, `CHAP_*` keys in the operational stage; a control with the right secret reads, so the refusals are meaningful. Secret: 96 bits from `getrandom`, fresh per `on`, constant-time compare, not logged (a refused login logs `CHAP_R`, a one-time MD5 over a fresh challenge). `RT-01-iscsi-data-plane.ps1` reports `VULNERABLE` on the baseline (its CSG=1 login was accepted) and `SAFE` now (refused). The Microsoft initiator accepting this CHAP is a functional check for the elevated run, not a security gap. |
| RT-06 | closed | `Command::ServePlain` and `serve_plain` are gone; `grep` finds no other caller of `serve`/`serve_until` outside `server.rs` and tests, and both need a `Chap`. |
| RT-07 | closed, confirmed by the elevated run (see ## Elevated run) | `off` and `status` run `Host::owns` (`src/service.rs`): an impersonated open of the recorded `\\?\Volume{...}` root, under the same `mounted` lock as detach, so no check-then-act gap. A name not in the map keeps the old stale cleanup, which cannot touch a vault that is on. Bypass needs read access to the root, which RT-08 limits to owner, SYSTEM and Administrators; RT-09's planted folder does not change the root DACL. Unit tests cover only the pure helpers (`may_turn_off`, `owned_names`), not the impersonated open. `RT-07-cross-member-off.ps1` reports `VULNERABLE` on the baseline (status listed every vault, off detached by name) and checks raw `status` and `off` now. |
| RT-08 | closed, confirmed by the elevated run (see ## Elevated run) | Steady state fixed: `mount::attach` runs `volume_acl::restrict` (`src/mount.rs`) before the folder or letter path, read-back fails `on` closed, propagation fixes inherited ACEs of existing files (`volume_acl::tests::restricts_a_folder_and_its_existing_files`). Variant added to `RT-08-volume-acl.ps1`: the non-owners also open the raw device `\\.\Volume{...}` (no file DACL there); verified on this machine that the probe compiles and a standard user gets error 5 on C:. The case reports `VULNERABLE` on the baseline (format default grants `Users` read). Not closed: the window between format and `restrict` on the first `on`, see RT-09. The comment at `src/mount.rs` ("before the path users can reach exists") is wrong for the volume GUID path, which every local user can reach. |
| RT-09 | new (medium) | First-`on` race leaves a foreign-writable folder inside the vault. Below. |
| RT-10 | new (low) | The owner SID for RT-08 comes from the client pid, not the client token. Below. |

### RT-09 A user who wins the first-`on` race keeps a folder of their own inside another user's vault
- Severity: **medium** (A1/A3: persistent read/write foothold inside a victim's vault and root listing; needs a
  race on the vault's first `on` and the victim to use the planted folder for content to leak).
- Attacker: T1 (any local account). Precondition: the victim turns a new vault on for the first time.
- Code: `src/mount.rs` formats the volume as SYSTEM; the root then has the format default DACL
  (`Authenticated Users` modify, `Users` read and create folders). `volume_acl::restrict` runs only at
  `src/mount.rs`, after more WMI calls, and the volume is reachable the whole time through
  `\\?\Volume{...}` (listed by `FindFirstVolumeW`/`mountvol` for any user). `restrict`
  (`src/volume_acl.rs`) re-ACLs the root and checks only the root: icacls propagation skips children
  with a protected DACL, and access granted to an already open handle survives a DACL change.
- Attack steps: poll the volume list; when a new volume appears, open its root (keep the handle) and create
  `\\?\Volume{...}\Documents` with a protected DACL granting the attacker full control. After `restrict` the
  folder keeps that DACL on every later `on`: the attacker reads and writes anything the victim stores there and
  can plant content; the held root handle lists the victim's root entries until `off`.
- Evidence: `cargo test --test redteam rt_09 -- --ignored` fails with `RT-09: a folder planted before restrict
  still grants Everyone after it: planted D:PAI(A;OICI;FA;;;WD)` (replays `restrict_args` on a temp folder; the
  race itself needs the installed service and a second account, so no case file).
- Suggested fix: on a fresh format, after `restrict` and before the access path, require the root to hold only
  what format creates (fail closed otherwise), and take the volume offline and online (or dismount it) to drop
  handles opened in the window. Better still, close the window: keep the disk offline to users until the DACL is
  set, e.g. format and restrict through a path only SYSTEM can open.
- PoC: `tests/redteam.rs::rt_09_restrict_leaves_no_foreign_grant_below_the_root`. Status: accepted (debt,
  `docs/debt.md`): needs a race on the first `on` of a new vault; the fix needs a design change (close the window
  between format and `restrict`). The test stays ignored. **proven** (mechanism), race **by code reading**.

### RT-10 The vault volume is granted to the pipe client's pid owner, not to the client's token
- Severity: **low** (A1: a mismatch grants someone else full control of the caller's vault; no attacker-driven
  path found).
- Attacker: T1/T2 who can get a process at the victim client's pid between connect and `GetOwnerSid`.
- Code: `client_sid` (`src/service.rs`) maps `client_process_id()` to a SID with WMI
  `Win32_Process.GetOwnerSid` and `attach` grants that SID full control of the volume. The service holds no
  handle to the client process, so if the client exits (Ctrl+C) right after sending `on`, the pid can be reused
  before the WMI call. The comment claims a wrong SID "can at worst mis-set the caller's own vault", but that
  mis-set is a full-control grant to another account.
- Attack steps: none practical found: the attacker must win pid reuse in a sub-second window they do not control.
- Suggested fix: take the SID from the client token while impersonating (`OpenThreadToken` +
  `GetTokenInformation(TokenUser)`), as the marker and ownership checks already do.
- PoC: none. Status: accepted (debt, `docs/debt.md`): no practical attack path found. **by code reading**.

## Follow-up review

Found on 2026-12-22 in the code released as v0.1.0. Fixed after that release.

### RT-11 A junction above the mount folder can be swapped between the check and the mount
- Severity: **high**, conditional: the attacker needs an existing empty folder at the protected target.
- Attacker: T2, turning on a vault of their own.
- Code: `check_mount_folder` (`src/mount.rs`) checked and held only the mount folder itself. A junction above it was
  neither refused nor held, and `attach` later passes the path, not the handle, to `AddAccessPath` as SYSTEM.
- Attack steps: mount at `<junction>\leaf`, then point the junction at a protected folder between the check and the
  mount. SYSTEM mounts the attacker's volume, which they can write, at `<protected>\leaf`.
- Evidence: a standalone program held the leaf open the same way, replaced the junction above it, and the same path
  then led to the other folder. Confirmed live on v0.1.0 by `scripts/redteam/cases/RT-11-junction-above.ps1`: a member's
  vault was mounted on a folder only administrators can write. **proven**.
- Fix: every folder from the drive root to the mount folder is opened without following links, refused if it is a
  reparse point, and held without delete sharing until attach returns. A mount folder below a junction, or in a
  folder that a sync client marks as a reparse point, is now refused.
- Tests: `mount::tests::rejects_an_empty_folder_below_a_junction`,
  `mount::tests::every_folder_above_a_held_folder_stays_put_until_dropped`. Status: fixed,
  confirmed by the elevated run below.
- Checked, not a finding: Windows lets the folder's owner turn the *empty* mount folder itself into a junction while it is held,
  because that needs only attribute access, which sharing modes do not cover (checked with a standalone program; the
  folders above are not empty and are refused). `RT-11-junction-leaf.ps1` does this
  after the check: `AddAccessPath` did not follow the junction, on v0.1.0 or on the fixed build.

### RT-12 An iSCSI login header makes the service set aside 16 MiB, on any number of connections
- Severity: **medium** (availability).
- Attacker: T1, while any vault is on.
- Code: `Pdu::read_from` (`src/iscsi/pdu.rs`) allocated the declared data length, up to 16 MiB, before login;
  `serve_until` (`src/iscsi/mod.rs`) started a thread for every connection, with no time limit.
- Evidence: 32 connections sending 48 bytes each took the target from 0.8 MB to 516 MB of private memory. **proven**.
- Fix: a PDU is refused at its header if it declares more than 8 KiB during login or 256 KiB (the size we announce)
  after it. A target serves 16 connections at once and drops others. A connection that has not proved the CHAP
  secret ends 10 seconds after it was accepted, however it spends them; discovery sessions prove nothing, so the
  limit stays on for them. A connection reset before it is accepted no longer ends the target.
- Tests: `rt_12_oversized_login_is_refused_at_the_header` (`tests/redteam.rs`),
  `iscsi::pdu::tests::decode_refuses_data_over_the_limit_before_reading_it`, and in `iscsi::tests`
  `connections_over_the_cap_are_dropped_until_one_ends`, `a_peer_that_trickles_its_login_is_cut_off`,
  `a_discovery_session_keeps_the_deadline`, `an_authenticated_session_may_stay_idle`. Status: fixed; the Microsoft
  initiator works within these limits (smoke test in the elevated run below).
- Residual: a local user can keep all 16 connections busy and so delay or block an `on`. No data access. See
  `docs/debt.md`.

### RT-13 The mount folder is checked on the client's drive letters but mounted on the system's
- Severity: **high**, conditional as RT-11. Found while fixing RT-11.
- Attacker: T2, turning on a vault of their own.
- Code: `check_mount_folder` runs while impersonating the client, and Windows then resolves drive letters through the
  client's logon session, where any user can map a letter of their own (as `subst` does). `attach` resolves the same
  path as SYSTEM, on the real drive.
- Attack steps: map a letter to a folder that holds a copy of the protected path, and mount there. The check passes on
  the copy; SYSTEM mounts at the real path.
- Evidence: **by code reading**; the mount as SYSTEM was not run.
- Fix: the held folder's final path, as Windows reports it, must be the path that was asked for. This also refuses
  short (8.3) names; the error shows the path to use.
- Test: `mount::tests::rejects_a_folder_on_a_mapped_drive_letter`. Status: fixed, local tests only.

## Security notes

Moved to [SECURITY.md](../SECURITY.md).

## Elevated run

2026-12-21, maintainer-run `scripts/redteam/run-elevated.ps1` on Windows 11, baseline MSI (the build before the fixes) then the fixed MSI, each installed per-machine with throwaway accounts (2 members, 1 outsider). The log ended `done` and cleanup verified that the service, group, accounts and folders were gone.

| Case | Baseline | Fixed |
|---|---|---|
| RT-01 iSCSI data plane | VULNERABLE: an outsider logged in without a secret and read LBA 0 over 127.0.0.1:3260 | SAFE: every loopback target refused the outsider |
| RT-07 cross-member off | VULNERABLE: a non-owner member turned another member's vault off | SAFE: the non-owner's `off` replied "is not on" and `status` hid the vault |
| RT-08 volume ACL | VULNERABLE: another account listed and read the vault through the access path and the `\\?\Volume{GUID}` path | SAFE: the other member and the outsider were denied on the access path, the volume path and the raw device |
| Smoke (member) | n/a | PASS: create, on, write and read, status, off, on again, re-read, off, delete |

Findings of the live runs, all fixed before the final run:
- Run 1: the RT-08 read-back in `volume_acl` rejected the valid DACL NTFS writes (extra SYSTEM and Administrators entries), so `on` failed closed. Fixed with tests.
- Run 1: the RT-01 case read LBA 0 expecting NTFS bytes, but the vault disk is MBR, so a successful attack was reported as SAFE. Fixed in the case.
- Run 2: the RT-08 case matched `READ ` inside `DENIED-READ `. Fixed in the case.

The Microsoft iSCSI initiator accepts the one-way CHAP credential (the smoke test mounts and reads a vault). RT-09 and RT-10 stay accepted as debt, so no live case exists for them.

2026-12-22, the same runner with the released v0.1.0 MSI as baseline and the v0.1.1 code as the fixed build. The log ended `done` and cleanup was verified.

| Case | v0.1.0 | Fixed |
|---|---|---|
| RT-01, RT-07, RT-08 | SAFE | SAFE |
| RT-11 junction above the mount folder | VULNERABLE: a member's vault was mounted on a protected folder | SAFE: the mount folder was refused |
| RT-11 junction in place of the empty mount folder | SAFE: swapped in time, nothing mounted on the protected folder | SAFE: the same |
| Smoke (member) | n/a | PASS |

An earlier run of the fixed build failed every `on`: the check asked for read access to each parent folder, which ordinary accounts lack on `C:\Windows\Temp`. It now asks for traverse access only, with a test. RT-12 and RT-13 have no live attack case.
