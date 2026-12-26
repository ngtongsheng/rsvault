# Vault red team

Attacker-style review of Vault, written from the code and `docs/agents.md`. Each finding records its status: fixed, or accepted with a debt row.

## Threat model

### Product
Windows-only Rust CLI + per-machine service. A vault is a password-locked file. "On" decrypts it and mounts it
as an NTFS folder or drive letter; "off" leaves only the opaque file. A LocalSystem service (installed by the MSI)
owns the mount. Members of the local group `vvault Users` drive it; the vault password gates the plaintext.

Since v0.1.3 the account that installed Vault is also granted directly on the pipe and the `allowed-user` marker.
Read "member" below to include that account. The elevated runs of the first review (## Elevated run) predate this grant.

### Assets
- A1 Vault plaintext (the mounted NTFS contents).
- A2 The master key / per-sector keys and the user password.
- A3 Another user's vault data and its availability (one machine, many local accounts).
- A4 SYSTEM code execution (the service runs as LocalSystem).

### Attackers
- T1 A local non-admin account **outside** `vvault Users` (no vault password, no group, not the installing user).
- T2 A local non-admin account **inside** `vvault Users` (may drive the service; no other user's password).
- T3 Someone with write access to a victim's vault file (e.g. a shared/removable path), still no password.
- No remote attacker: the product claims loopback only. No admin attacker: the review assumes the attacker cannot elevate.

### Trust boundaries / entry points
- B1 CLI (runs as the user) -> service (LocalSystem) over named pipe `\\.\pipe\vvault` (one JSON line each).
- B2 The data plane: the service serves the decrypted vault over an **iSCSI target on 127.0.0.1** (ports 3260-3269).
- B3 The vault file on disk (header + XTS data area).
- B4 The MSI installer and the GitHub release pipeline.
- B5 The per-user registry `%APPDATA%\vvault\vaults.toml` and the client-supplied `app_dir` in the `on` request.

### What the product claims
"Password-locked"; off leaves "only an opaque file"; only `vvault Users` and the installing user may use the service; the vault "must never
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
  iSCSI login (`AuthMethod=None`, any `InitiatorName`, `TargetName=iqn.2026-12.local.vvault:<name>`); issue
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
  `vvault on` then fails for every vault until the attacker releases the ports.
- Evidence: by code reading; the error path and fixed range are in `server.rs`.
- Suggested fix: bind an OS-chosen ephemeral port (port 0) per vault and discover it internally instead of a fixed,
  user-bindable range; treat the listener as owned by the service, not a guessable public port.
- PoC: none: a live demonstration needs the ports held from a separate account's process concurrently with a member
  `on` (cross-process orchestration beyond one `RunAs` round-trip); the missing bound is visible in code.
  Status then: accepted (debt): a lasting denial of service of `on`, no data access. Fixed in the second review, design 8 of batch A. **proven** by the elevated run of the second review.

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
  not integrity; see Security notes). **proven**.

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
- PoC: none: running it would allocate ~4 GiB, so it was not run. Status then: accepted (debt). Fixed in the second
  review, design 6 of batch A. **by code reading**.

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
  Status then: accepted (debt): latent hardening, no default-reachable path. Fixed in the second review, design 1 of batch A. **by code reading**.

### RT-06 The hidden `serve-plain` command ships in the release binary
- Severity: **low** (hardening / extra attack surface).
- Attacker: T1 (runs it as themselves).
- Code: `src/cli.rs` keeps `ServePlain` (hidden) in the shipped CLI; `src/main.rs` serves an arbitrary
  file **unencrypted** as an iSCSI disk on 127.0.0.1 with no auth. It is not behind a build feature.
- Attack steps: `vvault serve-plain <file> --port <p>` exposes any file the caller can open over loopback iSCSI;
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
- Attacker: T2 (any `vvault Users` member). Precondition: a victim member has a vault on.
- Code: the service keeps one global table keyed by name for all users (`src/service.rs`,
  `mounted: Mutex<BTreeMap<String, VaultServer>>`); `off` detaches purely by name with no ownership check
  (`src/service.rs`, `src/ipc.rs` `Off { name }`); `status` returns every on vault's name across users
  (`src/service.rs`). The CLI's `off`/`status` look only at the caller's own registry
  (`src/main.rs`, `pick_on_vault`), so the per-user view is a CLI convention, not a service guarantee: a
  member can send a raw `{"op":"off","name":"<other>"}` line to the pipe (the pipe DACL admits the whole group,
  `src/ipc.rs`) and bypass it.
- Attack steps: a member opens `\\.\pipe\vvault`, sends `{"op":"status"}` to learn other members' on-vault names,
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
- Pipe anti-squat holds: the service creates `\\.\pipe\vvault` as a protected first instance and fails if squatted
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
| RT-08 | triage | critical | fix | Any local account, member or not, reads an on vault's files through its access path, the drive letter (global namespace) or `\\?\Volume{GUID}`. Claim broken: "only vvault Users may use the service; the password gates the plaintext". |
| K-pipe | known (pipe DACL `GRGW` lets members create pipe instances) | medium | debt | Traced `ipc::request`: the CLI checks `server_process_id` before its first write, so a rogue instance gets no password, and with no write it cannot impersonate (members also lack `SeImpersonatePrivilege`). What remains is a member DoS: their instances take connections and the CLI refuses them. Fix later: client opens with `GENERIC_READ \| FILE_WRITE_DATA` and the DACL drops `FILE_APPEND_DATA` for the group. |
| K-marker | known (client check is an impersonated marker open, not a SID compare) | low | debt | The kernel access check against a group-and-installing-user DACL is the access test; it honours deny-only and restricted tokens. Risk is only the marker ACL drifting, which needs an admin (trusted). Keep the debt row. |
| K-log | known (`service.log` never rotates) | medium | debt | Only members and the installing user reach the pipe, but each request appends a line in `%ProgramFiles%\vvault`, so a member can fill the system drive: lasting DoS. The log is readable by `Users` through the install folder ACL and lists vault names and client pids (low leak). Fix later: cap size and roll once. |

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
- PoC: now `fresh_volume::tests::rt_09_nothing_planted_survives` in `src/fresh_volume.rs`. Status then: accepted (debt,
  `docs/debt.md`): needs a race on the first `on` of a new vault; the fix needs a design change (close the window
  between format and `restrict`). Fixed in the second review, design 9 of batch A. **proven**: the elevated run of the second review won the race on v0.3.0.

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
- PoC: none. Status then: accepted (debt): no practical attack path found. Fixed in the second review, design 4 of batch A. **by code reading**.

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
- Residual, closed by the second review (design 1 of batch B): a local user could keep all 16 connections busy and so delay
  or block an `on`.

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

### RT-16 A shared vault's volume is open to every local account
- Severity: **high** if not closed (A1, A3). Found while planning shared vaults, never released.
- Attacker: T1, any local account. Precondition: a shared vault is on. exFAT has no access lists, and Windows does not check
  the list of an ordinary volume for paths on it.
- Fix: the service closes the volume before it shows a filesystem (`src/windows/closed_volume.rs`), see "A shared vault on
  Windows" in [architecture.md](architecture.md).
- Test: `RT-16-shared-*.ps1`. Each case also attacks the volume without the protection and must succeed there. Status:
  closed on a hosted Windows Server 2025; Windows 11 is still to be tested.

## Security notes

Moved to [SECURITY.md](../SECURITY.md).

## Elevated run

The baseline MSI of a new run must be a `vvault` build. rsvault releases (up to v0.3.1) no longer work as a baseline:
the runner and the cases look for the `vvault` service, pipe, group and target names, and the runner refuses to start
while rsvault is installed. The runs below were made on rsvault builds.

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

# Second review (v0.3.0)

2026-12-24. An independent attacker reviewed v0.3.0 (service, window, installer, workflows, dependencies) from a copy without
the first review, the debt list or the security notes, and worked without elevation. It did see the plan of this round, which
says that known gaps exist but not what they are. The triage below also decides every gap
that was still open from the first review. Nothing found was critical or high.

## Threat model (what differs)
- The Vault window and its password field, the MSI's repair and upgrade paths, and the release workflows are new since the
  first review and were in scope.
- A5, a new asset: which vaults exist and when they are used.
- T5, a new attacker: a local process that races or imitates the service to collect passwords.
- T6, a new attacker: someone who can influence the build or a published package.

## Findings
The attacker reported five. Three match known items and keep the old number.

| Attacker's finding | Here | |
|---|---|---|
| Unauthenticated local connections use up the iSCSI connection cap | RT-12 residual | found again, now **proven** |
| Argon2 cost chosen by the file runs under the service's only lock | RT-04 | found again |
| The service log is readable by every user and names their vaults | K-log | found again; it adds the read side |
| Discovery without a login lists the names of vaults that are on | RT-14 | new |
| The winget manifest names an old version | RT-15 | new |

### RT-14 Any local account learns the names of vaults that are on
- Severity: **low** (A5; no vault data).
- Attacker: T1, while a vault is on.
- Code: a discovery session needs no CHAP (`src/iscsi/login.rs`), and `SendTargets` returns the target name, which holds the vault name
  (`iqn` in `src/server.rs`). Added in triage: the disk's serial number is the vault name too (`VaultServer::start`), and Windows
  shows disk serial numbers to accounts without administrator rights (checked with `Get-Disk`).
- Evidence: by code reading (`tests/loopback.rs::discovery_session_lists_the_loopback_target` uses the same path), then
  **proven** by the elevated run of the second review.
- Status: fixed; see design 7 of batch A.

### RT-15 The winget manifests are tied to one old version
- Severity: **low** (packaging; no attacker gains anything from it).
- Code: the three files in `packaging/winget/` say 0.1.4, and `scripts/winget-manifest.ps1` fills in only the hash.
- Corrected in triage: the attacker expected a newer `SHA256SUMS` to give a manifest that points at the 0.1.4 installer. It does not:
  the script looks for the 0.1.4 file name in the list and stops. The defect is that no newer release can be published with it.
- Evidence: `cargo test --test redteam_second rt_15 -- --ignored` fails with `rsvault-0.1.4-x86_64.msi not found`. **proven**.
- Status: fixed; see design 2 of batch B.

## Checked, no finding
- Vault format: the header tag covers every field, the wrapped key has a fresh salt and nonce, the backup copy cannot be written
  through the disk, and an interrupted `create` leaves nothing that opens.
- Password path: the client compares the pipe server's process with the service's before it sends anything; requests are bounded,
  and neither logs nor parse errors show a password.
- Paths: the service uses the vault list, the vault file and the mount folder only as the client, and serves the file handle, not the
  path. Links and mapped drives in the mount path are refused.
- Volume access list: set on the volume GUID path before a folder or letter exists, then read back.
- iSCSI: every way around CHAP into a normal session is refused; sizes are checked before memory is set aside.
- Window: the password is never in a growing buffer or in the text field's undo history; closing a dialog drops it.
- MSI: account ids are checked before they reach an access list or a command line; a repair grants the group only.
- Workflows and scripts: tool versions and the WiX hash are pinned, the tag must match `Cargo.toml`, and artifacts are attested.
- Dependencies: nothing abandoned or misspelled stood out. No advisory scan was run.

## Triage of the second review

Rule for this round: everything is fixed, whatever its severity. `accepted` means that no clean fix exists. There is no critical or
high finding to reproduce. Three proofs of concept in `tests/redteam_second.rs` fail as stated, one from the attacker and two written in
triage; the rest was traced in the code.
Batch A is the service, pipe, mount and installer; batch B is the rest. A fix that spans both is in A.

| RT | Source | Severity | Decision | Batch | Reason |
|---|---|---|---|---|---|
| RT-01 residual | known | low | accepted | - | One-way CHAP with MD5. Mutual CHAP needs the initiator's own secret, which Windows keeps once per machine, so setting it would change the user's other iSCSI connections. It would also add nothing: the service holds the port from before the initiator connects until after it has left. MD5 is used over a random 96-bit secret that lives for one `on`, where collisions do not help an attacker. |
| RT-02 | known | medium | fix | A | Ten fixed ports that any account can hold. |
| RT-03 | known | low | by design | - | XTS has no integrity; detecting changes needs a new format. |
| RT-04 | both | medium | fix | A | One crafted vault file of a member's own stops `on`, `off` and `status` for everyone. |
| RT-05 | known | low | fix | A | Helper programs are started by bare name. |
| RT-07 residual | known | low | fix | A | One name table for all accounts. |
| RT-09 | known | medium | fix | A | Another account can leave a folder of its own in a new vault. |
| RT-10 | known | low | fix | A | The volume is granted to whoever owns a process id. |
| RT-12 residual | both | medium (was low) | fix; flood accepted | B | The proof needs 16 idle connections and no rights, and it blocks every `on` for as long as they are renewed. Idle connections no longer do that. A fast enough flood still can, and no clean fix exists. |
| RT-14 | attacker | low | fix | A | Vault names leave the service in the target name and the disk serial number. |
| RT-15 | attacker | low | fix | B | The manifests cannot be filled for a new release. |
| K-pipe | known | medium | fix | A | Members can create instances of the service's pipe. |
| K-marker | known | low | rejected | - | Not a defect. Windows checks the client's token against an access list that names the group and the installing user. Comparing ids by hand would be weaker, as it misses deny-only groups and restricted tokens. Only an administrator can change that list, and a missing file refuses everyone. |
| K-log | both | medium | fix | A | The log grows without limit, and every account can read it. |
| K-pid (the `sc.exe queryex` row in `docs/debt.md`) | known | low | fix | A | `wmi`, already a dependency, gives the same number without a helper program or text parsing. |

No finding is `needs owner`: no design below changes the vault format, an exit code, a JSON shape or the command syntax, adds a crate to
`Cargo.lock` or needs `unsafe`.

## Fix designs

"Tried" marks a Windows behaviour that a throwaway program confirmed without elevation. "Assumed" marks one that only a mounted
vault can confirm; each has a case, and the code must fail closed and say which check refused.

### Batch A, in this order

**1. RT-05 and K-pid: no helper by bare name.** Status: fixed.
- Fixed: every helper is started by its path below `%SystemRoot%`, and WMI gives the service's process id.
  `rt_05_helpers_are_absolute_paths_that_exist`, `k_pid_reads_the_process_id_of_a_running_service`.
- Root cause: `Command::new("reg.exe")` and similar leave the choice of program to a search. For the service that search starts in
  the install folder. For the portable exe it starts in the folder the exe was unpacked to, before the password is sent.
- Design: `hidden_process` gets one function that builds a path below `%SystemRoot%` and fails if the variable is missing. `automount`
  (`reg.exe`), `volume_acl` (`icacls.exe`, which has its own copy of this) and `explorer` (`explorer.exe`, `powershell.exe`) use it. `sc.exe` goes:
  `service_pid` asks WMI for `ProcessId` and `State` of `Win32_Service` where the name is `vvault`. No row means not installed; 0 means
  not running. Tried: works without elevation, about 30 ms.
- Files: `src/hidden_process.rs`, `src/automount.rs`, `src/explorer.rs`, `src/volume_acl.rs`, `src/service.rs`, `src/storage.rs`.
- Tests: `hidden_process::tests::rt_05_helpers_are_absolute_paths_that_exist`,
  `storage::tests::k_pid_reads_the_process_id_of_a_running_service` (a Windows service that always runs, not Vault). No case.

**2. K-log: a private log with a size limit.** Status: fixed.
- Fixed: as designed. `k_log_rolls_once_and_stays_under_the_limit` and the Sandbox install test, which reads the access list
  back as an administrator and is refused as a standard user.
- Root cause: the log is a plain file in the install folder, which every account can read, and nothing limits it.
- Design: `setup.ps1` creates the folder `service` in the install folder with the access list
  `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`, sets it again on every install and repair, and deletes the old `service.log`. Uninstall
  removes the folder. The service writes `service\service.log` under a mutex. At 1 MiB it renames the file to `service.log.1`,
  replacing the one before, so the log never takes more than about 2 MiB. A line is cut at 1 KiB, and control characters are
  escaped, because error texts can hold a path the client chose. The service never creates the folder: if it is missing, nothing is
  logged, rather than logged where all can read it.
- Files: `src/service.rs`, a new `src/service_log.rs`, `wix/setup.ps1`.
- Tests: `service_log::tests::k_log_rolls_once_and_stays_under_the_limit`, `k_log_escapes_and_cuts_a_line`,
  `k_log_writes_nothing_without_its_folder`. The access list is read back in the Sandbox install test. No case.

**3. K-pipe: members connect but cannot serve.** Status: fixed.
- Fixed: as designed. `k_pipe_a_member_cannot_create_an_instance`, `k_pipe_a_silent_client_is_dropped_at_the_deadline`.
  The attacker in `RT-07-cross-member-off.ps1` now asks for the same rights, as .NET's default is refused.
- Root cause: the pipe grants `GRGW`, and generic write on a pipe includes `FILE_CREATE_PIPE_INSTANCE` (0x4), because `interprocess`
  clients ask for generic write.
- Design: grant the group and the installing user `0x12018b`: generic read, `FILE_WRITE_DATA` and `FILE_WRITE_ATTRIBUTES`. The client opens the pipe
  with `std`'s `OpenOptions` (`access_mode` generic read plus 0x102, `FILE_FLAG_OVERLAPPED`, as the crate's conversion requires), converts
  the handle to `DuplexPipeStream`, and checks the server's process as before. "All instances busy" (231) is retried until the present
  5 seconds are over. Tried: this client connects, reads the server's process id and exchanges messages; the crate's own
  client and a second instance are both refused with access denied.
- Same root, the pipe made busy: a client that connects and stays silent holds a thread for ever. Read the request with
  `set_nonblocking(true)` in a loop that ends after 10 seconds, then switch back for the reply. Tried: a silent client reads as 0 bytes
  at once, so 0 means "wait" until the deadline, not the end of the stream.
- Found in the close-out: a member could still hold a thread by not reading the reply, as the service flushed it. The reply
  is now written into a pipe buffer that holds the largest one and is not flushed; the client can read it after the
  service has closed its end. `ipc::tests::k_pipe_a_client_that_never_reads_does_not_hold_the_service` failed before and
  passes. Not re-checked by the attacker. The elevated run has no case for it and shows only that replies still arrive.
- An older portable `rsvault.exe` can no longer reach a newer service and reports `service_unavailable`. The MSI replaces both sides together.
- Files: `src/ipc.rs`, `src/service.rs`, `docs/architecture/09-access-layers.svg` (it quotes the access list).
- Tests: `ipc::tests::k_pipe_a_member_cannot_create_an_instance`, `k_pipe_a_silent_client_is_dropped_at_the_deadline`. The existing
  `carries_a_request` listener runs as the test user, and accepting creates the next instance: give that test's own descriptor an
  extra full-access entry and test the shipped one by its text. No case; the smoke test covers a real member.

**4. RT-10: prove whose account it is.** Status: fixed.
- Fixed: as designed, for `on`, `off` and `status`. `rt_10_the_clients_own_account_is_confirmed`,
  `rt_10_another_account_is_refused`.
- Checked in the Sandbox install test: the service as LocalSystem confirmed both an administrator and a standard user. If Windows ever
  refuses the probe, the request fails with "cannot confirm which account is asking" and the reason.
- Root cause: `client_sid` asks who owns a process id, and that process may no longer be the client. No crate in `Cargo.lock` reads a token's
  account safely: `interprocess` gives only the process id, and `windows` is `unsafe` to call.
- Design: use the id from WMI as a claim and let Windows check it. The service creates a pipe with a random name, first
  instance only, and the access list `D:P(A;;GA;;;SY)(A;;0x12018b;;;<claimed id>)`. It impersonates the client and opens that pipe for
  reading. Success proves that the client's token holds that account; access denied or any error refuses the request
  with "cannot confirm which account is asking". Tried: a claimed id that is the client's opens, another is denied.
- Files: a new `src/client_account.rs`, `src/service.rs`.
- Tests: `client_account::tests::rt_10_the_clients_own_account_is_confirmed`, `rt_10_another_account_is_refused`, both through a real pipe
  client. No case; the smoke test shows that a real member passes.

**5. RT-07 residual: vaults belong to an account.** Status: fixed. Needs 4.
- Fixed: as designed. The name is reserved before the files are opened, so a vault that is on still answers "already on".
  `rt_07_two_accounts_may_use_one_name`, `rt_07_off_with_several_matches_prefers_the_callers`, `rt_07_one_file_is_opened_once`.
- Root cause: `mounted` is keyed by name alone.
- Design: key it by (account id, name). `on` conflicts only with the caller's own entry, so another account's name is neither blocked
  nor revealed. `off` and `status` keep the present test, an impersonated open of the volume root. `off` looks at every entry with
  that name: a member matches only their own. An administrator can match several; then the entry of the caller's account wins,
  and without one the answer is an error that turns nothing off. `status` lists a name once and prefers the caller's entry.
- Two accounts, or two names, can point at one vault file. The service opens it with read sharing only, so Windows refuses a
  second `on` of the same file whatever it is called.
- Files: `src/service.rs`, a new `src/mounted_vaults.rs` for the table.
- Tests: `mounted_vaults::tests::rt_07_two_accounts_may_use_one_name`, `rt_07_off_with_several_matches_prefers_the_callers`,
  `service::tests::rt_07_one_file_is_opened_once`. Case: `RT-07-same-name.ps1`, two members turn on vaults of the same name, and each
  sees and turns off only their own.

**6. RT-04: bounded work, outside the lock.** Status: fixed. Needs 5.
- Fixed: as designed. `rt_04_unlock_refuses_costs_above_what_any_release_wrote` and the five unit tests below.
- Root cause: the header may ask for 4 GiB, 64 passes and 64 lanes, and `Host::on` holds the only lock while it runs.
- Costs ever written: 256 MiB, 3 passes, 4 lanes. `KdfParams::default()` is the same in every tag from v0.1.0 to v0.3.0,
  `create` has no option to change it, and only tests use other values, all lower.
- Design, caps: `MAX_M_COST_KIB` 256 * 1024, `MAX_T_COST` 3, `MAX_P_COST` 4, defined next to the default with a note that raising the default
  raises them. The error stays "corrupt vault header".
- Design, locks: three instead of one.
  - The table lock is held only to read or change the table. `status` copies what it needs and checks ownership after releasing it.
  - A key-derivation lock lets one Argon2 run at a time, so memory stays at 256 MiB however many ask.
  - A storage lock covers attach and detach, which share the automount setting and the initiator.
- `on`: confirm the account and open the files as the client with no lock held. Reserve (account, name) in the table, or answer
  "already on". Unlock under the key-derivation lock, attach under the storage lock, then turn the reservation into an entry.
  A guard removes the reservation on every other way out. An account has one `on` in progress; its next one waits, so
  one member can put only one derivation, two runs at most, ahead of the others.
- `off` on a reservation answers "is not on". `off_all` sets a stopping flag, takes the storage lock, then empties the table; `on` checks
  the flag after it gets the storage lock.
- Left over: a vault file on storage that hangs can hold the storage lock until Windows gives up on the disk. That delays other
  `on` and `off` requests, not `status`.
- Files: `src/vault/crypto.rs`, `src/service.rs`, `src/mounted_vaults.rs`, `src/server.rs` (unlock before the port is bound), `docs/format.md`.
- Tests: `tests/redteam_second.rs::rt_04_unlock_refuses_costs_above_what_any_release_wrote`,
  `vault::crypto::tests::rt_04_the_default_cost_is_within_the_caps`, `mounted_vaults::tests::rt_04_a_second_on_of_one_vault_is_refused`,
  `rt_04_a_failed_on_frees_its_reservation`, `rt_04_the_table_is_free_while_a_vault_unlocks`. No case; the smoke test covers `on` and `off`.

**7. RT-14: opaque names on the wire.** Status: fixed. Needs 5, which stores the target name with the entry.
- Fixed: as designed. A clean-up that fails before an attach is logged and does not stop it.
  `rt_14_target_and_serial_do_not_hold_the_vault_name`, `rt_14_only_unknown_sessions_of_ours_are_stale`.
- Root cause: the vault name doubles as the target name and the disk serial number.
- Design: each `on` draws 64 random bits, written as 16 hex digits. The target name is `iqn.2026-12.local.vvault:<id>` and the serial
  number is `<id>`. Two accounts with one vault name then also have two targets, which 5 needs.
- Clean-up after a crash can no longer derive the target name. Instead, detach every session whose target name starts with
  `iqn.2026-12.local.vvault:` and is not in the table. Do this under the storage lock, before each attach and when `off` finds no such vault.
  It also covers a detach that failed earlier.
- Assumed: Windows accepts a new serial number for a disk it has seen. That is the state of any vault opened on a second PC;
  `attach` already handles a disk that comes up offline or read-only.
- Left over: the NTFS label is still the vault name. It is what the owner sees in Explorer, existing vaults carry it, and an
  owner can change it there. Discovery still shows that some vault is on, as the open port does.
- Files: `src/server.rs`, `src/service.rs`, `src/mount.rs`, `src/storage.rs`, `src/iscsi/scsi.rs` (comment), the RT-01 case (below).
- Tests: `server::tests::rt_14_target_and_serial_do_not_hold_the_vault_name`, `mount::tests::rt_14_only_unknown_sessions_of_ours_are_stale`. Case:
  `RT-14-vault-name.ps1`, an outsider runs discovery on every loopback listener and reads disk serial numbers.
- `RT-01-iscsi-data-plane.ps1` assumes the old name and ports. It must find the listeners with `Get-NetTCPConnection` and the target
  name through discovery, or it can only report `ERROR`.

**8. RT-02: a port chosen by Windows.** Status: fixed. Needs 2 for the folder and 7 for the clean-up.
- Fixed: as designed, but listed portals that no vault uses are removed before every attach, not only the first.
  `rt_02_the_port_is_not_one_of_the_old_ten`, `rt_02_the_limit_counts_one_account`,
  `rt_02_ports_survive_a_restart_until_removed`.
- Root cause: ten known ports, first come, first served.
- Design: bind port 0 and pass the result on. `storage.rs` already takes the port as a number in `New`, `Connect`, `Update` and
  `Remove`. The limit of ten becomes ten per account, counted in the table with reservations, with the same message, so one member
  cannot use up the others' share.
- Windows remembers a portal until it is removed. Ten fixed ports bounded what a crash left behind; free ports do not. So the
  service writes each port to `service\portals` before it adds the portal and takes it out after removing it. Before the first
  attach of a run it removes the 127.0.0.1 portals listed there, and no others, as another program may own them.
- Assumed: the Microsoft initiator accepts a portal in the dynamic port range. The Sandbox install test supports it: `on` gets as far as
  v0.3.0 does there, past the portal and the login, and stops at the disk, which a Sandbox never shows.
- Files: `src/server.rs`, `src/service.rs`, `src/mount.rs`, a new `src/portal_list.rs`, `scripts/bench.ps1` and `scripts/two-vaults.ps1` (port
  checks), `docs/architecture.md`.
- Tests: `server::tests::rt_02_the_port_is_not_one_of_the_old_ten`, `mounted_vaults::tests::rt_02_the_limit_counts_one_account`,
  `portal_list::tests::rt_02_ports_survive_a_restart_until_removed`. Case: `RT-02-ports-held.ps1`, an outsider holds 3260-3269 while a
  member turns a vault on.

**9. RT-09: a new vault is emptied before it is handed over.** Status: fixed. Do this last.
- Fixed, with steps 4 and 5 replaced. `rt_09_nothing_planted_survives`, `rt_09_a_link_is_deleted_not_followed`,
  `rt_09_a_foreign_entry_that_stays_is_refused`, `rt_09_sector_0_reaches_the_file_only_when_committed`.
- Why step 4 is gone: the outsider can still reach a planted folder by its path after the reconnect, so while SYSTEM ran
  `icacls /setowner` on an item they could swap it for a link and have SYSTEM change another file.
- Why step 5 is different: its assumption is wrong. In a Sandbox, on a real new volume, Windows itself lets `Authenticated Users`
  add files in `System Volume Information\ClientRecoveryPasswordRotation`; the check would have refused every new vault.
- Instead, `System Volume Information` is only read: a link, or an item owned by anyone but SYSTEM, Administrators, a Windows
  service account or the vault's owner, refuses the `on` with its path. Only an owner, or someone the owner's list lets, can change a list,
  so what Windows made there is as Windows left it.
- Sector 0 is held from the moment Windows reports the disk as RAW, not from a look at its signature.
- Checked in a Sandbox with this code run as SYSTEM on a virtual disk, not over iSCSI: planted folders were removed, an open handle was
  dead after the reconnect, a file planted in the Windows folder and a folder that shuts SYSTEM out were refused, and the owner could write.
- Assumed: over iSCSI, reconnecting to the running target brings the disk back formatted. If not, the first `on` says "the new volume is
  gone after reconnecting". Reading owners needs `powershell.exe` as SYSTEM; if it cannot run, the first `on` says "cannot check who owns".
- What others can reach: from the end of the format until `restrict`, any account can open the volume by its GUID path and create
  files in it. There is no drive letter, as automount is off during attach, and no folder yet. The raw device is closed to
  standard accounts (checked in the first review).
- Root cause: Windows formats with a root that others can write, there is no parameter to change that, and `restrict` looks only at the root.
- Design: accept that the window exists, and let nothing from it survive. When Windows reports the disk as RAW:
  1. Attach, format and `restrict` as today, but add no folder or letter.
  2. Run the normal `detach`, then connect again to the same running target. The disk device goes away, and every handle opened in the
     window with it. No new Windows behaviour is needed: this is `off` followed by `on`, which the smoke test already does.
  3. The root now comes up closed. Remove everything in it except `System Volume Information`. Links are deleted, never followed.
     Nothing can be lost, as the owner has never had access.
  4. In `System Volume Information`, delete links, and make Administrators the owner of the folder and of each item with
     `icacls /setowner /L`, one item at a time. An owner can always change an access list, so this comes before the next check.
  5. Read every access list with `icacls /save /T`. Any account other than SYSTEM, Administrators and the owner refuses the `on`, with the path
     in the error.
  6. Only then add the folder or letter.
- A failure or crash halfway must not leave a vault that looks finished, because the next `on` would skip these steps. The
  service owns the disk, so it can prevent that without Windows: if sector 0 has no `55 AA` signature when the vault opens, the server
  keeps writes to sector 0 in memory and answers reads from there. It writes the sector to the file after step 5. Until then
  the file still reads as RAW, and the next `on` formats it again.
- Assumed: Windows puts only SYSTEM and Administrators on what it creates in `System Volume Information`. If not, the first `on` of
  every new vault fails with the path and the access list in the error, and existing vaults are not affected.
- Left over: an account that keeps racing can make a first `on` fail. It cannot keep access.
- Rejected: requiring an exact list of root entries (it breaks on any extra Windows file); taking the disk offline and online
  (a path no release has used on a fresh disk); shipping a formatted image and growing it (more unproven steps).
- Files: `src/mount.rs`, `src/volume_acl.rs`, a new `src/fresh_volume.rs` for steps 3 to 5, `src/server.rs` (sector 0).
- Tests: `tests/redteam.rs::rt_09_restrict_leaves_no_foreign_grant_below_the_root` replays only `restrict`'s arguments and cannot see a
  later step, so move it to `fresh_volume::tests::rt_09_nothing_planted_survives`, with the same planted folder and the same assertion
  against the real function. The new owner is a parameter there, as only SYSTEM can give files away. Add
  `rt_09_a_link_is_deleted_not_followed`, `rt_09_a_foreign_entry_that_stays_is_refused` and
  `server::tests::rt_09_sector_0_reaches_the_file_only_when_committed`. Case: `RT-09-first-on-race.ps1`, an outsider polls for new
  volumes, opens the root and plants a folder with its own access list while a member turns on a new vault. `SAFE` needs proof that
  the outsider planted it; if the race was never won, the result is `ERROR`.

### Batch B, in this order

**1. RT-12 residual: silent connections make room.** Status: fixed for silent connections; a fast enough flood is
accepted (below). A full list of 64 unproven connections drops its
oldest instead of the new one (`src/iscsi/unproven.rs`). Corrected while building: shutting the oldest socket down does not wake
its blocked read on Windows, so its thread would have lived out the 10 seconds and the number of threads had no bound. Each
connection now gets a flag, and an unproven one reads without blocking and looks at it every 10 ms. Tests:
`rt_12_silent_connections_do_not_lock_out_the_initiator`, `rt_12_an_authenticated_session_is_never_dropped_for_a_new_one`.
- Root cause: connections that have proved nothing count against the same limit as the initiator's, and a new one is the one dropped.
- Design: keep a list of the connections that have not proved the CHAP secret, oldest first, up to 64. When it is full, shut down the
  oldest socket and accept the new one. A connection leaves the list when its deadline is lifted (the callback in
  `serve_stream`) or when it ends. Connections that have proved the secret are never dropped, and only the service's initiator can have
  one. The 10-second deadline stays.
- Why not one per process or account: the target cannot see who connects without `unsafe`.
- Left over: to push out a login, an attacker must open as many connections as the list holds while the login runs.
- **Reopened by the re-check. The flood is made harder in the close-out and then accepted.** Silent connections, the
  finding as reported, are fixed. A fast enough flood of new connections can still block an `on`.
  - Cause found: a login takes three round trips, and each waited for the next look at the socket, up to 10 ms or more.
    One thread opened 64 connections in about 14 ms.
  - Changed: a silent connection is looked at again after 50 microseconds, doubling to 10 ms, and the list holds 256
    instead of 64. Exempting connections that have begun CHAP was rejected: any account can begin it.
  - Measured, logins of 20 that got through while one thread flooded. As re-checked: 4 (release build), 13 (debug).
    Changed, a run on its own: 20 in six debug runs, also limited to 4 and to 2 processors. Changed, five runs in a row:
    two got all 20, three got 12, 19 and 16. With every processor kept busy by other programs: 12 and 13.
    Alternating with the re-checked code, the attacker keeping 256 connections: 20, 20, 15, 2 against 1, 0, 0, 2.
  - `rt_12_a_stream_of_new_connections_does_not_push_out_a_login` is therefore ignored as accepted and not part of
    the default run: its result depends on the machine, and each run uses thousands of ports.
  - The deterministic RT-12 tests stay in the default run. The change itself has no test there, was not re-checked by
    the attacker, and the elevated run only shows that the Microsoft initiator still logs in.
- Left over, no clean fix: the target cannot see which process connects without `unsafe`, and whatever a login does
  before it proves the secret, any account can do too.
- Files: `src/iscsi/peer.rs`, `src/iscsi/unproven.rs`.
- Tests: `tests/redteam_second.rs::rt_12_silent_connections_do_not_lock_out_the_initiator`,
  `iscsi::tests::rt_12_an_authenticated_session_is_never_dropped_for_a_new_one`. The existing
  `connections_over_the_cap_are_dropped_until_one_ends` asserts the old rule: change it to expect the oldest one to be dropped. No case.

**2. RT-15: manifests follow the release.** Status: fixed. The templates hold placeholders and
`scripts/winget-manifest.ps1` fills version and hash into all three. Test:
`rt_15_winget_manifests_name_the_release_they_are_filled_from`.
- Root cause: the version is written in three template files and never replaced.
- Design: the templates hold the placeholder `0.0.0` in `PackageVersion` and `InstallerUrl`. The script takes the version from the one
  `vvault-<version>-x86_64.msi` line in `SHA256SUMS`, stops if there is none or more than one, and fills all three files.
- Files: `scripts/winget-manifest.ps1`, `packaging/winget/*.yaml`.
- Test: `tests/redteam_second.rs::rt_15_winget_manifests_name_the_release_they_are_filled_from`. No case.


## Re-check (second review)

Independent re-check of every finding fixed in this round, by the attacker. The fixer's code and tests were read, the
regression tests run (`cargo test`, all green; the one reopened test is `#[ignore]`d), the attack logic traced as far as
it runs without a mount, and one variant tried per fix. Elevated confirmation of the mount-only paths is the owner's run
(## Elevated run of the second review). One fix was found wanting: RT-12's connection flood still turned legitimate logins away. Afterwards the flood was made
harder, not closed, and is accepted (design 1 of batch B); there was no second re-check. The verdicts below describe the
code as it was re-checked.

| RT | Verdict | Evidence |
|---|---|---|
| RT-02 | closed | Port comes from `bind_loopback(0)`, never 3260-3269 (`server::tests::rt_02_the_port_is_not_one_of_the_old_ten`); the ten-port cap became ten **per account** counted with reservations, so one member cannot exhaust another's share (`mounted_vaults::tests::rt_02_the_limit_counts_one_account`); `PortalList` persists ports across a restart for clean-up (`portal_list::tests::rt_02_ports_survive_a_restart_until_removed`). Variant: holding 3260-3269 no longer matters, the service never binds them. The initiator accepting a dynamic-range portal was assumed; `RT-02-ports-held.ps1` is the case. Confirmed by the elevated run. |
| RT-04 | closed | `derive_kek` (`src/vault/crypto.rs`) rejects `m_cost > 256 MiB`, `t_cost > 3`, `p_cost > 4` with `BadHeader` **before** `Params::new`, so a crafted header cannot force a resource blow-up (`tests/redteam_second.rs::rt_04_unlock_refuses_costs_above_what_any_release_wrote`, three fields in both header copies). A global `DERIVING` mutex serialises Argon2, bounding memory at one 256 MiB run however many ask (`rt_04_the_default_cost_is_within_the_caps`). The table lock no longer wraps unlock/attach, and one `on` per account is in progress at a time, so a member queues at most two derivations ahead of others (`mounted_vaults::tests::rt_04_*`). Variant: a header asking for 256 MiB + 1 KiB is refused, as are over-cost t/p. closed by code reading and tests; no live case. |
| RT-05 | closed | Every helper is started by an absolute path under `%SystemRoot%`, failing closed if the variable is unset (`hidden_process::system_program`); `reg.exe`, `icacls.exe`, `powershell.exe`, `explorer.exe` all route through it (`hidden_process::tests::rt_05_helpers_are_absolute_paths_that_exist`). `grep` finds no remaining bare-name `Command::new` of a system tool in non-test code. The `sc.exe` text-parse is gone, replaced by WMI `service_process_id`. closed by code reading and tests; no live case. |
| RT-07 residual | closed | The table is keyed by `(account SID, name)` (`mounted_vaults`): `reserve` conflicts only with the caller's own entry, `pick_to_turn_off` and `one_per_name` prefer the caller's, and `off`/`status` still gate on an impersonated open of the recorded volume root (`Host::visible`, under the attachments lock). Two accounts may hold one name; one file opens once (`FILE_SHARE_READ` only, `service::tests::rt_07_one_file_is_opened_once`). Case `RT-07-same-name.ps1`. Confirmed by the elevated run, the impersonated-open path included. |
| RT-09 | closed | After format the root is restricted, the target is detached and reconnected (dropping every handle opened in the window), then `fresh_volume::empty` removes everything but `System Volume Information`, deleting links without following them and refusing if that folder holds a link or an entry owned by anyone but Windows or the vault's owner (`fresh_volume::tests::rt_09_nothing_planted_survives`, `..a_link_is_deleted_not_followed`, `..a_foreign_entry_that_stays_is_refused`). Sector 0 is held in memory until after the checks, so a crash leaves a file that still reads RAW and is reformatted (`server::tests::rt_09_sector_0_reaches_the_file_only_when_committed`, `held_sector`). Variant traced: the attacker's path survives the reconnect only as a dead handle. The assumption that Windows puts only SYSTEM/Administrators in `System Volume Information` fails closed with the path in the error. Case `RT-09-first-on-race.ps1`. Confirmed by the elevated run, where the first `on` of new vaults passed the owner check (a sandbox probe of those owners during the re-check had not located its test volume). |
| RT-10 | closed | The pid-owner SID is now only a claim Windows checks: the service makes a first-instance-only pipe whose DACL grants SYSTEM and the claimed SID alone, then opens it while impersonating the client; success proves the client's token holds that account, anything else refuses with "cannot confirm which account is asking" (`client_account`, `rt_10_the_clients_own_account_is_confirmed`, `rt_10_another_account_is_refused`, both over a real pipe). Pid reuse no longer grants another account the vault. closed by code reading and tests; no live case (the elevated run shows that real members pass the check). |
| RT-12 residual | silent connections closed, flood accepted | The fix drops the **oldest unproven** connection when the list of 64 is full and never drops an authenticated one (`iscsi::tests::rt_12_an_authenticated_session_is_never_dropped_for_a_new_one`, `tests/redteam_second.rs::rt_12_silent_connections_do_not_lock_out_the_initiator` both pass). But the service's own login is itself unproven during its three CHAP round-trips, so a single thread opening connections faster than a login completes evicts legitimate logins mid-handshake: `tests/redteam_second.rs::rt_12_flood::rt_12_a_stream_of_new_connections_does_not_push_out_a_login` observed 12 of 20 good-secret logins getting through while one thread opened ~1950 connections in ~430 ms (`#[ignore = "RT-12 reopened"]`). The "blocks every `on`" availability finding stands under a sustained flood; the design's own "left over" note anticipates this. Severity medium (availability). Accepted after a partial mitigation, see design 1 of batch B. |
| RT-14 | closed | The target name and disk serial are 64 random bits per `on`, not the vault name (`server::tests::rt_14_target_and_serial_do_not_hold_the_vault_name`, 16 hex digits, fresh each time); crash clean-up detaches by the `iqn.2026-12.local.vvault:` prefix, not by a name it can no longer derive (`mount::tests::rt_14_only_unknown_sessions_of_ours_are_stale`). Left over and documented: the NTFS label is still the vault name. Case `RT-14-vault-name.ps1`. Confirmed by the elevated run. |
| RT-15 | closed | The three templates carry `0.0.0` and all-zero hash placeholders; `winget-manifest.ps1` takes the version from the single `vvault-<version>-x86_64.msi` line in `SHA256SUMS` (erroring on none or several) and fills version and hash into all three (`tests/redteam_second.rs::rt_15_winget_manifests_name_the_release_they_are_filled_from`, run against a synthetic SHA256SUMS). A new release can now be published. closed by code reading and tests; no live case. |
| K-pipe | closed | The pipe grants members `0x12018b` (generic read, `FILE_WRITE_DATA`, `FILE_WRITE_ATTRIBUTES`), without `FILE_CREATE_PIPE_INSTANCE`, so a member connects but cannot serve others' clients (`ipc::tests::k_pipe_a_member_cannot_create_an_instance`); `RT-07-cross-member-off.ps1` now opens with exactly those rights, the .NET default being refused. A silent client is dropped at a 10 s deadline via non-blocking reads (`k_pipe_a_silent_client_is_dropped_at_the_deadline`). Left over then: a member could hold a serving thread by not reading the reply (fixed afterwards, design 3 of batch A). closed by code reading and tests; no live case for the attacks (the elevated run shows that a real member connects with those rights). |
| K-log | closed | The log lives in `service`, created by `setup.ps1` with `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` and re-set on every install/repair, the old public `service.log` deleted; the service never creates the folder, so a missing one means no log rather than a world-readable one (`service_log::tests::k_log_writes_nothing_without_its_folder`). It rolls once at 1 MiB (`k_log_rolls_once_and_stays_under_the_limit`, ~2 MiB ceiling) and escapes control characters and cuts a line at 1 KiB so a client-chosen path cannot forge a line (`k_log_escapes_and_cuts_a_line`). The sandbox install test reads the folder's DACL back as admin and is refused as a standard user. closed by code reading, tests and the sandbox install test; no live case in the elevated run. |
| K-pid | closed | `storage::service_process_id` reads `Win32_Service.ProcessId` over WMI (0/absent -> not running), with no helper process or text parsing (`storage::tests::k_pid_reads_the_process_id_of_a_running_service`). closed by code reading and tests; no live case. |

### New findings this round

None beyond RT-12 above. The changed code was read for denial of service and a broken `on` for honest
users: the per-account reservation can make an honest `on` wait only behind that same account's own in-progress `on`;
the split locks keep one account's slow unlock from blocking others' `status`/`off`; `fresh_volume` and `held_sector`
fail closed. The one availability hole found is RT-12's, which keeps its id.

## Elevated run of the second review

2026-12-25, maintainer-run `scripts/redteam/run-elevated.ps1` on Windows 11: the released v0.3.0 MSI as baseline, then an
MSI of the fixed code (still numbered 0.3.0), each installed per-machine with throwaway accounts (2 members, 1 outsider).
Each case ran once per build. The log ended `done`, cleanup was verified, and the rsvault installed before the run was
put back with its service running.

| Case | v0.3.0 | Fixed |
|---|---|---|
| RT-02 ten ports held | VULNERABLE: an outsider holding 3260-3269 blocked a member's `on` | SAFE: the vault came on while the ports were held |
| RT-07 two vaults of one name | VULNERABLE: the second member was told the name was already on | SAFE: both were on at once, and each member saw and turned off only their own |
| RT-09 first-`on` race | VULNERABLE: the outsider kept an open file and could list the folder it planted | SAFE: the outsider planted again; the folder and the open file were gone when the vault came on |
| RT-14 vault name | VULNERABLE: an outsider read the name from the target and the disk serial number | SAFE: the outsider saw the target and the disk, neither with the name |
| RT-01 iSCSI data plane | SAFE | SAFE: every loopback target refused the outsider |
| RT-07 raw `off` by a non-owner | SAFE | SAFE: `status` hid the vault and `off` left it on |
| RT-08 volume ACL | SAFE | SAFE: the other member and the outsider were denied on the access path, the volume path and the raw device |
| RT-11 junction above the mount folder | SAFE | SAFE: the mount folder was refused |
| RT-11 junction in place of the empty mount folder | SAFE | SAFE: swapped in time, nothing mounted on the protected folder |
| Smoke (member) | n/a | PASS: two vaults on at once; create, on, write and read, status, off, on again, re-read, off, delete |
| Old vaults (folder and drive letter) | PASS: created, written, off | PASS: opened, read back, off |

RT-01, the raw `off`, RT-08 and RT-11 were fixed in v0.3.0 or earlier, so both builds are SAFE and the runner logs the
baseline as `UNCONFIRMED`. For these the run shows no regression, not the original attack.

What designs 7, 8 and 9 of batch A assumed held: Windows accepted a new serial number for a disk it had seen, the
initiator accepted a portal on a port Windows picked, and the reconnect after formatting brought the new volume back and
it passed the `System Volume Information` check.

Not proven by this run; closed by code reading and tests, with no live case:

- RT-04: no crafted header and no contention. The run shows that vaults made by v0.3.0 open under the new cost limits.
- RT-05 and K-pid: no attack case. Every `on` and request went through the new code and worked.
- RT-10: no request claiming another account. Real members passed the check.
- RT-12 residual: no flood. The Microsoft initiator still logs in; the flood stays accepted.
- RT-15: the run does not touch the winget manifests.
- K-pipe: no member tried to create a pipe instance, stay silent or leave a reply unread.
- K-log: the run did not read the log or its access list; the sandbox install test does.
