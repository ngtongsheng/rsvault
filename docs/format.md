# Vault file format (version 2)

A vault is one file. The first 1 MiB holds the header; encrypted data starts at 1 MiB; the last 1 MiB holds the
backup header. All integers are little-endian. The file is preallocated with `set_len` to
`data offset + data sectors * 512 + 1048576` bytes.

| File offset | Size | Region |
|---|---|---|
| 0 | 1 MiB | primary header (below), rest zero |
| 1048576 | data sectors * 512 | encrypted data |
| 1048576 + data sectors * 512 | 1 MiB | backup header: the same 177 header bytes at its start, rest zero |

The usable size is the data region only; the backup region is never exposed as a sector.

## Header

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 8 | magic | ASCII `RSVAULT2` |
| 8 | 2 | format version | u16, `2` |
| 10 | 1 | factor | u8, extra unlock factor: `0` none (only value accepted); reserved for keyfile/FIDO2 |
| 11 | 1 | guest_fs | u8, filesystem inside the vault: `1` NTFS, `2` APFS (reserved), `3` exFAT |
| 12 | 1 | adapter | u8, mount adapter: `1` windows-iscsi, `2` macos-fuse (reserved), `3` any system |
| 13 | 4 | Argon2id m_cost | u32, KiB |
| 17 | 4 | Argon2id t_cost | u32, passes |
| 21 | 4 | Argon2id p_cost | u32, lanes |
| 25 | 32 | salt | random, per vault |
| 57 | 24 | nonce | random XChaCha20-Poly1305 nonce, new on every (re)wrap |
| 81 | 8 | data offset | u64, bytes, always `1048576` |
| 89 | 8 | data size | u64, 512-byte sectors, nonzero |
| 97 | 80 | wrapped master key | 64-byte ciphertext then 16-byte Poly1305 tag |
| 177 | to 1 MiB | reserved | zero, ignored on read |

Bytes 0..97 (every field before the wrapped key) are the AEAD associated data, so a change to any header field
or to the wrapped key makes unlock fail.

`create` writes factor `0` and one of two pairs of guest_fs and adapter. Other factor codes are reserved for one that
feeds key derivation (`decisions.md`, password-only entry). Codes `2`/`2` were never written by a release and stay
reserved.

| guest_fs / adapter | Kind | Made by `create` on | Windows | macOS |
|---|---|---|---|---|
| `1` / `1` | NTFS vault | Windows | opens | "made for another OS" |
| `3` / `3` | shared vault | macOS | opens | opens |

A shared vault is at least 32 MiB of data; `create` refuses a smaller one. Releases up to v0.4.1 know no code `3` and
answer "corrupt vault header: unknown guest filesystem 3". The file is not damaged and they do not change it.

## Header backup

`create` writes the header twice: at offset 0 and at the start of the last 1 MiB (file length - 1048576). The
backup is a byte-identical copy, not a second wrap with its own salt and nonce, because:

- Both copies wrap the same master key under the same password, so a second salt/nonce protects nothing extra.
- Identical bytes let unlock skip the backup when it equals a primary that failed (it would fail the same way),
  so an intact vault costs one key derivation for a wrong password instead of two.

Any future rewrap (password change) must write both copies identically, with a sync between them, so the
backup never holds an older wrap. Vault has no rewrap today.

Unlock reads both copies, then:

1. Runs the checks below on the primary. If they pass, the vault opens from it.
2. If the primary fails any check up to and including the AEAD tag, and the backup bytes differ from the
   primary's, runs the same checks on the backup. If they pass, the vault opens and the user is warned that the
   primary is damaged ("warning: the primary vault header is damaged ..." after `vvault on`). Unlock never
   rewrites the primary.
3. Both failing gives one error: "wrong password, or the vault header was modified" if the backup reached a
   failing tag, otherwise the primary's error. So a wrong password gives the shared error whether or not the
   primary is damaged, and a file with both copies zeroed gives "not a vvault file", as a zeroed header did
   before the backup existed.

Cost of a wrong password: one Argon2id run on an intact vault; two when the primary is damaged in its
AEAD-covered bytes (25..177) and the backup is intact; one when the primary fails before key derivation. Never
more than two. Argon2id time at the default parameters is in `bench.md` (median 340 ms); the test
`wrong_password_costs_at_most_two_key_derivations` counts the runs. The file-length and
data-offset checks run once, after a copy opens.

## Unlock order

Checks run in this order on each header copy (steps 1-6), then once on the file (step 7). Each check before the AEAD
has its own error, so the user is not told "wrong password" when the password is not the problem.

1. Magic: `RSVAULT1` gives "unsupported vault format version 1, recreate the vault" (version 1 vaults are not
   read); any other value gives "not a vvault file".
2. Format version not `2`: "unsupported vault format version N, recreate the vault".
3. Factor not `0`: unsupported factor error.
4. guest_fs or adapter code unknown, or a pair that does not exist: corrupt header error. NTFS or APFS with
   macos-fuse instead gives the error of step 5.
5. An NTFS vault on macOS: "vault was made for another OS (adapter windows-iscsi); open it there".
6. Argon2id parameter bounds (below), then key derivation and the AEAD tag.
7. Only after the tag verifies: data offset, nonzero data size, file length (header + data + backup).

A byte flip in bytes 0..13 fails at steps 1-5. A flip in the Argon2id parameters fails the bounds check or the
tag. A flip anywhere from byte 25 on gives the same error as a wrong password.

## Keys

1. KEK = Argon2id (RFC 9106, version 0x13)(password, salt, m_cost, t_cost, p_cost), 32 bytes.
   Defaults for new vaults: m = 256 MiB, t = 3, p = 4.
2. Master key = 64 random bytes from the OS CSPRNG, created once per vault.
3. Wrapped key = XChaCha20-Poly1305(KEK, nonce, master key, associated data = header bytes 0..97).

A wrong password and a tampered header give the same error: the tag does not verify. A password change would only
rewrap the master key, with no re-encryption of data; Vault has no password change today.

Before running Argon2id, unlock rejects parameters outside m_cost <= 256 MiB, 1 <= t_cost <= 3,
1 <= p_cost <= 4 (the costs every release has written) so a crafted header cannot make unlock allocate or spin without bound.

## Data

- Sector size 512 bytes. Data sector `n` (from 0) lives at file offset `1048576 + n * 512`.
- Cipher: AES-256-XTS (IEEE 1619). Master key bytes 0..32 are the data key, 32..64 the tweak key.
- Tweak = data sector number `n` as a little-endian u128.
- No integrity on data sectors (XTS property, same as VeraCrypt and BitLocker): an attacker with write access can
  randomise or roll back a sector without detection.
- `create` fills the data area with encrypted zero sectors (same key and tweaks as normal writes), so an observer
  sees the vault size but cannot tell which sectors were never written. `create --quick` fills only sector 0: the
  other sectors are zeros on disk until they are written, and distinguishable.

### New, used or damaged

`on` formats a vault only when sector 0 says that it is new. The first `on` writes the partition table to sector 0 as its
last step, so a first format that was interrupted leaves a new vault.

| Sector 0 | Means | `on` |
|---|---|---|
| decrypts to zeros | new; every `create` writes this | formats |
| zeros in the file, and so is the whole data area | new, made with `--quick` by v0.4.1 or older | writes encrypted zeros to sector 0, then formats |
| zeros in the file, but something else is not | damaged | refuses, changes nothing |
| decrypts to a sector that ends in `55 AA` | used | opens |
| anything else | damaged | refuses, changes nothing |

A `--quick` vault whose first format was interrupted by v0.4.1 or older looks like the third row and is refused. It never
held files, so it can be deleted and created again.
