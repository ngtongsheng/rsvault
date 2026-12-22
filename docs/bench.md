# Benchmark

Machine: Intel Core Ultra 7 265F, 32 GiB RAM, Windows 11. Measured 2026-12-16, before CHAP on the loopback link and the volume access list were added; neither is on the per-sector path, but the numbers have not been measured again.

## Unlock, Argon2id m=256 MiB t=3 p=4

`vault::unlock` on a 32 KiB test vault, release build, measured 2026-12-16 without the service or iSCSI:

| Runs (ms) | Median |
|---|---|
| 339.55, 346.47, 340.09, 339.42, 350.25 | 340.09 ms |

Repeat: `cargo test --release --test vault unlock_time -- --ignored --nocapture`.

## Throughput

Maintainer run 2026-12-16, through the installed service and the mounted volume, one run each. SHA-256 of the file
read back from the vault matched the source.

| 4 GiB copy | Plain (MiB/s) | Encrypted (MiB/s) | Encrypted / plain |
|---|---|---|---|
| Write (copy in) | 1719.6 (2.4 s) | 218.2 (18.8 s) | 13% |
| Read (copy out) | 462.9 (8.8 s) | 304.3 (13.5 s) | 66% |

Method (`scripts/bench.ps1`): one 4 GiB random file, copied with a 4 MiB buffer and timed through the flush to disk,
all on the temp drive. The 10 GiB vault file is fully allocated before timing. Copies out start with the source file
purged from the OS cache; the vault is also turned off and on in between.

## Verdicts

- Command queueing: **not needed**. Encrypted sequential copy is 218.2 MiB/s write and 304.3 MiB/s read, both at or
  above the 200 MiB/s threshold. Write clears it by only 9% on a single run.
- Unlock: **pass**. Median 340 ms against the 3 s target. Argon2id params unchanged.
