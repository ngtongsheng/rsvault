# Debt

| What | Why | When to fix |
|---|---|---|
| iSCSI target ignores the C (continue) bit on login and text requests | Microsoft initiator keys fit one PDU | If an initiator sends >8 KiB of keys |
| Target runs one command at a time per connection | Simplest correct model; measured 218 MiB/s write, 304 MiB/s read encrypted (docs/bench.md), above the 200 MiB/s target | If sequential copy drops under 200 MiB/s |
| iSCSI link uses one-way CHAP with MD5; the target is not authenticated to the initiator (RT-01 residual, low) | No clean fix: mutual CHAP needs the initiator's own secret, which Windows keeps once per machine, so setting it would change the user's other iSCSI connections. It would add nothing while the service holds the port | If the iSCSI link ever leaves loopback |
| Vault data area has no integrity: a flipped ciphertext byte reads back silently (RT-03, low) | By design: AES-256-XTS. Detecting changes needs a new layout, and existing vault files must keep opening. Test `rt_03` stays ignored | Only with a format version bump |
| A fast enough flood of new loopback connections can still push out a login and so block `on` (RT-12 residual, medium). Silent connections no longer can. Test `rt_12_a_stream_of_new_connections_does_not_push_out_a_login` stays ignored | No clean fix: the target cannot see which process connects without `unsafe`, and any account can do whatever a login does before it proves the secret. It takes 256 new connections within one login, which a busy PC makes easier | If a safe way to learn who owns a connection appears |
| The vault name is still the NTFS volume label (RT-14 residual, low) | No clean fix: it is the name the owner sees in Explorer, existing vaults carry it, and an owner can change it there | If labels stop being part of how a vault is recognised |
| A vault file on storage that hangs can delay `on` and `off` of other vaults (RT-04 residual, low) | No clean fix: attaching a disk cannot be cancelled, and attach and detach share the automount setting and the initiator, so they run one at a time | If Windows storage calls get a timeout |
| An account that keeps racing can make the first `on` of a new vault fail; it gets no access (RT-09 residual, low) | No clean fix: Windows formats with a root that others can write and has no option to change it | If the format can be done with an access list |
