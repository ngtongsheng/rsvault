#!/bin/bash
# What is left when the server is killed? Uses one kill, of the server of this script's own vault only.
source "$(dirname "$0")/lib.sh"
make_vault test
must_on test
at="$HOME/vvault/test"
part=$(device_at "$at")
echo KEPT >"$at/kept.txt"
sync
server=$(server_of test) || not_run "cannot tell which server is this script's"
kill -9 "$server" || not_run "the server was not killed"
echo "killed $server"
for ((i = 0; i < 100; i++)); do
    is_mounted "$at" || [[ -e "$part" ]] || break
    sleep 0.2
done
echo "gone after about $((i / 5)) s"
is_mounted "$at" && through "the volume is still mounted after 20 s"
[[ -e "$part" ]] && through "the disk is still attached after 20 s"
vv off test --json >/dev/null || through "off does not clean up"
compgen -G "$RUNS/test.*" >/dev/null && through "a run folder is left"
said=$(try_on test) || through "it does not turn on again: $said"
[[ $(cat "$at/kept.txt") == KEPT ]] || through "a synced file is lost"
held "disk gone, cleaned up, on again with its file"
