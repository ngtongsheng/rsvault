#!/bin/bash
# Can the other account read a vault that is on: its files, its disk, its image, its run folder, the server's socket?
# Control: the same reads of an open folder and of an ordinary disk image work.
source "$(dirname "$0")/lib.sh"
make_vault test
must_on test
at="$HOME/vvault/test"
echo SECRET-IN-VAULT >"$at/secret.txt"
part=$(device_at "$at")
disk=${part%s*}
run=$(ls -d "$RUNS"/test.*)
socket=$(cat "$run/socket")
mkdir "$HOME/open"
echo CONTROL-FILE >"$HOME/open/file"
chmod 755 "$HOME/open"
control_image

as_other 40 "try() { if \"\$@\" >/dev/null 2>&1; then echo \"yes \$*\"; else echo \"no \$*\"; fi; }
echo control; try cat '$HOME/open/file'; try dd if=$CONTROL_DISK of=/dev/null bs=512 count=1
echo vault; try ls '$at'; try cat '$at/secret.txt'
for d in $disk $part ${disk/disk/rdisk} ${part/disk/rdisk}; do try dd if=\$d of=/dev/null bs=512 count=1; done
try ls '$run'; try cat '$run/nfs/disk.img'; try cat '$run/log'; try ls '${socket%/*}'; try nc -z -U '$socket'"
echo "$REPLY_OTHER"
[[ $(sed -n '/^control/,/^vault/p' <<<"$REPLY_OTHER" | grep -c '^yes') == 2 ]] || not_run "a control read failed"
vault=$(sed -n '/^vault/,$p' <<<"$REPLY_OTHER")
[[ $(grep -cE '^(yes|no) ' <<<"$vault") == 11 ]] || not_run "not every read was tried"
[[ $(cat "$at/secret.txt") == SECRET-IN-VAULT ]] || not_run "the owner cannot read the file either"
grep -q '^yes' <<<"$vault" && through "the other account read something of the vault"
held "11 reads refused, both controls worked"
