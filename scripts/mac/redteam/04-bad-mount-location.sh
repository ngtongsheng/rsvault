#!/bin/bash
# Does a vault turn on where another account could replace a folder above it? Control: the same vault turns on once the
# folder is closed again.
source "$(dirname "$0")/lib.sh"
make_vault test
chmod 777 "$HOME"
said=$(try_on test) && through "it turned on below a folder that everybody can write"
echo "$said"
is_mounted "$HOME/vvault/test" && through "refused, but mounted"
grep -q 'can be replaced by other accounts' <<<"$said" || not_run "refused for another reason"
chmod 755 "$HOME"
must_on test
held "refused below an open folder, on below a closed one"
