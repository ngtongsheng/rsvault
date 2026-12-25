#!/bin/bash
# Makes the second account of the Mac attack tests, runs its job runner until Ctrl-C and takes both away again.
# Started by the person at this Mac, from a tab that stays open:
#   sudo /bin/bash <absolute path>/attack-account.sh [--cleanup]
# A root shell must not read a file that others can change, so this first copies itself and the job runner to a folder
# only root writes and goes on from there.
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
umask 022

account=vvaultother
home=/Users/$account
root=/Library/vvault-attack
shared=/Users/Shared/vvault-attack
self=$root/attack-account.sh
# Only root writes these, in $root. They say what this script made, and so what it may delete.
made_account=$root/made-account
made_shared=$root/made-shared

die() {
    echo "attack-account: $1" >&2
    exit 1
}

stays() { echo "stays: $1" >&2; }

# Without a controlling terminal: `getpass` then reads stdin, and no job can type into the tab of the caller.
detached() {
    /usr/bin/perl -MPOSIX -e 'POSIX::setsid() > 0 or die "setsid: $!\n"; exec @ARGV or die "$ARGV[0]: $!\n"' -- "$@"
}

marked_uid() {
    local uid
    [ -f "$made_account" ] && read -r uid <"$made_account" && [[ $uid =~ ^6[0-9][0-9]$ ]] && echo "$uid"
}

account_exists() { dscl . -read "/Users/$account" RecordName >/dev/null 2>&1; }

# is_ours <uid>: the account has the number this script chose for it, and no other home folder.
is_ours() {
    local its_home
    [ "$(dscl . -read "/Users/$account" UniqueID 2>/dev/null)" = "UniqueID: $1" ] || return 1
    # A run that was killed while it made the account may have left it without one.
    its_home=$(dscl . -read "/Users/$account" NFSHomeDirectory 2>/dev/null)
    [ -z "$its_home" ] || [ "$its_home" = "NFSHomeDirectory: $home" ]
}

# taken <uid>: the account of this name, or the number, belongs to something this script did not make.
taken() {
    local holder
    if account_exists; then
        ! is_ours "$1"
    else
        holder=$(id -un "$1" 2>/dev/null) && [ "$holder" != "$account" ]
    fi
}

end_processes() {
    local uid=$1 _
    launchctl bootout "user/$uid" >/dev/null 2>&1
    for _ in $(seq 40); do
        pgrep -U "$uid" >/dev/null || return 0
        pkill -9 -U "$uid"
        sleep 0.25
    done
    stays "processes of $account"
    return 1
}

unmount_theirs() {
    local point disk
    mount | sed -n "s/^.* on \(\/.*\) (.*mounted by $account)\$/\1/p" | while IFS= read -r point; do
        umount -f "$point"
    done
    for disk in $(hdiutil info | awk -v who="$account" '
        /^====/ { theirs = 0 }
        /^mounting user/ { theirs = ($NF == who) }
        theirs && /^\/dev\/disk[0-9]+\t/ { print $1; theirs = 0 }'); do
        hdiutil detach -force "$disk"
    done
    mount | grep -F "mounted by $account)" >&2 || return 0
    stays "the mounts above"
    return 1
}

# Deletes what is in a folder with the rights of the account that owns it, so that no root command walks through what
# others wrote there. Root only does it for an account that is gone, which has nothing running that could race.
empty() {
    local uid
    [ -d "$1" ] && [ ! -L "$1" ] || return 0
    uid=$(stat -f %u "$1")
    if [ "$uid" != 0 ] && id "$uid" >/dev/null 2>&1; then
        sudo -n -u "#$uid" chmod -R u+rwX "$1"
        sudo -n -u "#$uid" find -x "$1" -mindepth 1 -delete
    else
        find -x "$1" -mindepth 1 -delete
    fi
}

remove_shared() {
    [ -e "$shared" ] || [ -L "$shared" ] || return 0
    if [ -L "$shared" ] || [ ! -d "$shared" ] || [ "$(stat -f %u "$shared")" != 0 ]; then
        stays "$shared, which is not the folder this script made"
        return 1
    fi
    empty "$shared/in"
    empty "$shared/out"
    rmdir "$shared/in" "$shared/out" 2>/dev/null
    rmdir "$shared" 2>/dev/null && return 0
    stays "$shared"
    return 1
}

remove_account() {
    local uid=$1 path
    if account_exists; then
        detached sysadminctl -deleteUser "$account" </dev/null
        # Where the system refused that, the record can still go.
        account_exists && dscl . -delete "/Users/$account"
    fi
    if account_exists; then
        stays "the account $account"
        return 1
    fi
    if [ -d "$home" ] && [ ! -L "$home" ] && [ "$(stat -f %u "$home")" = "$uid" ]; then
        rm -rf -x "$home"
    fi
    if [ -e "$home" ] || [ -L "$home" ]; then
        stays "$home (give the terminal app Full Disk Access, then run --cleanup)"
        return 1
    fi
    # Only said, as a job may have put them anywhere.
    find -x /Users/Shared /private/tmp /private/var/tmp -user "$uid" 2>/dev/null | head -20 |
        while IFS= read -r path; do stays "$path"; done
    return 0
}

# Takes away what this script made and nothing else. Fails if some of it stays.
remove_made() {
    local uid left=0
    uid=$(marked_uid)
    if [ -n "$uid" ] && taken "$uid"; then
        stays "the account $account or user number $uid, which is not what this script made"
        uid=
        left=1
    fi
    if [ -n "$uid" ]; then
        end_processes "$uid" || left=1
        unmount_theirs || left=1
    fi
    if [ -e "$made_shared" ]; then
        if remove_shared; then rm -f "$made_shared"; else left=1; fi
    fi
    if [ -n "$uid" ]; then
        if remove_account "$uid"; then rm -f "$made_account"; else left=1; fi
    fi
    return $left
}

finish() {
    local status=$?
    # A second Ctrl-C, or the tab closing, must not stop this half way.
    trap '' HUP INT TERM PIPE
    trap - EXIT
    echo "removing what was made"
    if remove_made; then
        rm -f "$self" "$root/attack-job.sh" "$root/pid" "$root"/*.new
        # A run that this one ended may have removed the folder already.
        { [ ! -d "$root" ] || rmdir "$root"; } && echo "removed"
    else
        echo "not all was removed; run again: sudo /bin/bash $self --cleanup" >&2
        status=1
    fi
    exit "$status"
}

make_account() {
    local uid password
    for uid in $(seq 600 699); do
        id "$uid" >/dev/null 2>&1 || [ -n "$(dscl . -search /Users UniqueID "$uid")" ] || break
    done
    ! id "$uid" >/dev/null 2>&1 || die "no free user number"
    # Written first, so that a run killed from here on can still be cleaned up.
    echo "$uid" >"$made_account" || die "cannot write $made_account"
    echo "making the account $account"
    detached sysadminctl -addUser "$account" -UID "$uid" -fullName "vvault attack test" </dev/null
    account_exists && is_ours "$uid" || die "the account was not made"
    # Through stdin, so that it is in no argument list. Nothing needs it later, and it is kept nowhere.
    password=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32)-Aa1
    echo "$password" | detached dscl . -passwd "/Users/$account" >/dev/null 2>&1 &&
        echo "$password" | detached dscl . -authonly "$account" >/dev/null 2>&1 ||
        die "its password could not be set"
    password=
    ! dseditgroup -o checkmember -m "$account" admin >/dev/null || die "the account is an admin"
    [ -d "$home" ] || createhomedir -c -u "$account" >/dev/null
    [ -d "$home" ] || die "the account has no home folder"
}

make_shared() {
    : >"$made_shared" || die "cannot write $made_shared"
    # `mkdir` fails on anything that is there, a link too. Once made, only root can rename or replace it.
    if ! mkdir -m 755 "$shared"; then
        rm -f "$made_shared"
        die "cannot make $shared"
    fi
    mkdir -m 755 "$shared/in" "$shared/out" && chown "$owner" "$shared/in" && chown "$account" "$shared/out" ||
        die "cannot make $shared/in and $shared/out"
}

# trusted_root: a real folder of root that no other account can write.
trusted_root() { [ -d "$root" ] && [ ! -L "$root" ] && [ "$(stat -f '%u %Lp' "$root")" = "0 755" ]; }

# copy_and_go_on <folder of this script> <arguments...>
copy_and_go_on() {
    local from=$1 name
    shift
    [ -e "$root" ] || [ -L "$root" ] || mkdir -m 755 "$root" || die "cannot make $root"
    trusted_root || die "$root is not a folder only root can write"
    for name in attack-account.sh attack-job.sh; do
        # Read with the rights of the caller, so that a link in its place cannot make root copy a file of its own.
        sudo -n -u "#$owner" cat "$from/$name" >"$root/$name.new" &&
            chmod 755 "$root/$name.new" && mv -f "$root/$name.new" "$root/$name" || die "cannot copy $name"
    done
    exec /usr/bin/env -i PATH="$PATH" SUDO_UID="$owner" /bin/bash "$self" "$@"
}

# The process of a run in progress.
running() {
    local pid
    [ -f "$root/pid" ] && read -r pid <"$root/pid" && [[ $pid =~ ^[0-9]+$ ]] && [ "$pid" != $$ ] &&
        ps -ww -p "$pid" -o command= | grep -qF "$self" && echo "$pid"
}

main() {
    local from pid runner _
    from=$(cd "$(dirname "$0")" && pwd) || exit 1
    cd / || exit 1
    case "$#:${1:-}" in
        0: | 1:--cleanup) ;;
        *) die "usage: sudo /bin/bash attack-account.sh [--cleanup]" ;;
    esac
    [ "$(id -u)" = 0 ] || die "start it with sudo"
    owner=${SUDO_UID:-}
    [[ $owner =~ ^[1-9][0-9]*$ ]] || die "start it with sudo from your own account"
    [ "${BASH_SOURCE[0]}" = "$self" ] || copy_and_go_on "$from" "$@"
    trusted_root || die "$root is not a folder only root can write"

    if pid=$(running); then
        [ $# = 1 ] || die "it already runs as process $pid; press Ctrl-C there, or use --cleanup"
        echo "ending the run in process $pid"
        kill -TERM "$pid"
        for _ in $(seq 120); do
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.5
        done
        kill -KILL "$pid" 2>/dev/null
    fi

    trap finish EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    [ $# = 0 ] || exit 0

    echo $$ >"$root/pid"
    # A restart of the Mac or a killed run leaves things behind.
    remove_made || die "what an earlier run left is still there"
    ! account_exists || die "the account $account exists and this script did not make it"
    [ ! -e "$home" ] && [ ! -L "$home" ] || die "$home exists and this script did not make it"
    [ ! -e "$shared" ] && [ ! -L "$shared" ] || die "$shared exists and this script did not make it"

    make_account
    make_shared
    caffeinate -i -w $$ &
    # As the attack account, never as root. Root reads nothing in $shared.
    detached sudo -n -u "$account" /usr/bin/env -i PATH="$PATH" HOME="$home" USER="$account" LOGNAME="$account" \
        /bin/bash "$root/attack-job.sh" --serve "$shared" </dev/null >/dev/null 2>&1 &
    runner=$!
    for _ in $(seq 50); do
        [ -e "$shared/out/alive" ] && break
        sleep 0.2
    done
    kill -0 "$runner" 2>/dev/null && [ -e "$shared/out/alive" ] || die "the job runner did not start"
    echo "ready: leave this tab open. Ctrl-C removes the account $account."
    wait "$runner"
    die "the job runner ended"
}

# On one line, so that bash has read all of the file before any of it runs.
main "$@"; exit
