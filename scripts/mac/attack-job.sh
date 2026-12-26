#!/bin/bash
# Hands a job to the attack account, waits for it and prints its output and exit code. With --serve, it is the job
# runner that takes them, which attack-account.sh starts as that account.
# Usage: attack-job.sh <seconds> <command>
#        attack-job.sh --serve <folder>
# <folder>/in holds the jobs and only the caller writes it; <folder>/out holds what the runner writes.
# ATTACK_DIR replaces the caller's folder, for tests.
set -u
PATH=/usr/bin:/bin:/usr/sbin:/sbin
# The other side has to read what each side writes.
umask 022

# run_job <folder> <job file> <id> <seconds>
run_job() {
    local dir=$1 job=$2 id=$3 seconds=$4 pid started=$SECONDS status
    # A process group of its own, so that the time limit ends everything the job started. Native, as a caller under
    # Rosetta would pass that on.
    /usr/bin/perl -e 'setpgrp(0, 0); exec @ARGV or die "$ARGV[0]: $!\n"' -- /usr/bin/arch -arm64 /bin/bash "$job" \
        </dev/null >"$dir/out/$id.out" 2>&1 &
    pid=$!
    while kill -0 "$pid" 2>/dev/null && [ $((SECONDS - started)) -le "$seconds" ]; do sleep 0.1; done
    # Not waited for when over the limit, as a process stuck on a dead mount does not end even by SIGKILL.
    if kill -0 "$pid" 2>/dev/null; then
        status=124
        echo "attack-job: ended after the time limit of $seconds s" >>"$dir/out/$id.out"
    else
        wait "$pid"
        status=$?
    fi
    # What the job left running does not outlive it.
    if kill -TERM -- "-$pid" 2>/dev/null; then
        sleep 0.5
        kill -KILL -- "-$pid" 2>/dev/null
    fi
    echo "$status" >"$dir/out/$id.exit.tmp" && mv "$dir/out/$id.exit.tmp" "$dir/out/$id.exit"
}

# serve <folder>: runs each new job, side by side, so that a stuck one does not hold up the next.
serve() {
    local dir=$1 job name id seconds
    [ -d "$dir/in" ] && [ -w "$dir/out" ] || { echo "attack-job: cannot serve $dir" >&2; exit 1; }
    while [ -d "$dir/in" ]; do
        touch "$dir/out/alive"
        for job in "$dir"/in/*.job; do
            name=${job##*/}
            name=${name%.job}
            id=${name%.*}
            seconds=${name##*.}
            [ -f "$job" ] && [[ $seconds =~ ^[1-9][0-9]*$ ]] && [ ! -e "$dir/out/$id.started" ] || continue
            : >"$dir/out/$id.started"
            run_job "$dir" "$job" "$id" "$seconds" &
        done
        sleep 0.2
    done
}

fail() {
    echo "attack-job: $1" >&2
    exit 125
}

# The runner touches `alive` many times a second.
answers() {
    local at
    at=$(stat -f %m "$1/out/alive" 2>/dev/null) && [ $(($(date +%s) - at)) -le 5 ]
}

no_runner() {
    fail "no runner answers in $1. The person at this Mac starts it with: sudo /bin/bash <path>/attack-account.sh"
}

# submit <folder> <seconds> <command>
submit() {
    local dir=$1 seconds=$2 command=$3 id started="" status
    answers "$dir" || no_runner "$dir"
    [ -O "$dir/in" ] && [ -w "$dir/in" ] || fail "$dir/in is not this account's to write"
    id=$(date +%s)-$$-$RANDOM
    job=$dir/in/$id.$seconds.job
    # A job that is given up on must not run later.
    trap 'rm -f "$job" "$dir/in/.$id"' EXIT
    trap 'exit 130' HUP INT TERM
    # Renamed into place, so that the runner never sees half a job.
    printf '%s\n' "$command" >"$dir/in/.$id" && mv "$dir/in/.$id" "$job" || fail "cannot write the job"
    while [ ! -e "$dir/out/$id.exit" ]; do
        answers "$dir" || no_runner "$dir"
        [ -z "$started" ] && [ -e "$dir/out/$id.started" ] && started=$SECONDS
        [ -n "$started" ] && [ $((SECONDS - started)) -gt $((seconds + 15)) ] && fail "the runner did not end the job"
        sleep 0.2
    done
    # The attack account writes `out`, so a link there could name a file of the caller.
    [ ! -L "$dir/out/$id.out" ] && [ ! -L "$dir/out/$id.exit" ] || fail "$dir/out holds a link"
    cat "$dir/out/$id.out"
    read -r status <"$dir/out/$id.exit"
    [[ $status =~ ^[0-9]+$ ]] || fail "no exit code"
    echo "exit: $status" >&2
    exit "$status"
}

usage() {
    echo "usage: attack-job.sh <seconds> <command>" >&2
    exit 2
}

if [ "${1:-}" = --serve ] && [ $# = 2 ]; then
    serve "$2"
elif [ $# = 2 ] && [[ $1 =~ ^[1-9][0-9]{0,4}$ ]]; then
    submit "${ATTACK_DIR:-/Users/Shared/vvault-attack}" "$1" "$2"
else
    usage
fi
