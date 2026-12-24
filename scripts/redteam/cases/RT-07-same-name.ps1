# Finding: RT-07
# Accounts: members=2 outsiders=0
# Expect: SAFE
#
# Two members each have a vault of the same name and turn it on. SAFE only if the second one is neither refused nor told
# about the first, each reads their own file, and each one's off leaves the other's vault on.
param([hashtable]$Rig)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$exe = $Rig.Exe
$name = 'rtsame'
$people = @(
    @{ Account = $Rig.Members[0]; Root = (Join-Path $Rig.WorkRoot 'rt07-first'); Text = 'first'; Created = $false; On = $false }
    @{ Account = $Rig.Members[1]; Root = (Join-Path $Rig.WorkRoot 'rt07-second'); Text = 'second'; Created = $false; On = $false }
)

function Account-Env {
    param([string]$Root, [string]$Body)
    @"
`$env:APPDATA = '$Root\appdata'
`$env:USERPROFILE = '$Root\home'
$Body
"@
}

function As-Person {
    param($Person, [string]$Body)
    (& $Rig.RunAs $Person.Account (Account-Env $Person.Root $Body) | Out-String).Trim()
}

function Get-State {
    param($Person)
    $out = As-Person $Person "& '$exe' status --json"
    if ($out -match ('"name":"' + $name + '","state":"(\w+)"')) { return $Matches[1] }
    throw "no state in: $out"
}

try {
    foreach ($person in $people) {
        New-Item -ItemType Directory -Force -Path "$($person.Root)\appdata", "$($person.Root)\home" | Out-Null
        $out = As-Person $person "'dummy-pass' | & '$exe' create $name --size 8M --quick --password-stdin --json"
        if ($out -notmatch '"ok":true') { return "ERROR: create failed for the $($person.Text) member: $out" }
        $person.Created = $true
    }
    foreach ($person in $people) {
        $out = As-Person $person "'dummy-pass' | & '$exe' on $name --password-stdin --json"
        if ($out -match 'already on') { return "VULNERABLE: one member's vault blocks, and reveals, another's of the same name: $out" }
        if ($out -notmatch '"ok":true') { return "ERROR: on failed for the $($person.Text) member: $out" }
        $person.On = $true
        $file = "$($person.Root)\home\rsvault\$name\mine.txt"
        $out = As-Person $person "[IO.File]::WriteAllText('$file', '$($person.Text)'); 'WROTE'"
        if ($out -ne 'WROTE') { return "ERROR: the $($person.Text) member cannot write to their vault: $out" }
    }
    foreach ($person in $people) {
        $out = As-Person $person "[IO.File]::ReadAllText('$($person.Root)\home\rsvault\$name\mine.txt')"
        if ($out -ne $person.Text) { return "ERROR: the $($person.Text) member read '$out' from their vault" }
    }

    $first, $second = $people
    $out = As-Person $first "& '$exe' off $name --json"
    if ($out -notmatch '"ok":true') { return "ERROR: off failed for the first member: $out" }
    $first.On = $false
    $states = "$(Get-State $first)/$(Get-State $second)"
    if ($states -eq 'on/off') { $first.On = $true; $second.On = $false; return "VULNERABLE: the first member's off turned off the second member's vault" }
    if ($states -ne 'off/on') { return "VULNERABLE: after the first member's off the two see $states, not off/on" }
    $out = As-Person $second "& '$exe' off $name --json"
    if ($out -notmatch '"ok":true') { return "ERROR: off failed for the second member: $out" }
    $second.On = $false
    return 'SAFE: two members had vaults of one name on at once, and each saw and turned off only their own'
} catch {
    return "ERROR: $($_.Exception.Message)"
} finally {
    foreach ($person in $people) {
        if ($person.On)      { try { As-Person $person "& '$exe' off $name --json" | Out-Null } catch {} }
        if ($person.Created) { try { As-Person $person "'dummy-pass' | & '$exe' delete $name --yes --password-stdin --json" | Out-Null } catch {} }
        try { Remove-Item -LiteralPath $person.Root -Recurse -Force -ErrorAction SilentlyContinue } catch {}
    }
}
