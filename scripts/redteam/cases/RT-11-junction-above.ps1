# Finding: RT-11
# Accounts: members=1 outsiders=0
# Expect: SAFE
#
# A junction above the mount folder is re-pointed between the check and the mount. See mount-swap.ps1.
param([hashtable]$Rig)

& (Join-Path $PSScriptRoot 'mount-swap.ps1') -Rig $Rig -Swap Above
