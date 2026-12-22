# Finding: RT-11
# Accounts: members=1 outsiders=0
# Expect: SAFE
#
# The empty mount folder itself becomes a junction between the check and the mount. See mount-swap.ps1.
param([hashtable]$Rig)

& (Join-Path $PSScriptRoot 'mount-swap.ps1') -Rig $Rig -Swap Leaf
