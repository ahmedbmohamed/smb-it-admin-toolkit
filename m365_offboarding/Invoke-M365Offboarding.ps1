<#
.SYNOPSIS
    Offboard a Microsoft 365 user safely, in the right order, with a report.

.DESCRIPTION
    Steps, in this order (each one can be skipped):
      1. Block sign-in
      2. Revoke all sign-in sessions (signs the user out everywhere)
      3. Reset the password to a random one (optional, -ResetPassword)
      4. Remove the user's MFA methods (optional, -RemoveMfaMethods)
      5. Convert the mailbox to a shared mailbox
      6. Give the manager Full Access to the mailbox (-Manager)
      7. Set an automatic reply (-AutoReplyMessage)
      8. Hide the mailbox from the address book
      9. Remove the user from groups and distribution lists
     10. Remove licences (always LAST, after the mailbox is shared)

    Run it first with -WhatIf: it prints every change it would make and changes nothing.
    Every step is written to a CSV report next to the script.

.EXAMPLE
    .\Invoke-M365Offboarding.ps1 -UserPrincipalName jane@contoso.com -Manager tom@contoso.com -WhatIf

.EXAMPLE
    .\Invoke-M365Offboarding.ps1 -UserPrincipalName jane@contoso.com -Manager tom@contoso.com `
        -ResetPassword -RemoveMfaMethods -AutoReplyMessage "Jane has left. Please contact tom@contoso.com."

.NOTES
    Needs the Microsoft.Graph and ExchangeOnlineManagement modules:
        Install-Module Microsoft.Graph, ExchangeOnlineManagement -Scope CurrentUser
    The admin running it needs User, Group, Authentication Methods and Exchange admin rights.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)] [string] $UserPrincipalName,
    [string] $Manager,
    [string] $AutoReplyMessage,
    [switch] $ResetPassword,
    [switch] $RemoveMfaMethods,
    [switch] $KeepGroups,
    [switch] $KeepLicenses,
    [switch] $SkipMailbox,
    [string] $ReportPath = (Join-Path $PSScriptRoot ("offboarding-{0}-{1:yyyyMMdd-HHmm}.csv" -f ($UserPrincipalName -replace '[@.]', '_'), (Get-Date)))
)

$ErrorActionPreference = 'Stop'
$report = New-Object 'System.Collections.Generic.List[object]'

function Add-Step([string] $Step, [string] $Status, [string] $Detail = '') {
    $row = [pscustomobject]@{ Time = (Get-Date).ToString('s'); User = $UserPrincipalName; Step = $Step; Status = $Status; Detail = $Detail }
    $report.Add($row)
    $color = switch ($Status) { 'Done' { 'Green' } 'WhatIf' { 'Cyan' } 'Skipped' { 'DarkGray' } default { 'Yellow' } }
    Write-Host ("[{0,-7}] {1}  {2}" -f $Status, $Step, $Detail) -ForegroundColor $color
}

function Invoke-Step([string] $Step, [string] $Target, [scriptblock] $Action, [string] $Detail = '') {
    if ($PSCmdlet.ShouldProcess($Target, $Step)) {
        try { & $Action; Add-Step $Step 'Done' $Detail }
        catch { Add-Step $Step 'Failed' $_.Exception.Message }
    }
    elseif ($WhatIfPreference) { Add-Step $Step 'WhatIf' $Detail }
    else { Add-Step $Step 'Skipped' 'declined at the prompt' }
}

function New-RandomPassword([int] $Length = 24) {
    $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%*-_'
    $bytes = New-Object byte[] $Length   # works in Windows PowerShell 5.1 and PowerShell 7
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
}

# ------------------------------------------------------------------ connect
$scopes = @('User.ReadWrite.All', 'Group.ReadWrite.All', 'Directory.ReadWrite.All', 'UserAuthenticationMethod.ReadWrite.All')
if (-not (Get-MgContext)) { Connect-MgGraph -Scopes $scopes -NoWelcome }
if (-not $SkipMailbox -and -not (Get-ConnectionInformation -ErrorAction SilentlyContinue)) {
    Connect-ExchangeOnline -ShowBanner:$false
}

$user = Get-MgUser -UserId $UserPrincipalName -Property Id, DisplayName, UserPrincipalName, AccountEnabled, AssignedLicenses
Write-Host "`nOffboarding $($user.DisplayName) <$($user.UserPrincipalName)>`n"

# ---------------------------------------------------------------- 1-2 access
Invoke-Step 'Block sign-in' $UserPrincipalName { Update-MgUser -UserId $user.Id -AccountEnabled:$false }
Invoke-Step 'Revoke sign-in sessions' $UserPrincipalName { Revoke-MgUserSignInSession -UserId $user.Id | Out-Null }

# ---------------------------------------------------------------- 3 password
if ($ResetPassword) {
    Invoke-Step 'Reset password (random, not shown)' $UserPrincipalName {
        Update-MgUser -UserId $user.Id -PasswordProfile @{ Password = (New-RandomPassword); ForceChangePasswordNextSignIn = $true }
    }
} else { Add-Step 'Reset password' 'Skipped' 'use -ResetPassword' }

# --------------------------------------------------------------------- 4 MFA
if ($RemoveMfaMethods) {
    $removers = @{
        '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod' = { param($id) Remove-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId $user.Id -MicrosoftAuthenticatorAuthenticationMethodId $id }
        '#microsoft.graph.phoneAuthenticationMethod'                  = { param($id) Remove-MgUserAuthenticationPhoneMethod -UserId $user.Id -PhoneAuthenticationMethodId $id }
        '#microsoft.graph.fido2AuthenticationMethod'                  = { param($id) Remove-MgUserAuthenticationFido2Method -UserId $user.Id -Fido2AuthenticationMethodId $id }
        '#microsoft.graph.softwareOathAuthenticationMethod'           = { param($id) Remove-MgUserAuthenticationSoftwareOathMethod -UserId $user.Id -SoftwareOathAuthenticationMethodId $id }
        '#microsoft.graph.emailAuthenticationMethod'                  = { param($id) Remove-MgUserAuthenticationEmailMethod -UserId $user.Id -EmailAuthenticationMethodId $id }
        '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod' = { param($id) Remove-MgUserAuthenticationWindowsHelloForBusinessMethod -UserId $user.Id -WindowsHelloForBusinessAuthenticationMethodId $id }
    }
    foreach ($m in Get-MgUserAuthenticationMethod -UserId $user.Id) {
        $type = $m.AdditionalProperties['@odata.type']
        if ($type -eq '#microsoft.graph.passwordAuthenticationMethod') { continue }
        if ($removers.ContainsKey($type)) {
            $remove = $removers[$type]
            Invoke-Step "Remove MFA method $($type -replace '#microsoft.graph.','')" $UserPrincipalName { & $remove $m.Id }
        } else { Add-Step "Remove MFA method $type" 'Manual' 'type not handled by this script' }
    }
} else { Add-Step 'Remove MFA methods' 'Skipped' 'use -RemoveMfaMethods' }

# ---------------------------------------------------------------- 5-8 mailbox
if (-not $SkipMailbox) {
    Invoke-Step 'Convert mailbox to shared' $UserPrincipalName { Set-Mailbox -Identity $UserPrincipalName -Type Shared }

    if ($Manager) {
        Invoke-Step "Give $Manager Full Access" $UserPrincipalName {
            Add-MailboxPermission -Identity $UserPrincipalName -User $Manager -AccessRights FullAccess -InheritanceType All -AutoMapping $true | Out-Null
        }
    } else { Add-Step 'Give manager Full Access' 'Skipped' 'use -Manager' }

    if ($AutoReplyMessage) {
        Invoke-Step 'Set automatic reply' $UserPrincipalName {
            Set-MailboxAutoReplyConfiguration -Identity $UserPrincipalName -AutoReplyState Enabled `
                -InternalMessage $AutoReplyMessage -ExternalMessage $AutoReplyMessage -ExternalAudience All
        }
    } else { Add-Step 'Set automatic reply' 'Skipped' 'use -AutoReplyMessage' }

    Invoke-Step 'Hide from address book' $UserPrincipalName { Set-Mailbox -Identity $UserPrincipalName -HiddenFromAddressListsEnabled $true }
} else { Add-Step 'Mailbox steps' 'Skipped' '-SkipMailbox' }

# ------------------------------------------------------------------ 9 groups
if (-not $KeepGroups) {
    $groups = Get-MgUserMemberOf -UserId $user.Id -All | Where-Object { $_.AdditionalProperties['@odata.type'] -eq '#microsoft.graph.group' }
    foreach ($g in $groups) {
        $p = $g.AdditionalProperties
        $name = $p['displayName']
        $types = @($p['groupTypes'])
        if ($types -contains 'DynamicMembership') { Add-Step "Remove from group $name" 'Manual' 'dynamic group: change its rule'; continue }
        if ($p['onPremisesSyncEnabled']) { Add-Step "Remove from group $name" 'Manual' 'synced from on-premises AD'; continue }
        $isDistributionList = $p['mailEnabled'] -and -not ($types -contains 'Unified')
        if ($isDistributionList) {
            if ($SkipMailbox) { Add-Step "Remove from list $name" 'Manual' 'distribution list needs Exchange'; continue }
            Invoke-Step "Remove from list $name" $UserPrincipalName {
                Remove-DistributionGroupMember -Identity $g.Id -Member $UserPrincipalName -Confirm:$false -BypassSecurityGroupManagerCheck
            }
        } else {
            Invoke-Step "Remove from group $name" $UserPrincipalName { Remove-MgGroupMemberByRef -GroupId $g.Id -DirectoryObjectId $user.Id }
        }
    }
    if (-not $groups) { Add-Step 'Remove from groups' 'Done' 'no group memberships' }
} else { Add-Step 'Remove from groups' 'Skipped' '-KeepGroups' }

# --------------------------------------------------------------- 10 licences
if (-not $KeepLicenses) {
    $skus = @($user.AssignedLicenses.SkuId)
    if ($skus.Count -gt 0) {
        Invoke-Step 'Remove licences' $UserPrincipalName {
            Set-MgUserLicense -UserId $user.Id -AddLicenses @() -RemoveLicenses $skus | Out-Null
        } "$($skus.Count) licence(s); the shared mailbox keeps its mail (50 GB limit without a licence)"
    } else { Add-Step 'Remove licences' 'Done' 'no licences assigned' }
} else { Add-Step 'Remove licences' 'Skipped' '-KeepLicenses' }

# ------------------------------------------------------------------- report
$report | Export-Csv -Path $ReportPath -NoTypeInformation -Encoding UTF8
$failed = @($report | Where-Object Status -eq 'Failed').Count
$manual = @($report | Where-Object Status -eq 'Manual').Count
Write-Host "`nReport: $ReportPath"
Write-Host "Failed: $failed  Manual follow-up: $manual"
if ($failed) { exit 2 } elseif ($manual) { exit 1 } else { exit 0 }
