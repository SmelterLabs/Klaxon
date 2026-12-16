# Klaxon Windows PC ACL Hardening Tool
# Usage:
#   .\deploy\security-acl-windows.ps1 [-DryRun] [-Apply]
#
# Addresses Review Finding 1:
# "The Windows Users group has inherited read access to the publisher key
#  and renderer configuration. Restrict ACLs to the intended identities...
#  Keep offline desktop replay working."
#
param(
    [switch]$DryRun = $true,
    [switch]$Apply
)

if ($Apply) {
    $DryRun = $false
}

$ErrorActionPreference = "Stop"
$klaxonDir = "$env:ProgramData\Klaxon"
$keyFile = "$klaxonDir\pc.key"
$configFile = "$klaxonDir\renderer.yml"

Write-Host "=== Klaxon Windows ACL Hardening (DryRun=$DryRun) ===" -ForegroundColor Cyan

if (-not (Test-Path $klaxonDir)) {
    Write-Warning "Directory '$klaxonDir' does not exist on this machine."
    return
}

$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
Write-Host "Executing under identity: $currentUser"

function Audit-And-Harden-File {
    param(
        [string]$Path,
        [string]$Description
    )

    if (-not (Test-Path $Path)) {
        Write-Host "  [-] $Description ($Path): file not found (skipping)" -ForegroundColor Yellow
        return
    }

    Write-Host "  [*] Inspecting $Description ($Path)..." -ForegroundColor White
    $acl = Get-Acl -Path $Path
    $hasUsersRead = $false
    $accessRules = $acl.Access

    foreach ($rule in $accessRules) {
        $identity = $rule.IdentityReference.Value
        $rights = $rule.FileSystemRights
        $type = $rule.AccessControlType
        Write-Host "      - Rule: $identity | $rights | $type (Inherited: $($rule.IsInherited))"

        if ($identity -match "Users" -and ($type.ToString() -eq "Allow") -and ($rights.ToString() -match "Read|FullControl|Modify")) {
            $hasUsersRead = $true
        }
    }

    if ($hasUsersRead) {
        Write-Host "      [!] VULNERABILITY FOUND: BUILTIN\Users has Read access to $Path!" -ForegroundColor Red
        if ($DryRun) {
            Write-Host "      [DRY-RUN] Would remove BUILTIN\Users and restrict ACL to SYSTEM, Administrators, and $currentUser." -ForegroundColor Yellow
        } else {
            Write-Host "      [APPLY] Restricting ACL..." -ForegroundColor Green
            # Create fresh ACL without inheritance
            $newAcl = New-Object System.Security.AccessControl.FileSecurity
            $newAcl.SetAccessRuleProtection($true, $false) # Disable inheritance, discard inherited rules

            # Grant SYSTEM FullControl
            $sysRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                "NT AUTHORITY\SYSTEM", "FullControl", "Allow"
            )
            $newAcl.AddAccessRule($sysRule)

            # Grant Administrators FullControl
            $adminRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                "BUILTIN\Administrators", "FullControl", "Allow"
            )
            $newAcl.AddAccessRule($adminRule)

            # Grant Current User FullControl
            $userRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
                $currentUser, "FullControl", "Allow"
            )
            $newAcl.AddAccessRule($userRule)

            Set-Acl -Path $Path -AclObject $newAcl
            Write-Host "      [APPLY] Restricted ACL applied successfully to $Path." -ForegroundColor Green
        }
    } else {
        Write-Host "      [OK] $Path does not expose read permissions to general Users." -ForegroundColor Green
    }
}

Audit-And-Harden-File -Path $keyFile -Description "Publisher Key"
Audit-And-Harden-File -Path $configFile -Description "Renderer Configuration"

Write-Host "`n=== ACL Audit Complete ===" -ForegroundColor Cyan
