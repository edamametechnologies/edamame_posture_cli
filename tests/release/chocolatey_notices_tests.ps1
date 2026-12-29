<#
.SYNOPSIS
Offline tests of the third-party notices in the Chocolatey package.

.DESCRIPTION
No network, no key: a copy of chocolatey/ in a scratch directory, with the
push replaced, and Invoke-WebRequest, choco and Start-Sleep replaced by
functions that answer from the scenario. Run by chocolatey_notices_test.sh.
#>
$ErrorActionPreference = 'Stop'
$Root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$Nuspec = (Get-ChildItem (Join-Path $Root 'chocolatey') -Filter *.nuspec)[0].Name
$Package = [System.IO.Path]::GetFileNameWithoutExtension($Nuspec)
$Product = $Package -replace '-', '_'
$Passed = 0
$Failed = 0
$global:Scenario = $null

function global:Start-Sleep { param([int] $Seconds, [int] $Milliseconds) }

function global:Invoke-WebRequest {
  param([string] $Uri, [string] $OutFile, [string] $Method, [switch] $UseBasicParsing, $ErrorAction)
  $global:Scenario.Requests += $Uri
  if ($Uri -like '*/packages/*') {
    return [pscustomobject]@{ Content = '<html><table id="versionhistory"><tr><td class="version"><a><span>9.9.8</span></a></td><td>Approved</td></tr></table></html>'; Headers = @{} }
  }
  if ($Uri -like '*/third-party-notices-*.txt' -and $global:Scenario.NoticesStatus -ne 200) {
    $answer = [System.Net.Http.HttpResponseMessage]::new([System.Net.HttpStatusCode]$global:Scenario.NoticesStatus)
    throw [Microsoft.PowerShell.Commands.HttpResponseException]::new("status code $($global:Scenario.NoticesStatus)", $answer)
  }
  Set-Content -LiteralPath $OutFile -Value "content of $Uri"
}

# `choco pack`: records what the package would hold.
function global:choco {
  $global:LASTEXITCODE = 0
  $file = Join-Path $global:Scenario.Dir 'chocolatey/tools/third-party-notices.txt'
  $global:Scenario.Packed = if (Test-Path $file) { (Get-Content -Raw $file).Trim() } else { $null }
  $global:Scenario.Packs++
}

function Invoke-Script([int] $NoticesStatus, [string[]] $Arguments) {
  $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("choco-notices-" + [guid]::NewGuid())
  New-Item -ItemType Directory -Path $dir | Out-Null
  Copy-Item -Recurse (Join-Path $Root 'chocolatey') $dir
  Set-Content (Join-Path $dir 'chocolatey/push.ps1') 'function Invoke-ChocolateyPush { param([string] $Package) [pscustomobject]@{ Rc = 0; Text = "pushed $Package" } }'
  # Left by an earlier run: never packed for another version.
  Set-Content (Join-Path $dir 'chocolatey/tools/third-party-notices.txt') 'stale'
  Set-Content (Join-Path $dir 'verified.txt') 'the verified notices'
  $global:Scenario = [pscustomobject]@{ Dir = $dir; NoticesStatus = $NoticesStatus; Requests = @(); Packed = $null; Packs = 0 }
  $env:GITHUB_OUTPUT = Join-Path $dir 'output.txt'
  $env:GITHUB_STEP_SUMMARY = Join-Path $dir 'summary.md'
  $env:CHOCOLATEY_API_KEY = 'not-a-key'
  Push-Location $dir
  try {
    $global:LASTEXITCODE = 0
    $named = @{}
    for ($i = 0; $i -lt $Arguments.Count; $i += 2) { $named[$Arguments[$i]] = $Arguments[$i + 1] }
    $script:Out = & (Join-Path $dir 'chocolatey/publish.ps1') @named *>&1 | Out-String
    $script:Rc = $LASTEXITCODE
  } catch {
    $script:Out = "THROWN: $($_.Exception.Message)"
    $script:Rc = 99
  } finally {
    Pop-Location
    Remove-Item -Recurse -Force $dir
  }
}

function Check([string] $Name, [bool] $Ok) {
  if ($Ok) { $script:Passed++; Write-Host "ok   $Name" }
  else { $script:Failed++; Write-Host "FAIL $Name`n     exit $script:Rc, packed '$($global:Scenario.Packed)'`n$script:Out" }
}

$url = "*/releases/download/v9.9.9/third-party-notices-$Product-9.9.9-x86_64-pc-windows-msvc.txt"
$publish = @('Mode', 'Publish', 'Version', '9.9.9', 'ChocoVersion', '9.9.9')

Invoke-Script 200 $publish
Check 'the notices of the release are in the package' ($Rc -eq 0 -and $global:Scenario.Packed -like "content of $url")

Invoke-Script 404 $publish
Check 'a release without notices is packed without them, and says so' ($Rc -eq 0 -and $global:Scenario.Packs -eq 1 -and $null -eq $global:Scenario.Packed -and $Out -match 'publishes no third-party notices')

Invoke-Script 500 $publish
Check 'notices that cannot be read stop the publication' ($Rc -eq 99 -and $global:Scenario.Packs -eq 0 -and $Out -match 'third-party-notices')

# The sha256 of the stand-in binary.
$binary = [System.Text.Encoding]::UTF8.GetBytes("content of https://github.com/$((Select-String -Path (Join-Path $Root 'chocolatey/publish.ps1') -Pattern "ReleaseRepo = '(.*)'").Matches[0].Groups[1].Value)/releases/download/v9.9.9/$Product-9.9.9-x86_64-pc-windows-msvc.exe" + [Environment]::NewLine)
$sha = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($binary)).ToLower()
Invoke-Script 500 @('Mode', 'Promote', 'Version', '9.9.9', 'ExpectedSha256', $sha, 'NoticesFile', 'verified.txt')
Check 'a verified file given by the caller is taken as it is' ($Rc -eq 0 -and $global:Scenario.Packed -eq 'the verified notices' -and -not ($global:Scenario.Requests -like '*third-party-notices*'))

Invoke-Script 500 @('Mode', 'Promote', 'Version', '9.9.9', 'ExpectedSha256', $sha, 'NoticesFile', 'absent.txt')
Check 'a verified file that is not there stops the publication' ($Rc -eq 99 -and $global:Scenario.Packs -eq 0)

Write-Host "$Passed passed, $Failed failed"
if ($Failed -gt 0) { exit 1 }
