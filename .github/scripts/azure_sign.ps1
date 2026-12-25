<#
.SYNOPSIS
Signs files with AzureSignTool and the Key Vault certificate; with -Install,
installs the pinned AzureSignTool.

.DESCRIPTION
This script asks Entra for a Key Vault access token and gives it to
AzureSignTool (-kva). The token is valid for Key Vault only and lasts about
an hour.

AZURE_SIGN_AUTH=client-secret selects AzureSignTool's client-secret options
instead (-kvt/-kvi/-kvs), for a run whose token request fails. The workflows
set AZURE_SIGN_AUTH from the repository or organization variable of the same
name (default access-token), so the choice needs no code change.

Environment: AZURE_SIGN_TENANT_ID, AZURE_SIGN_KEY_VAULT_URI,
AZURE_SIGN_CLIENT_ID, AZURE_SIGN_CLIENT_SECRET, AZURE_SIGN_CERT_NAME,
AZURE_SIGN_AUTH (access-token | client-secret), and AZURE_AUTHORITY_HOST
(the Azure SDKs' name; default https://login.microsoftonline.com).

Identical in edamame_app, edamame_helper, edamame_posture, edamame_cli and
edamame_security (.github/scripts/azure_sign.ps1; edamame_security's signs
the Attack Simulator launcher, tools/attack_simulator/build_windows.ps1).

.EXAMPLE
& "$env:GITHUB_WORKSPACE/.github/scripts/azure_sign.ps1" -Install
& "$env:GITHUB_WORKSPACE/.github/scripts/azure_sign.ps1" ./target/release/edamame_helper.exe
#>
param(
  [switch] $Install,
  [Parameter(ValueFromRemainingArguments = $true)] [string[]] $Files
)
$ErrorActionPreference = 'Stop'

# The version the Windows runners are provisioned with (self_hosted
# aws/build/win_provision_user.ps1). 7.0.0 and later need .NET 10, which the
# runners do not have. Move it on purpose, with the provisioning.
$AzureSignToolVersion = '6.0.1'

function Install-AzureSignTool {
  $have = $null
  foreach ($line in @(dotnet tool list --global)) {
    if ("$line" -match '^\s*azuresigntool\s+(\S+)') { $have = $Matches[1] }
  }
  if ($have -eq $AzureSignToolVersion) {
    Write-Host "AzureSignTool $have is installed"
    return
  }
  if ($have) {
    Write-Host "AzureSignTool $have is installed: replacing it with $AzureSignToolVersion"
    dotnet tool uninstall --global AzureSignTool | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "dotnet tool uninstall AzureSignTool failed (exit $LASTEXITCODE)" }
  }
  dotnet tool install --global AzureSignTool --version $AzureSignToolVersion | Out-Host
  if ($LASTEXITCODE -ne 0) { throw "dotnet tool install AzureSignTool $AzureSignToolVersion failed (exit $LASTEXITCODE)" }
}

function Assert-Set([string[]] $names) {
  foreach ($name in $names) {
    if (-not [Environment]::GetEnvironmentVariable($name)) { throw "$name is not set" }
  }
}

# A Key Vault access token for the service principal (OAuth 2.0 client
# credentials). A connection failure, a timeout, a 429 or a 5xx is tried
# again (3 tries); any other refusal fails at once. No message carries the
# request body.
function Get-KeyVaultAccessToken {
  Assert-Set @('AZURE_SIGN_TENANT_ID', 'AZURE_SIGN_CLIENT_ID', 'AZURE_SIGN_CLIENT_SECRET')
  $authority = 'https://login.microsoftonline.com'
  if ($env:AZURE_AUTHORITY_HOST) { $authority = $env:AZURE_AUTHORITY_HOST.TrimEnd('/') }
  $uri = "$authority/$([uri]::EscapeDataString($env:AZURE_SIGN_TENANT_ID))/oauth2/v2.0/token"
  $body = @{
    grant_type    = 'client_credentials'
    client_id     = $env:AZURE_SIGN_CLIENT_ID
    client_secret = $env:AZURE_SIGN_CLIENT_SECRET
    scope         = 'https://vault.azure.net/.default'
  }
  # Windows PowerShell 5.1 (the Makefiles call powershell.exe) runs on .NET
  # Framework, whose default protocols can leave TLS 1.2 out; the token
  # endpoint takes TLS 1.2 and later only. Where the default names protocols
  # (Ssl3, Tls), TLS 1.2 is added to them; where it is SystemDefault (0, the
  # OS's choice: .NET Framework 4.7 and later, by the process's target and
  # the registry), the -bor makes TLS 1.2 the only protocol of this process,
  # in place of the OS's choice. (PowerShell 7 on .NET does not read this
  # setting.)
  if ($PSVersionTable.PSEdition -ne 'Core') {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
  }
  $tries = 3
  for ($try = 1; ; $try++) {
    try {
      $answer = Invoke-RestMethod -Method Post -Uri $uri -Body $body `
        -ContentType 'application/x-www-form-urlencoded' -TimeoutSec 60
      if (-not $answer.access_token) { throw "the token endpoint answered without an access_token" }
      return [string] $answer.access_token
    } catch {
      $code = 0
      try { $code = [int] $_.Exception.Response.StatusCode } catch { $code = 0 }
      $why = $_.Exception.Message
      $transient = ($code -eq 0 -or $code -eq 408 -or $code -eq 429 -or $code -ge 500)
      if (-not $transient -or $try -ge $tries) {
        throw "The Key Vault token request to $uri failed: $why"
      }
      Write-Host "The Key Vault token request failed ($why): try $try of $tries, again in 10 s"
      Start-Sleep -Seconds 10
    }
  }
}

if ($Install) {
  Install-AzureSignTool
  if (-not $Files) { return }
}
if (-not $Files -or $Files.Count -eq 0) { throw 'azure_sign.ps1: no file to sign' }
Assert-Set @('AZURE_SIGN_KEY_VAULT_URI', 'AZURE_SIGN_CERT_NAME')

$mode = 'access-token'
if ($env:AZURE_SIGN_AUTH) { $mode = $env:AZURE_SIGN_AUTH }
switch ($mode) {
  'access-token' {
    $token = Get-KeyVaultAccessToken
    if ($env:GITHUB_ACTIONS -eq 'true') { Write-Host "::add-mask::$token" }
    $auth = @('-kva', $token)
  }
  'client-secret' {
    Write-Host 'AZURE_SIGN_AUTH=client-secret: signing with the client secret'
    Assert-Set @('AZURE_SIGN_TENANT_ID', 'AZURE_SIGN_CLIENT_ID', 'AZURE_SIGN_CLIENT_SECRET')
    $auth = @('-kvt', $env:AZURE_SIGN_TENANT_ID, '-kvi', $env:AZURE_SIGN_CLIENT_ID, '-kvs', $env:AZURE_SIGN_CLIENT_SECRET)
  }
  default { throw "AZURE_SIGN_AUTH is '$mode': expected access-token or client-secret" }
}

& AzureSignTool sign -kvu $env:AZURE_SIGN_KEY_VAULT_URI @auth -kvc $env:AZURE_SIGN_CERT_NAME `
  -tr http://timestamp.digicert.com -v @Files
if ($LASTEXITCODE -ne 0) { throw "AzureSignTool failed on $($Files -join ', ') (exit $LASTEXITCODE)" }
