<#
The push of a .nupkg to the Chocolatey community feed, in process: the API
key goes in the X-NuGet-ApiKey request header.

The request is choco push's (NuGet's v2 push): PUT <source>/api/v2/package/,
multipart/form-data, the package in the field `package`. The answer is read
the way the callers read choco push's output: Rc 0 on a 2xx, else 1, and Text
carrying "<code> (<status name>)", the server's reason and its body, so the
409 (Conflict) and 403 (Forbidden) branches match it as they matched
choco's. A connection failure, a timeout, a 408, a 429 or a 5xx is tried
again (3 tries, 15 s apart), as NuGet's client does.

CHOCOLATEY_PUSH_CLIENT=choco selects the choco client instead, for a run
whose in-process push fails; the workflows set it from the repository or
organization variable of the same name (default in-process), so the choice
needs no code change.

Dot-sourced by publish.ps1 and the release workflows. Identical in
edamame_helper, edamame_posture, edamame_cli (chocolatey/push.ps1) and
edamame_app (tools/chocolatey_push.ps1).
#>

function Invoke-ChocolateyPush {
  param(
    [Parameter(Mandatory = $true)] [string] $Package,
    [string] $Source = 'https://push.chocolatey.org/',
    [int] $Tries = 3,
    [int] $PauseSeconds = 15
  )
  if (-not $env:CHOCOLATEY_API_KEY) {
    return [pscustomobject]@{ Rc = 1; Text = 'CHOCOLATEY_API_KEY is not set' }
  }
  $name = [System.IO.Path]::GetFileName($Package)
  if ($env:CHOCOLATEY_PUSH_CLIENT -eq 'choco') {
    Write-Host "CHOCOLATEY_PUSH_CLIENT=choco: pushing with the choco client"
    $out = choco push $Package -s $Source -k $env:CHOCOLATEY_API_KEY --verbose 2>&1 | Out-String
    return [pscustomobject]@{ Rc = $LASTEXITCODE; Text = $out }
  }
  if ($env:CHOCOLATEY_PUSH_CLIENT -and $env:CHOCOLATEY_PUSH_CLIENT -ne 'in-process') {
    return [pscustomobject]@{ Rc = 1; Text = "CHOCOLATEY_PUSH_CLIENT is '$($env:CHOCOLATEY_PUSH_CLIENT)': expected in-process or choco" }
  }

  Add-Type -AssemblyName System.Net.Http
  $uri = $Source.TrimEnd('/') + '/api/v2/package/'
  $path = (Resolve-Path -LiteralPath $Package).ProviderPath
  $text = ''
  for ($try = 1; $try -le $Tries; $try++) {
    $client = [System.Net.Http.HttpClient]::new()
    $client.Timeout = [TimeSpan]::FromMinutes(10)
    $stream = $null
    $transient = $true
    try {
      $stream = [System.IO.File]::OpenRead($path)
      $file = [System.Net.Http.StreamContent]::new($stream)
      $file.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::new('application/octet-stream')
      $form = [System.Net.Http.MultipartFormDataContent]::new()
      $form.Add($file, 'package', $name)
      $request = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Put, $uri)
      $null = $request.Headers.TryAddWithoutValidation('X-NuGet-ApiKey', $env:CHOCOLATEY_API_KEY)
      $null = $request.Headers.TryAddWithoutValidation('User-Agent', 'EDAMAME-release (Chocolatey push)')
      $request.Content = $form
      $response = $client.SendAsync($request).GetAwaiter().GetResult()
      $code = [int] $response.StatusCode
      $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
      $text = "Push of $name to $uri answered $code ($([System.Net.HttpStatusCode] $code)): $($response.ReasonPhrase)`n$body"
      if ($response.IsSuccessStatusCode) {
        return [pscustomobject]@{ Rc = 0; Text = $text }
      }
      $transient = ($code -eq 408 -or $code -eq 429 -or $code -ge 500)
    } catch {
      $e = $_.Exception
      while ($e.InnerException) { $e = $e.InnerException }
      $text = "Push of $name to $uri failed: $($e.Message)"
    } finally {
      if ($stream) { $stream.Dispose() }
      $client.Dispose()
    }
    if (-not $transient) { break }
    if ($try -lt $Tries) {
      Write-Host "$text`nTry $try of $Tries failed; again in $PauseSeconds s"
      Start-Sleep -Seconds $PauseSeconds
    }
  }
  return [pscustomobject]@{ Rc = 1; Text = $text }
}
