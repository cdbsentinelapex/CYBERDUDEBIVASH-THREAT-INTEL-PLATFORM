#Requires -Version 7.2
<#
.SYNOPSIS
  READ-ONLY live diagnostic for the production HTTP 503 intelligence outage. Produces ONE compact, sanitised, machine-readable receipt.

.DESCRIPTION
  Runs, in order, the Python commands that already implement each step (this script adds no diagnostic logic):

     gateway-probe          anonymous GET of the five canonical-dependent public routes -> observation.json (statuses, the Worker's own reason code, generation stamp)
     gateway-fetch-object   head-object + get-object of the ONE R2 object the Worker reads (bucket/key derived from the Worker's own source) -> object-meta.json + a private working copy
     gateway-diagnose       the Worker's own predicates (through Node) judge that copy at the observation instant and now -> receipt.json

  and deletes the private object copy. It performs NO write to any remote system, NO publication, NO deployment, NO Cloudflare/credential change.

  Credential rules: this script reads, stores, prints and logs NO credential. The existing R2 credential environment variables (CF_ACCOUNT_ID, AWS_ACCESS_KEY_ID,
  AWS_SECRET_ACCESS_KEY) are inherited BY NAME from the process environment that the host's existing credential injection already provides, and are consumed by the
  Python side only; this script merely reports which NAMES are absent. If they are absent the object read is skipped and the receipt says so (root cause stays NOT_CONFIRMED).

  Response bodies and object content are never written to the receipt: only whitelisted tokens, counts, ages, timestamps and hashes. The object copy is written to a private
  directory, is never opened by this script, and is removed in `finally` unless -KeepObjectCopy is given.

  Encoding: every JSON file is written by Python as UTF-8 without BOM. Do NOT redirect (`>`) or pipe these files through Out-File/Set-Content: Windows PowerShell 5.1 writes UTF-16 with a BOM,
  which the Worker predicates reject (ENCODING_UTF16_LOCAL_COPY). This script uses no redirection of JSON and no Set-Content/Out-File.

.PARAMETER Repo            Certified repository checkout that contains this script, workers/intel-gateway and ops/portable_pipeline.
.PARAMETER OutDir          Private output directory (default: %LOCALAPPDATA%\CDB-APEX-GATEWAY-DIAGNOSTIC\<run id>). Refused if inside the repository or a system directory.
.PARAMETER DeployedCommit  Commit the PRODUCTION Worker was built from (40 hex; from the deployment record). Without it Worker parity is UNKNOWN and the cause cannot be CONFIRMED.
.PARAMETER StateDir        Optional portable pipeline state directory (adds upstream publication facts from the admission ledger; read only).
.PARAMETER PythonExe       Windows Python 3.11+ (default: py -3, then python).
.PARAMETER NodeExe         Node.js 22 executable that runs the Worker's own modules (default: node).
.PARAMETER ProbeOnly       Probe the public routes only (no object read, no credential names consulted).
.PARAMETER KeepObjectCopy  Keep the private copy of the stored object (default: deleted).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Repo,
    [string]$OutDir,
    [ValidatePattern('^[0-9a-f]{40}$')][string]$DeployedCommit,
    [string]$StateDir,
    [string]$PythonExe,
    [string]$NodeExe = 'node',
    [switch]$ProbeOnly,
    [switch]$KeepObjectCopy
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- exit-code contract: identical to ops/portable_pipeline/exitcodes.py (a repository test enforces it) -----------------------------
$ExitCodes = [ordered]@{ OK = 0; INTERNAL = 1; USAGE = 2; PREFLIGHT_BLOCKED = 4 }
$CredentialNames = @('CF_ACCOUNT_ID', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY')

$Launcher = Join-Path $Repo 'ops/portable_pipeline/launch.py'
$RunId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Summary = [ordered]@{ schema = 'cdb_windows_gateway_diagnostic_result/1'; run_id = $RunId; published = $false; read_only = $true; steps = @() }

$ObjectCopy = $null

function Remove-ObjectCopy {
    # The private working copy of the stored object never outlives the run (single cleanup path: every exit goes through Write-Result).
    if (-not $KeepObjectCopy -and $ObjectCopy -and (Test-Path -LiteralPath $ObjectCopy)) { Remove-Item -LiteralPath $ObjectCopy -Force -ErrorAction SilentlyContinue }
}

function Write-Result([int]$Code, [string]$Reason) {
    $Summary.object_copy_retained = [bool]($KeepObjectCopy -and $ObjectCopy -and (Test-Path -LiteralPath $ObjectCopy))
    Remove-ObjectCopy
    $Summary.exit_code = $Code
    $Summary.exit_name = ($ExitCodes.GetEnumerator() | Where-Object { $_.Value -eq $Code } | Select-Object -First 1).Key
    $Summary.reason = $Reason
    $Summary.published = $false                                   # this script never publishes
    $Summary | ConvertTo-Json -Depth 6
    exit $Code
}

function Get-Prop($Object, [string]$Name) {
    # Strict-mode safe property read: $null when the property (or the object) is absent.
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Resolve-Python {
    if ($PythonExe) { return , @($PythonExe) }
    if (Get-Command py -ErrorAction SilentlyContinue) { return , @('py', '-3') }
    if (Get-Command python -ErrorAction SilentlyContinue) { return , @('python') }
    throw 'no Python 3.11+ found (pass -PythonExe)'
}

function Invoke-Cdb {
    <# One pipeline command. stdout must be EXACTLY one JSON document; stderr goes to a log file in the private directory. #>
    param([Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string[]]$CliArgs)
    $err = Join-Path $OutDir "$Step.stderr.log"
    $argv = @(Resolve-Python) + @('-B', $Launcher) + $CliArgs
    $stdout = & $argv[0] @($argv[1..($argv.Count - 1)]) 2>$err
    $code = $LASTEXITCODE
    $text = ($stdout -join "`n")
    try { $doc = $text | ConvertFrom-Json -Depth 32 } catch { $doc = [pscustomobject]@{ reason = 'NON_JSON_STDOUT' }; if ($code -eq 0) { $code = $ExitCodes.INTERNAL } }
    $Summary.steps += [ordered]@{ step = $Step; exit_code = $code; reason = (Get-Prop $doc 'reason'); stderr_log = $err }
    return @{ Code = $code; Doc = $doc }
}

# --- argument sanity (before any process is started) -------------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $Launcher)) { Write-Result $ExitCodes.USAGE "launcher not found: $Launcher" }
$RepoFull = (Resolve-Path -LiteralPath $Repo).ProviderPath.TrimEnd('\', '/')
if (-not $OutDir) {
    $base = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { [System.IO.Path]::GetTempPath() }
    $OutDir = Join-Path $base "CDB-APEX-GATEWAY-DIAGNOSTIC/$RunId"
}
$OutFull = [System.IO.Path]::GetFullPath($OutDir).TrimEnd('\', '/')
$forbidden = @($RepoFull, $env:windir, $env:ProgramFiles, ${env:ProgramFiles(x86)}, $env:ProgramData) | Where-Object { $_ }
foreach ($f in $forbidden) {
    $ff = [System.IO.Path]::GetFullPath($f).TrimEnd('\', '/')
    if ($OutFull.Equals($ff, [System.StringComparison]::OrdinalIgnoreCase) -or $OutFull.StartsWith($ff + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        Write-Result $ExitCodes.USAGE "-OutDir must be a private directory outside the repository and system directories (got a path inside: $ff)"
    }
}
New-Item -ItemType Directory -Force -Path $OutFull | Out-Null
$OutDir = $OutFull
$Observation = Join-Path $OutDir 'observation.json'
$Meta = Join-Path $OutDir 'object-meta.json'
$ObjectCopy = Join-Path $OutDir 'latest.object.private'
$Receipt = Join-Path $OutDir 'receipt.json'
$env:PYTHONUTF8 = '1'                                             # child Python reads/writes UTF-8 regardless of the console code page
$env:PYTHONIOENCODING = 'utf-8'
$Summary.out_dir = $OutDir

try {
    # --- 1. observe what customers get -------------------------------------------------------------------------------------------------
    $r = Invoke-Cdb 'gateway-probe' @('gateway-probe', '--out', $Observation)
    if ($r.Code -ne $ExitCodes.OK) { Write-Result $r.Code "gateway-probe -> $(Get-Prop $r.Doc 'reason')" }
    $Summary.observed = Get-Prop $r.Doc 'summary'

    # --- 2. read the one object the Worker reads (names only are checked here; values are consumed by the Python side) ----------------------
    $objectArgs = @()
    if (-not $ProbeOnly) {
        $absent = @($CredentialNames | Where-Object { -not (Test-Path -LiteralPath "Env:$_") })
        if ($absent.Count -gt 0) {
            $Summary.object_read = [ordered]@{ attempted = $false; reason = 'CREDENTIALS_NOT_IN_ENVIRONMENT'; missing_names = $absent }
        } else {
            $r = Invoke-Cdb 'gateway-fetch-object' @('gateway-fetch-object', '--object-out', $ObjectCopy, '--meta-out', $Meta, '--repo', $RepoFull)
            $Summary.object_read = [ordered]@{ attempted = $true; exit_code = $r.Code; summary = (Get-Prop $r.Doc 'summary') }
            if (Test-Path -LiteralPath $Meta) { $objectArgs += @('--object-meta', $Meta) }
            if (Test-Path -LiteralPath $ObjectCopy) { $objectArgs += @('--object-file', $ObjectCopy) }
        }
    } else {
        $Summary.object_read = [ordered]@{ attempted = $false; reason = 'PROBE_ONLY' }
    }

    # --- 3. judge it with the Worker's own predicates ----------------------------------------------------------------------------------------
    $diagArgs = @('gateway-diagnose', '--observation', $Observation, '--parity-repo', $RepoFull, '--node', $NodeExe, '--out', $Receipt) + $objectArgs
    if ($DeployedCommit) { $diagArgs += @('--deployed-commit', $DeployedCommit) }
    if ($StateDir) { $diagArgs += @('--state-dir', $StateDir) }
    $r = Invoke-Cdb 'gateway-diagnose' $diagArgs
    if ($r.Code -ne $ExitCodes.OK -or -not (Test-Path -LiteralPath $Receipt)) { Write-Result ([Math]::Max($r.Code, 1)) "gateway-diagnose -> $(Get-Prop $r.Doc 'reason')" }
    $s = Get-Prop $r.Doc 'summary'
    $Summary.receipt = [ordered]@{ path = $Receipt; sha256 = (Get-FileHash -LiteralPath $Receipt -Algorithm SHA256).Hash.ToLowerInvariant()
                                   root_cause = (Get-Prop $s 'root_cause'); candidate_family = (Get-Prop $s 'candidate_family'); missing_or_failed = (Get-Prop $s 'missing_or_failed') }
}
finally {
    Remove-ObjectCopy                                             # also covers an unexpected terminating error
}
Write-Result $ExitCodes.OK 'RECEIPT_WRITTEN'
