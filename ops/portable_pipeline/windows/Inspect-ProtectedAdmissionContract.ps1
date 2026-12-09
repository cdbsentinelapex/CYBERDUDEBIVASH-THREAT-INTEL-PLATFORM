#Requires -Version 7.2
<#
.SYNOPSIS
  One bounded, READ-ONLY inspection of the protected final-admission caller's own source. It answers "which paths does the caller expect, and which exist?"
  without another filesystem scan, and prints one JSON document (cdb_protected_contract_inspection/1) that `launch.py handoff-matrix --protected-inspection` merges.

.DESCRIPTION
  What it does, and all it does:
    1. Hashes the caller script you name (SHA-256) and compares it with the last recorded hash. It never searches for the script: you give the exact path.
    2. PARSES the script (System.Management.Automation.Language.Parser). Parsing executes nothing.
    3. Records its parameter block (name, type, mandatory) and every STRING LITERAL that looks like a file reference (a known extension, or a path separator).
    4. For each such literal, tests whether it exists - as given when it is absolute, otherwise joined to the runtime root and to the case directory - and, for an
       existing FILE up to 64 MiB, records its SHA-256 and size. A directory is only reported as a directory: nothing is enumerated.
  What it never does: execute the caller or anything it names, read the CONTENT of any file other than the caller script, enumerate a directory, write anywhere except
  -OutFile, touch the network, read or print an environment variable, or load a credential. Static limits are stated in the output (`resolution`): string literals only;
  paths built from variables are NOT evaluated, so a path the caller assembles at run time will not appear. That gap is reported, never papered over.

  Exit codes: 0 inspected (whatever the findings), 2 bad input. The result never says the protected admission is verified; it only reports what is on disk.

.PARAMETER CallerPath      Exact path of Invoke-SentinelApexFinalAdmission.ps1 (mandatory; never searched for).
.PARAMETER RuntimeRoot     The protected runtime root. Default: the one the owner's evidence names.
.PARAMETER CaseDirectory   The protected release case directory. Default: the one the owner's evidence names.
.PARAMETER RecordedSha256  The last recorded SHA-256 of the caller (revalidated here, not assumed).
.PARAMETER OutFile         Optional: also write the JSON here (UTF-8, no BOM).
.PARAMETER MaxLiterals     Upper bound on distinct file-like literals examined (default 400).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$CallerPath,
    [string]$RuntimeRoot = 'C:\Users\Administrator\SENTINEL-APEX-emergency-release-v1',
    [string]$CaseDirectory = 'C:\Users\Administrator\CDB-P0-RELEASE-CASE-5b21d93cc348433a9391ca2caf95e26d',
    [string]$RecordedSha256 = '1A757C92F4C9236580ABDB66ABA61B551DD5131F2E2F2071A503E539246F9E0F',
    [string]$OutFile,
    [ValidateRange(1, 2000)][int]$MaxLiterals = 400
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$MaxHashBytes = 64MB

function Write-Result([System.Collections.IDictionary]$Doc, [int]$Code) {
    $json = $Doc | ConvertTo-Json -Depth 8
    if ($OutFile) { [System.IO.File]::WriteAllText($OutFile, $json, [System.Text.UTF8Encoding]::new($false)) }
    Write-Output $json
    exit $Code
}

function Get-Kind([string]$Path) {
    if (Test-Path -LiteralPath $Path -PathType Container) { return 'directory' }
    if (Test-Path -LiteralPath $Path -PathType Leaf) { return 'file' }
    return 'absent'
}

if (-not (Test-Path -LiteralPath $CallerPath -PathType Leaf)) {
    Write-Result @{ schema = 'cdb_protected_contract_inspection/1'; error = 'CALLER_NOT_FOUND'; detail = 'CallerPath is not an existing file; this script never searches for it'
                    caller = @{ path = $CallerPath; exists = $false } } 2
}

$callerHash = (Get-FileHash -LiteralPath $CallerPath -Algorithm SHA256).Hash.ToLowerInvariant()
$tokens = $null; $parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $CallerPath).Path, [ref]$tokens, [ref]$parseErrors)

$parameters = @()
if ($null -ne $ast.ParamBlock) {
    foreach ($p in $ast.ParamBlock.Parameters) {
        $mandatory = $false
        foreach ($a in $p.Attributes) {
            if ($a -is [System.Management.Automation.Language.AttributeAst] -and $a.TypeName.Name -eq 'Parameter') {
                foreach ($n in $a.NamedArguments) { if ($n.ArgumentName -eq 'Mandatory' -and ($n.ExpressionOmitted -or $n.Argument.Extent.Text -match '^\$true$')) { $mandatory = $true } }
            }
        }
        $parameters += @{ name = $p.Name.VariablePath.UserPath; type = $p.StaticType.Name; mandatory = $mandatory; has_default = ($null -ne $p.DefaultValue) }
    }
}

$extensions = '\.(json|ps1|psm1|psd1|py|sha256|txt|md|exe|cmd|bat|yml|yaml|zip|cab|log|pem|cer)$'
$secretLike = '(?i)(token|secret|password|passwd|apikey|api_key|bearer)\s*[=:]'
$literals = [System.Collections.Generic.List[string]]::new()
foreach ($node in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] }, $true)) {
    $v = [string]$node.Value
    if ($v.Length -lt 3 -or $v.Length -gt 260 -or $v -match "[\r\n]" -or $v -match '^https?://' -or $v -match $secretLike) { continue }
    if ($v -match $extensions -or $v -match '[\\/]') { if (-not $literals.Contains($v)) { $literals.Add($v) } }
}
$truncated = $literals.Count -gt $MaxLiterals
$examined = @($literals | Select-Object -First $MaxLiterals)

$refs = @()
foreach ($lit in $examined) {
    $targets = @()
    if ([System.IO.Path]::IsPathRooted($lit)) {
        $root = if ($lit.StartsWith($RuntimeRoot, [System.StringComparison]::OrdinalIgnoreCase)) { 'runtime_root' } elseif ($lit.StartsWith($CaseDirectory, [System.StringComparison]::OrdinalIgnoreCase)) { 'case_root' } else { 'other' }
        $targets += @{ root = $root; path = $lit }
    } else {
        $targets += @{ root = 'runtime_root'; path = (Join-Path $RuntimeRoot $lit) }
        $targets += @{ root = 'case_root'; path = (Join-Path $CaseDirectory $lit) }
    }
    foreach ($t in $targets) {
        $kind = Get-Kind $t.path
        $sha = $null; $bytes = $null
        if ($kind -eq 'file') {
            $item = Get-Item -LiteralPath $t.path
            $bytes = $item.Length
            if ($bytes -le $MaxHashBytes) { $sha = (Get-FileHash -LiteralPath $t.path -Algorithm SHA256).Hash.ToLowerInvariant() }
        }
        $refs += @{ literal = $lit; root = $t.root; resolved = $t.path; exists = ($kind -ne 'absent'); kind = $kind; sha256 = $sha; bytes = $bytes }
    }
}

$doc = [ordered]@{
    schema = 'cdb_protected_contract_inspection/1'
    inspected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    caller = [ordered]@{
        path = $CallerPath; exists = $true; sha256 = $callerHash; recorded_sha256 = $RecordedSha256.ToLowerInvariant()
        matches_recorded = ($callerHash -eq $RecordedSha256.ToLowerInvariant()); bytes = (Get-Item -LiteralPath $CallerPath).Length
        parse_error_count = @($parseErrors).Count; parameters = $parameters
    }
    runtime_root = $RuntimeRoot
    case_root = $CaseDirectory
    resolution = 'static: string literals only. Paths the caller assembles from variables, environment values or dot-sourced files are NOT evaluated and will not appear here.'
    literals_examined = $examined.Count
    literals_found = $literals.Count
    truncated = $truncated
    referenced_paths = $refs
    reads = 'the caller script, and the existence and SHA-256 (files up to 64 MiB) of each literal path; no directory is enumerated, no other file content is read'
    writes = 'none (except -OutFile when given)'
    executes = 'nothing'
    verifies_admission = $false
}
Write-Result $doc 0
