#Requires -Version 7.2
<#
.SYNOPSIS
  Native behavioural fixtures for Invoke-CdbRecovery.ps1 v3.0.1. Run it on the Windows host (or any host with PowerShell 7.2+):

      pwsh -NoProfile -File .\Test-CdbRecoveryNative.ps1

.DESCRIPTION
  It loads the REAL function definitions out of Invoke-CdbRecovery.ps1 through the PowerShell parser (the script itself is never run and no mode is entered) and exercises them:

    * Invoke-Native against real native processes (this same pwsh, started with an encoded command) that write to stdout and stderr separately: stdout is the value, stderr is evidence,
      NUL padding is stripped, exit codes are preserved, -Soft returns a failing code, a failing launch is reported, a secret value on stderr is refused and its file removed.
    * Test-Clocks with canned native results: valid samples, a WSL-style warning line next to a valid sample, empty / malformed / ambiguous / failed samples, excessive skew, all samples unreadable
      (the strict-mode null case of the v3.0.0 defect), and the Prepare hard stops.
    * Invoke-GuardedPhase and Invoke-Audit: a phase that stops or crashes becomes a blocker, Audit still writes audit.json, readiness states HOST PREREQUISITES ONLY.
    * Get-SingleLine and the wslpath consumers: an ambiguous value is refused, never guessed.

  It needs no WSL, no repository, no network and no credential. The one environment variable it sets (CDB_VERIFY_PAID_KEY) holds a dummy fixture string, and is removed afterwards.
  Exit code 0 = every fixture passed; 1 = at least one failed (each failure is named); 2 = the harness could not start.
#>
[CmdletBinding()]
param([string]$ScriptPath = (Join-Path $PSScriptRoot 'Invoke-CdbRecovery.ps1'))

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# ---- load the real definitions ----
$tokens = $null
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($ScriptPath, [ref]$tokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) { Write-Host ('HARNESS: ' + $parseErrors.Count + ' parse error(s) in ' + $ScriptPath); exit 2 }
$script:Wanted = @('Get-Prop', 'Get-Items', 'Assert-NoSecret', 'Save-Text', 'Add-Phase', 'Stop-Run', 'Block-Run', 'Convert-ChildCode', 'ConvertTo-ClockInstant', 'Get-ClockSample',
                   'Close-BlockedPhase', 'ConvertTo-CleanText', 'Get-Snippet', 'Get-SingleLine', 'Read-StderrEvidence', 'Invoke-Native', 'ConvertTo-HostPath', 'ConvertFrom-HostPath',
                   'Test-Clocks', 'Invoke-PhaseBody', 'Invoke-GuardedPhase', 'Invoke-Audit', 'Write-Json')
$defs = @($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.FunctionDefinitionAst] -and ($script:Wanted -contains $args[0].Name) }, $true))
if ($defs.Count -ne $script:Wanted.Count) { Write-Host ('HARNESS: found ' + $defs.Count + ' of ' + $script:Wanted.Count + ' functions to test'); exit 2 }
foreach ($def in $defs) { . ([scriptblock]::Create($def.Extent.Text)) }

# ---- variables the extracted functions read (same names and meaning as in the script) ----
$SecretNames = @('CDB_VERIFY_PAID_KEY', 'CDB_VERIFY_UNPAID_KEY')
$ContractCodes = @(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13)
$Distro = 'Ubuntu-24.04'
$PythonExe = 'python.exe'
$ClockToleranceSeconds = 120
$ScriptVersion = '3.0.1-fixture'
$AuthorityCallerPath = ''
$ExpectWorkerCommit = ''
$OperatorAcknowledgesAuthorityReady = $false
$script:Pwsh = (Get-Process -Id $PID).Path
$script:Root = Join-Path ([System.IO.Path]::GetTempPath()) ('cdb-native-fixture-' + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Force -Path $script:Root | Out-Null
$script:Passed = 0
$script:Failures = [System.Collections.Generic.List[string]]::new()

function Assert-That([bool]$Condition, [string]$Name) {
    if ($Condition) {
        $script:Passed++
        Write-Host ('PASS  ' + $Name)
    } else {
        $script:Failures.Add($Name)
        Write-Host ('FAIL  ' + $Name)
    }
}

function Reset-Run([string]$RunMode) {
    $script:Mode = $RunMode
    $script:Evidence = Join-Path $script:Root ([guid]::NewGuid().ToString('n'))
    New-Item -ItemType Directory -Force -Path $script:Evidence | Out-Null
    $script:Blockers = [System.Collections.Generic.List[string]]::new()
    $script:StopMessages = [System.Collections.Generic.HashSet[string]]::new()
    $script:Aborts = [System.Collections.Generic.List[object]]::new()
    $script:ScriptFault = $false
    $script:Facts = [ordered]@{}
    $script:Ledger = [System.Collections.Generic.List[object]]::new()
    $script:ExitCode = 1
}

function Get-Throw([scriptblock]$Body) {
    # $null when the body completes; the exception message when it throws.
    try {
        $null = & $Body
        return $null
    } catch {
        return $_.Exception.Message
    }
}

function New-ChildArgs([string]$Code) {
    return @('-NoProfile', '-NonInteractive', '-EncodedCommand', [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($Code)))
}

function Test-PhaseStatus([string]$Phase, [string]$Status) {
    return (@($script:Ledger | Where-Object { ($_['phase'] -eq $Phase) -and ($_['status'] -eq $Status) }).Count -gt 0)
}

$stamp = "yyyy-MM-dd'T'HH:mm:ss'Z'"
function Get-Stamp([int]$OffsetSeconds = 0) {
    return [DateTimeOffset]::UtcNow.AddSeconds($OffsetSeconds).ToString($stamp, [System.Globalization.CultureInfo]::InvariantCulture)
}

try {
    # ================================================================= Invoke-Native against real native processes
    Reset-Run 'Audit'
    $ts = '2026-12-10T06:00:00Z'
    $r = Invoke-Native 'N1-split' $script:Pwsh (New-ChildArgs "[Console]::Error.WriteLine('wsl: configuration warning'); [Console]::Out.WriteLine('$ts'); exit 0")
    Assert-That ($r.Code -eq 0 -and $r.Ok) 'Invoke-Native keeps exit code 0'
    Assert-That ($r.Text -ceq $ts) 'Invoke-Native: stdout is exactly the value (no stderr text merged into it)'
    Assert-That (@($r.Lines).Count -eq 1) 'Invoke-Native: one stdout line'
    Assert-That ($r.StdErr -like '*configuration warning*') 'Invoke-Native: stderr is preserved as diagnostic evidence'
    Assert-That ((Test-Path -LiteralPath (Join-Path $script:Evidence 'N1-split.stderr.log')) -and (Test-Path -LiteralPath (Join-Path $script:Evidence 'N1-split.txt'))) 'Invoke-Native: both evidence files exist'
    Assert-That (-not ((Get-Content -Raw -LiteralPath (Join-Path $script:Evidence 'N1-split.txt')) -like '*warning*')) 'Invoke-Native: stdout evidence file holds no stderr text'

    $r = Invoke-Native 'N2-soft' $script:Pwsh (New-ChildArgs "[Console]::Error.WriteLine('boom'); exit 3") -Soft
    Assert-That ($r.Code -eq 3 -and (-not $r.Ok) -and ($r.StdErr -like '*boom*')) 'Invoke-Native -Soft returns a failing native code and its stderr'

    $script:ExitCode = 1
    $m = Get-Throw { Invoke-Native 'N3-hard' $script:Pwsh (New-ChildArgs "[Console]::Error.WriteLine('boom'); exit 3") }
    Assert-That (($null -ne $m) -and ($m -like 'N3-HARD_FAILED*') -and ($m -like '*boom*')) 'Invoke-Native stops on a failing native code and names stdout/stderr in the detail'
    Assert-That ($script:ExitCode -eq 3) 'Invoke-Native passes a pipeline contract code through (3)'

    $script:ExitCode = 1
    $r = Invoke-Native 'N4-launch' 'definitely-not-an-executable-cdb-fixture.exe' @() -Soft
    Assert-That ($r.Code -eq -1 -and (-not $r.Ok) -and ($r.StdErr -like '*launch failed*')) 'Invoke-Native -Soft reports a failed launch instead of crashing'
    $m = Get-Throw { Invoke-Native 'N4b-launch' 'definitely-not-an-executable-cdb-fixture.exe' @() }
    Assert-That (($null -ne $m) -and ($script:ExitCode -eq 1)) 'Invoke-Native stops with exit code 1 on a failed launch'

    $r = Invoke-Native 'N5-nul' $script:Pwsh (New-ChildArgs "`$e = 'w' + [char]0 + 's' + [char]0 + 'l' + [char]0; [Console]::Error.WriteLine(`$e); [Console]::Out.WriteLine('ok')")
    Assert-That (-not ($r.StdErr.Contains([string][char]0))) 'Invoke-Native: NUL padding is stripped from stderr evidence'
    Assert-That ($r.Text -ceq 'ok') 'Invoke-Native: NUL-padded stderr does not disturb stdout'

    $env:CDB_VERIFY_PAID_KEY = 'cdb-fixture-dummy-value-0123456789'
    try {
        $m = Get-Throw { Invoke-Native 'N6-secret' $script:Pwsh (New-ChildArgs "[Console]::Error.WriteLine('cdb-fixture-dummy-value-0123456789')") }
        Assert-That (($null -ne $m) -and ($m -like 'SECRET_IN_EVIDENCE*')) 'Invoke-Native: a secret value on stderr is refused'
        Assert-That (-not (Test-Path -LiteralPath (Join-Path $script:Evidence 'N6-secret.stderr.log'))) 'Invoke-Native: the secret-tainted stderr file is removed'
    } finally {
        Remove-Item Env:\CDB_VERIFY_PAID_KEY -ErrorAction SilentlyContinue
    }

    # ================================================================= value helpers
    Assert-That ((Get-SingleLine @('/home/u', '')) -ceq '/home/u') 'Get-SingleLine: one value among empty lines'
    Assert-That ($null -eq (Get-SingleLine @('wsl: warning', '/home/u'))) 'Get-SingleLine: two lines are ambiguous (never guessed)'
    Assert-That ($null -eq (Get-SingleLine @())) 'Get-SingleLine: nothing is nothing'
    Assert-That ($null -eq (ConvertTo-ClockInstant '2026-12-10 06:00:00')) 'ConvertTo-ClockInstant: rejects a space separator'
    Assert-That ($null -eq (ConvertTo-ClockInstant '2026-12-10T06:00:00')) 'ConvertTo-ClockInstant: rejects a missing Z'
    Assert-That ($null -eq (ConvertTo-ClockInstant '2026-12-10T06:00:00+05:30')) 'ConvertTo-ClockInstant: rejects an offset'
    Assert-That ($null -eq (ConvertTo-ClockInstant '2026-13-45T25:61:61Z')) 'ConvertTo-ClockInstant: rejects an impossible instant'
    Assert-That ($null -eq (ConvertTo-ClockInstant $null)) 'ConvertTo-ClockInstant: null is not an instant'
    Assert-That ((ConvertTo-ClockInstant '2026-12-10T06:00:00Z').UtcTicks -eq ([DateTimeOffset]::new(2026, 12, 10, 6, 0, 0, [TimeSpan]::Zero)).UtcTicks) 'ConvertTo-ClockInstant: reads an exact UTC instant'

    # ================================================================= Test-Clocks with canned native results
    function New-FakeResult([int]$Code, [string[]]$StdoutLines, [string]$StdErr = '') {
        $lines = @($StdoutLines)
        return [pscustomobject]@{ Code = $Code; Ok = ($Code -eq 0); Text = ($lines -join "`n"); Lines = $lines; StdErr = $StdErr }
    }
    function Set-FakeClocks($Wsl, $WinPy, $WslPy) {
        $script:FakeResults = @{ 'A-wsl-clock' = $Wsl; 'A-windows-python-clock' = $WinPy; 'A-wsl-python-clock' = $WslPy }
    }
    function Invoke-Native {
        param([string]$Label, [string]$Exe, [string[]]$Arguments = @(), [int[]]$OkCodes = @(0), [switch]$Soft)
        return $script:FakeResults[$Label]
    }
    $good = { New-FakeResult 0 @((Get-Stamp)) }

    Reset-Run 'Audit'
    Set-FakeClocks (& $good) (& $good) (& $good)
    Test-Clocks
    Assert-That (($script:Blockers.Count -eq 0) -and (Test-PhaseStatus 'A' 'OK') -and ($script:Facts['clock_check']['status'] -eq 'OK')) 'Test-Clocks: four valid clocks pass'

    Reset-Run 'Audit'
    Set-FakeClocks (New-FakeResult 0 @('wsl: configuration warning that reached stdout', (Get-Stamp)) 'wsl: also on stderr') (& $good) (& $good)
    Test-Clocks
    Assert-That (($script:Blockers.Count -eq 0) -and (Test-PhaseStatus 'A' 'OK')) 'Test-Clocks: a valid sample next to a warning line is accepted (the warning is not a clock)'
    Assert-That ($script:Facts['clock_check']['ignored_stdout_lines'] -ge 1) 'Test-Clocks: the ignored stdout line is recorded'

    Reset-Run 'Audit'
    Set-FakeClocks (& $good) (& $good) (New-FakeResult 0 @((Get-Stamp 60)))
    Test-Clocks
    Assert-That (($script:Blockers.Count -eq 0) -and (Test-PhaseStatus 'A' 'OK')) 'Test-Clocks: 60 s of skew is inside the 120 s tolerance'

    foreach ($case in @(
            @{ Name = 'empty stdout'; Wsl = (New-FakeResult 0 @()) },
            @{ Name = 'malformed stdout'; Wsl = (New-FakeResult 0 @('2026-12-10 06:00:00')) },
            @{ Name = 'ambiguous stdout'; Wsl = (New-FakeResult 0 @((Get-Stamp), (Get-Stamp))) },
            @{ Name = 'a warning only'; Wsl = (New-FakeResult 0 @('wsl: configuration warning') 'wsl: configuration warning') },
            @{ Name = 'a failing command'; Wsl = (New-FakeResult 1 @() 'wsl: error') })) {
        Reset-Run 'Audit'
        Set-FakeClocks $case.Wsl (& $good) (& $good)
        $m = Get-Throw { Test-Clocks }
        Assert-That ($null -eq $m) ('Test-Clocks (Audit, ' + $case.Name + '): no crash')
        Assert-That ($script:Blockers.Contains('CLOCK_UNREADABLE')) ('Test-Clocks (Audit, ' + $case.Name + '): CLOCK_UNREADABLE recorded')
        Assert-That ((-not (Test-PhaseStatus 'A' 'OK')) -and (Test-PhaseStatus 'A' 'NOT_PASSED')) ('Test-Clocks (Audit, ' + $case.Name + '): the phase is never reported OK')
        Assert-That ($script:Facts['clock_check']['status'] -eq 'CLOCK_UNREADABLE') ('Test-Clocks (Audit, ' + $case.Name + '): structured clock_check fact')
    }

    Reset-Run 'Audit'
    Set-FakeClocks (New-FakeResult 0 @()) (New-FakeResult 0 @('x')) (New-FakeResult 3 @())
    $m = Get-Throw { Test-Clocks }
    Assert-That (($null -eq $m) -and $script:Blockers.Contains('CLOCK_UNREADABLE') -and (-not (Test-PhaseStatus 'A' 'OK'))) 'Test-Clocks (Audit): every sample unreadable ends the phase without touching a null instant (strict-mode defect of v3.0.0)'

    Reset-Run 'Audit'
    Set-FakeClocks (New-FakeResult 0 @((Get-Stamp 600))) (& $good) (& $good)
    $m = Get-Throw { Test-Clocks }
    Assert-That (($null -eq $m) -and $script:Blockers.Contains('CLOCK_SKEW') -and (-not (Test-PhaseStatus 'A' 'OK')) -and (Test-PhaseStatus 'A' 'NOT_PASSED')) 'Test-Clocks (Audit): 600 s of skew is CLOCK_SKEW and the phase is not OK'
    Assert-That ($script:Facts['clock_check']['status'] -eq 'CLOCK_SKEW') 'Test-Clocks (Audit): clock_check records the skew'

    Reset-Run 'Prepare'
    Set-FakeClocks (New-FakeResult 0 @('garbage')) (& $good) (& $good)
    $m = Get-Throw { Test-Clocks }
    Assert-That (($null -ne $m) -and ($m -like 'CLOCK_UNREADABLE*') -and ($script:ExitCode -eq 4)) 'Test-Clocks (Prepare): an unreadable clock is a hard stop (exit 4)'
    Assert-That (-not (Test-PhaseStatus 'A' 'OK')) 'Test-Clocks (Prepare): never OK'

    Reset-Run 'Prepare'
    Set-FakeClocks (New-FakeResult 0 @((Get-Stamp 600))) (& $good) (& $good)
    $m = Get-Throw { Test-Clocks }
    Assert-That (($null -ne $m) -and ($m -like 'CLOCK_SKEW*') -and ($script:ExitCode -eq 4)) 'Test-Clocks (Prepare): excessive skew is a hard stop (exit 4)'

    # ================================================================= wslpath consumers
    $script:FakeResults = @{ 'wslpath-a' = (New-FakeResult 0 @('/mnt/c/CDB/repo') 'wsl: warning'); 'wslpath-w' = (New-FakeResult 0 @('C:\CDB\repo')) }
    Reset-Run 'Audit'
    Assert-That ((ConvertTo-HostPath 'C:\CDB\repo') -ceq '/mnt/c/CDB/repo') 'ConvertTo-HostPath: one clean POSIX path'
    Assert-That ((ConvertFrom-HostPath '/mnt/c/CDB/repo') -ceq 'C:\CDB\repo') 'ConvertFrom-HostPath: one clean Windows path'
    $script:FakeResults = @{ 'wslpath-a' = (New-FakeResult 0 @('wsl: warning on stdout', '/mnt/c/CDB/repo')); 'wslpath-w' = (New-FakeResult 0 @('not a windows path')) }
    $m = Get-Throw { ConvertTo-HostPath 'C:\CDB\repo' }
    Assert-That (($null -ne $m) -and ($m -like 'WSLPATH_UNREADABLE*')) 'ConvertTo-HostPath: an ambiguous value is refused'
    $m = Get-Throw { ConvertFrom-HostPath '/mnt/c/CDB/repo' }
    Assert-That (($null -ne $m) -and ($m -like 'WSLPATH_UNREADABLE*')) 'ConvertFrom-HostPath: a non-path is refused'

    # ================================================================= guarded phases and Audit completion
    function Test-Git {
        param([switch]$Remediate)
        Stop-Run 4 'FAKE_CONTROLLED_STOP' 'a controlled stop'
    }
    Reset-Run 'Audit'
    $m = Get-Throw { Invoke-GuardedPhase 'B' }
    Assert-That (($null -eq $m) -and $script:Blockers.Contains('FAKE_CONTROLLED_STOP') -and (-not $script:ScriptFault) -and (Test-PhaseStatus 'B' 'ABORTED')) 'Invoke-GuardedPhase (Audit): a controlled stop becomes a blocker and Audit continues'
    Assert-That ($script:Aborts.Count -eq 1 -and $script:Aborts[0]['controlled_stop']) 'Invoke-GuardedPhase (Audit): the abort is recorded as structured evidence'

    function Test-Git {
        param([switch]$Remediate)
        throw 'raw failure'
    }
    Reset-Run 'Audit'
    $m = Get-Throw { Invoke-GuardedPhase 'B' }
    Assert-That (($null -eq $m) -and $script:Blockers.Contains('UNEXPECTED_ERROR_IN_PHASE_B') -and $script:ScriptFault) 'Invoke-GuardedPhase (Audit): an unexpected error is a blocker AND flagged as a script fault'

    function Test-Git {
        param([switch]$Remediate)
        throw 'SECRET_IN_EVIDENCE: fixture'
    }
    Reset-Run 'Audit'
    $m = Get-Throw { Invoke-GuardedPhase 'B' }
    Assert-That (($null -ne $m) -and ($m -like 'SECRET_IN_EVIDENCE*')) 'Invoke-GuardedPhase (Audit): a secret leak is never absorbed'

    function Test-Git {
        param([switch]$Remediate)
        Stop-Run 4 'FAKE_CONTROLLED_STOP' 'a controlled stop'
    }
    Reset-Run 'Prepare'
    $m = Get-Throw { Invoke-GuardedPhase 'B' }
    Assert-That (($null -ne $m) -and ($m -like 'FAKE_CONTROLLED_STOP*') -and ($script:Blockers.Count -eq 0)) 'Invoke-GuardedPhase (Prepare): the first gate still stops the run'

    function Initialize-Run { Stop-Run 4 'MISSING_ON_HOST' 'fixture: a required file is absent' }
    function Invoke-Preflight { throw 'Invoke-Preflight must not run after phase 0 aborted' }
    Reset-Run 'Audit'
    $m = Get-Throw { Invoke-Audit }
    $auditFile = Join-Path $script:Evidence 'audit.json'
    Assert-That (($null -eq $m) -and (Test-Path -LiteralPath $auditFile)) 'Invoke-Audit: audit.json is written when initialization aborts'
    $audit = Get-Content -Raw -LiteralPath $auditFile | ConvertFrom-Json -Depth 32
    Assert-That (($audit.ready_for_prepare -eq $false) -and (@($audit.blockers) -contains 'MISSING_ON_HOST') -and ($script:ExitCode -eq 4)) 'Invoke-Audit: not ready, blocker named, exit code 4'
    Assert-That (($audit.readiness.scope -eq 'HOST_PREREQUISITES_ONLY') -and ($audit.readiness.production_admission_verified -eq $false) -and ($audit.readiness.publication_authorized -eq $false)) 'Invoke-Audit: readiness never claims admission or authorization'

    function Initialize-Run { }
    function Invoke-Preflight { }
    Reset-Run 'Audit'
    $m = Get-Throw { Invoke-Audit }
    $audit = Get-Content -Raw -LiteralPath (Join-Path $script:Evidence 'audit.json') | ConvertFrom-Json -Depth 32
    Assert-That (($null -eq $m) -and ($audit.ready_for_prepare -eq $true) -and ($script:ExitCode -eq 0)) 'Invoke-Audit: no blocker is exit 0'
    Assert-That (Test-PhaseStatus 'AUDIT' 'HOST_PREREQUISITES_MET_AUTHORITY_INPUTS_OUTSTANDING') 'Invoke-Audit: omitted authority inputs are never reported as a plain ready state'
    Assert-That ((@($audit.readiness.prepare_inputs_outstanding) -contains 'AuthorityCallerPath') -and (@($audit.readiness.prepare_inputs_outstanding) -contains 'ExpectWorkerCommit')) 'Invoke-Audit: the outstanding Prepare inputs are listed'

    function Invoke-Preflight { Block-Run 4 'FAKE_BLOCK' 'a fixture blocker' }
    Reset-Run 'Audit'
    $m = Get-Throw { Invoke-Audit }
    $audit = Get-Content -Raw -LiteralPath (Join-Path $script:Evidence 'audit.json') | ConvertFrom-Json -Depth 32
    Assert-That (($null -eq $m) -and ($audit.ready_for_prepare -eq $false) -and (@($audit.blockers) -contains 'FAKE_BLOCK') -and ($script:ExitCode -eq 4) -and (Test-PhaseStatus 'AUDIT' 'NOT_READY')) 'Invoke-Audit: an ordinary blocker yields a structured audit.json and exit 4'
} finally {
    Remove-Item Env:\CDB_VERIFY_PAID_KEY -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:Root -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host ('FIXTURES: passed ' + $script:Passed + ', FAILED: ' + $script:Failures.Count)
foreach ($f in $script:Failures) { Write-Host ('  FAILED: ' + $f) }
if ($script:Failures.Count -gt 0) { exit 1 }
exit 0
