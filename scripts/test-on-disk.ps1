# Runs the process tests in a folder on another file system and lists what was skipped.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Root,
    [Parameter(Mandatory)][string]$Name
)

$env:RPM_TEST_ROOT = $Root
$env:RPM_TEST_SKIPS = [IO.Path]::GetTempFileName()
cargo test --locked -p rpm-cli --test process_failures --test kill_matrix --no-fail-fast -- --nocapture
$code = $LASTEXITCODE

$skipped = @(Get-Content $env:RPM_TEST_SKIPS)
$result = if ($code -eq 0) { 'passed' } else { 'FAILED' }
$report = @("### ${Name}: $result, $($skipped.Count) skipped") + ($skipped | ForEach-Object { "- $_" })
$report | Write-Host
if ($env:GITHUB_STEP_SUMMARY) { $report | Out-File $env:GITHUB_STEP_SUMMARY -Append -Encoding utf8 }
exit $code
