# Live progress bar for the PyTorch wheel download. Ctrl+C to stop watching (the download keeps going).
$file = Join-Path $PSScriptRoot "wheels\torch-2.11.0+cu128-cp312-cp312-win_amd64.whl"
$total = 2753189216
$last = 0; $lastTime = Get-Date
while ($true) {
    $size = if (Test-Path $file) { (Get-Item $file).Length } else { 0 }
    $now = Get-Date
    $speed = ($size - $last) / [math]::Max(0.1, ($now - $lastTime).TotalSeconds) / 1MB
    $last = $size; $lastTime = $now
    $pct = [math]::Min(100, [math]::Round(100 * $size / $total, 1))
    $left = if ($speed -gt 0.05) { [TimeSpan]::FromSeconds(($total - $size) / 1MB / $speed).ToString("hh\:mm\:ss") } else { "--:--:--" }
    Write-Progress -Activity "Downloading PyTorch (CUDA 12.8)" -Status ("{0}%  {1:N2} of 2.56 GB  {2:N1} MB/s  about {3} left" -f $pct, ($size / 1GB), $speed, $left) -PercentComplete $pct
    if ($size -ge $total) { Write-Host "Download complete."; break }
    Start-Sleep -Seconds 2
}
