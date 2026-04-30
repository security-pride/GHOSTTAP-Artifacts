Add-Type -AssemblyName System.Drawing
$src = 'C:\Users\Administrator\Desktop\GhostTap\GhostWindow-Report\SurfaceFlingerBomb\app\src\main\res\mipmap-anydpi\icon.png'
$resRoot = 'C:\Users\Administrator\Desktop\GhostTap\GhostWindow-Report\SurfaceFlingerBomb\app\src\main\res'
$map = @{
    'mipmap-mdpi' = 48
    'mipmap-hdpi' = 72
    'mipmap-xhdpi' = 96
    'mipmap-xxhdpi' = 144
    'mipmap-xxxhdpi' = 192
}

if (-not (Test-Path $src)) { Write-Error "Source icon not found: $src"; exit 1 }

$srcImg = [System.Drawing.Image]::FromFile($src)
foreach ($dir in $map.Keys) {
    $size = $map[$dir]
    $outDir = Join-Path $resRoot $dir
    if (-not (Test-Path $outDir)) { New-Item -ItemType Directory -Path $outDir | Out-Null }
    $outPath = Join-Path $outDir 'ic_launcher.png'

    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.DrawImage($srcImg, 0, 0, $size, $size)

    $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
    $g.Dispose()
    $bmp.Dispose()
    Write-Output "Wrote $outPath -> ${size}x${size}"
}
$srcImg.Dispose()
Write-Output 'Done.'
