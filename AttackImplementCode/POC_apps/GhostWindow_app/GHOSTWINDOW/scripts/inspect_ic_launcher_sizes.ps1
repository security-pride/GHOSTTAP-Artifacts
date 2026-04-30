Add-Type -AssemblyName System.Drawing
$paths = @(
    'C:\Users\Administrator\Desktop\GhostTap\GhostWindow-Report\SurfaceFlingerBomb\app\src\main\res\mipmap-mdpi\ic_launcher.png',
    'C:\Users\Administrator\Desktop\GhostTap\GhostWindow-Report\SurfaceFlingerBomb\app\src\main\res\mipmap-hdpi\ic_launcher.png',
    'C:\Users\Administrator\Desktop\GhostTap\GhostWindow-Report\SurfaceFlingerBomb\app\src\main\res\mipmap-xhdpi\ic_launcher.png',
    'C:\Users\Administrator\Desktop\GhostTap\GhostWindow-Report\SurfaceFlingerBomb\app\src\main\res\mipmap-xxhdpi\ic_launcher.png',
    'C:\Users\Administrator\Desktop\GhostTap\GhostWindow-Report\SurfaceFlingerBomb\app\src\main\res\mipmap-xxxhdpi\ic_launcher.png'
)

foreach ($p in $paths) {
    if (Test-Path $p) {
        try {
            $img = [System.Drawing.Image]::FromFile($p)
            $sizeKB = [math]::Round((Get-Item $p).Length / 1KB, 2)
            Write-Output "$p : $($img.Width)x$($img.Height) - $sizeKB KB"
            $img.Dispose()
        } catch {
            Write-Output "$p : ERROR reading image - $_"
        }
    } else {
        Write-Output "$p : MISSING"
    }
}
