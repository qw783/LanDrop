#requires -Version 5.1
# Generates app.ico (multi-size, PNG-compressed entries) for LanDrop.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = Join-Path $PSScriptRoot 'app.ico'
$sizes = @(16, 20, 24, 32, 40, 48, 64, 128, 256)
$pngs = @()
foreach ($s in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.Clear([System.Drawing.Color]::Transparent)
    $pad = [single]($s * 0.04)
    $w = [single]($s - 2 * $pad)
    $r = [single]($s * 0.24)
    $rect = New-Object System.Drawing.RectangleF $pad, $pad, $w, $w
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $c1 = [System.Drawing.Color]::FromArgb(255, 104, 168, 255)
    $c2 = [System.Drawing.Color]::FromArgb(255, 39, 92, 232)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $c1, $c2, 55.0
    $g.FillPath($brush, $path)

    # soft highlight
    $hl = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(26, 255, 255, 255))
    $g.FillEllipse($hl, [single]($s * 0.02), [single](-$s * 0.18), [single]($s * 0.85), [single]($s * 0.62))

    # arrows: top arrow pointing right, bottom arrow pointing left
    $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
    $cy1 = [single]($s * 0.375)
    $cy2 = [single]($s * 0.625)
    $th = [single]($s * 0.085)
    $x0 = [single]($s * 0.20)
    $x1 = [single]($s * 0.80)
    $head = [single]($s * 0.16)
    $stemEnd1 = [single]($x1 - $head)
    # top arrow (right)
    $p1 = @(
        (New-Object System.Drawing.PointF $x0, ($cy1 - $th)),
        (New-Object System.Drawing.PointF $stemEnd1, ($cy1 - $th)),
        (New-Object System.Drawing.PointF $stemEnd1, ($cy1 - $th * 2.05)),
        (New-Object System.Drawing.PointF $x1, $cy1),
        (New-Object System.Drawing.PointF $stemEnd1, ($cy1 + $th * 2.05)),
        (New-Object System.Drawing.PointF $stemEnd1, ($cy1 + $th)),
        (New-Object System.Drawing.PointF $x0, ($cy1 + $th))
    )
    $g.FillPolygon($white, $p1)
    # bottom arrow (left)
    $stemStart2 = [single]($x0 + $head)
    $p2 = @(
        (New-Object System.Drawing.PointF $x1, ($cy2 - $th)),
        (New-Object System.Drawing.PointF $stemStart2, ($cy2 - $th)),
        (New-Object System.Drawing.PointF $stemStart2, ($cy2 - $th * 2.05)),
        (New-Object System.Drawing.PointF $x0, $cy2),
        (New-Object System.Drawing.PointF $stemStart2, ($cy2 + $th * 2.05)),
        (New-Object System.Drawing.PointF $stemStart2, ($cy2 + $th)),
        (New-Object System.Drawing.PointF $x1, ($cy2 + $th))
    )
    $g.FillPolygon($white, $p2)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $pngs += ,($ms.ToArray())
    $ms.Dispose(); $bmp.Dispose()
}
$fs = [System.IO.File]::Create($out)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]
    $b = if ($s -ge 256) { 0 } else { $s }
    $bw.Write([byte]$b); $bw.Write([byte]$b); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([uint16]1); $bw.Write([uint16]32)
    $data = $pngs[$i]
    $bw.Write([uint32]$data.Length); $bw.Write([uint32]$offset)
    $offset += $data.Length
}
for ($i = 0; $i -lt $sizes.Count; $i++) { $bw.Write($pngs[$i]) }
$bw.Flush(); $bw.Dispose(); $fs.Dispose()
Write-Host ("app.ico written: {0} bytes" -f (Get-Item $out).Length)
