param(
    [Parameter(Mandatory = $true)][string]$Server,   # e.g. https://ss.your-domain.com
    [string]$Out = "$PSScriptRoot\BountyShareScreen.exe",
    [string]$Main = 'BountyLens.Program',
    [string[]]$Extra = @(),
    [string]$Target = 'winexe',
    [string]$Brand = 'Bounty Share Screen',
    [string]$Community = 'BountySMP',
    [string]$Logo = $(if ($Community -eq 'SailSMP') { 'sail' } else { 'bounty' })
)
$ErrorActionPreference = 'Stop'
$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$config = Join-Path ([IO.Path]::GetTempPath()) "lens-config-$PID.cs"
@"
using System.Reflection;
[assembly: AssemblyTitle("$Brand")]
[assembly: AssemblyProduct("$Brand")]
[assembly: AssemblyCompany("$Community")]
[assembly: AssemblyDescription("$Community screenshare check. Runs only with a staff PIN and your consent.")]
[assembly: AssemblyVersion("5.0.0.0")]
[assembly: AssemblyFileVersion("5.0.0.0")]
namespace BountyLens { static class Config { public const string Server = "$($Server.TrimEnd('/'))", Brand = "$Brand", Community = "$Community"; } }
"@ | Out-File -Encoding utf8 $config
$refs = 'System.dll', 'System.Core.dll', 'System.Management.dll', 'System.Web.Extensions.dll', 'System.IO.Compression.dll',
    'System.Xaml.dll', 'WPF\PresentationFramework.dll', 'WPF\PresentationCore.dll', 'WPF\WindowsBase.dll' |
    ForEach-Object { "/r:$fw\$_" }
$sources = @("$PSScriptRoot\Scanner.cs", "$PSScriptRoot\Deep.cs", "$PSScriptRoot\Drivers.cs", "$PSScriptRoot\Hiding.cs", "$PSScriptRoot\Traces.cs", "$PSScriptRoot\Past.cs", "$PSScriptRoot\Java.cs", "$PSScriptRoot\Behaviour.cs", "$PSScriptRoot\Running.cs", "$PSScriptRoot\Saved.cs", "$PSScriptRoot\Network.cs", "$PSScriptRoot\Timeline.cs", "$PSScriptRoot\Wiped.cs", "$PSScriptRoot\Asleep.cs", "$PSScriptRoot\Unseen.cs", "$PSScriptRoot\Loose.cs", "$PSScriptRoot\Words.cs", "$PSScriptRoot\Zip.cs", "$PSScriptRoot\Api.cs", "$PSScriptRoot\Ui.cs", $config) + $Extra
& "$fw\csc.exe" /nologo /warn:4 /platform:x64 /optimize+ "/target:$Target" "/main:$Main" "/win32manifest:$PSScriptRoot\app.manifest" "/win32icon:$PSScriptRoot\$Logo.ico" "/resource:$PSScriptRoot\$Logo.png,logo.png" "/out:$Out" @refs @sources
$code = $LASTEXITCODE
Remove-Item $config
if ($code -ne 0) { throw "build failed" }
Get-FileHash $Out -Algorithm SHA256 | ForEach-Object { "$($_.Hash.ToLower())  $Out" }
