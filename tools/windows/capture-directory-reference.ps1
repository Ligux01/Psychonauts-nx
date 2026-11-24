param([Parameter(Mandatory=$true)][string]$Root,[Parameter(Mandatory=$true)][string]$Output)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class FindProbe {
 [DllImport("kernel32.dll",CharSet=CharSet.Ansi,SetLastError=true)] public static extern IntPtr FindFirstFileA(string path,IntPtr data);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool FindNextFileA(IntPtr find,IntPtr data);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool FindClose(IntPtr find);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern void SetLastError(uint value);
 public static void Fill(IntPtr p){byte[] a=new byte[320];for(int i=0;i<a.Length;i++)a[i]=0xa5;Marshal.Copy(a,0,p,a.Length);}
 public static string Hex(IntPtr p){byte[] a=new byte[320];Marshal.Copy(p,a,0,320);return BitConverter.ToString(a).Replace("-","").ToLowerInvariant();}
}
"@
if([IntPtr]::Size -ne 4){throw 'Must use x86 Windows'}

$rows=@();$memory=[Runtime.InteropServices.Marshal]::AllocHGlobal(320)
$patterns=@('*.*','*','*.txt','*.','a?','a??','?.?','??.*','*.?','a.*','a*.c','a*.*','*.txt.','NOPE*','subfolder\\*.*','absent\\*.*')
foreach($pattern in $patterns){
 $path=Join-Path $Root $pattern
 [FindProbe]::Fill($memory);[FindProbe]::SetLastError(1234)
 $h=[FindProbe]::FindFirstFileA($path,$memory);$err=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
 $events=@(@{operation='first';success=($h -ne [IntPtr](-1));last_error=$err;bytes=[FindProbe]::Hex($memory)})
 if($h -ne [IntPtr](-1)){
  for($i=0;$i -lt 64;$i++){
   [FindProbe]::Fill($memory);$ok=[FindProbe]::FindNextFileA($h,$memory);$err=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
   $events+=@{operation='next';success=$ok;last_error=$err;bytes=[FindProbe]::Hex($memory)}
   if(-not $ok){break}
  }
  $ok=[FindProbe]::FindClose($h);$err=[Runtime.InteropServices.Marshal]::GetLastWin32Error();$events+=@{operation='close';success=$ok;last_error=$err}

 }
 $rows+=@{pattern=$pattern;events=$events}
}
[Runtime.InteropServices.Marshal]::FreeHGlobal($memory)
@{pointer_bits=32;source='Native Windows/x86 kernel32 over owned synthetic local Windows namespace';results=$rows}|ConvertTo-Json -Depth 8|Set-Content -Encoding UTF8 $Output
Write-Output ('Captured '+$rows.Count+' real Windows directory cases')
