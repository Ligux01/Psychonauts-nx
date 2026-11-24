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
$dirs=New-Object 'System.Collections.Generic.List[object]'
$todo=New-Object 'System.Collections.Generic.Queue[string]';$todo.Enqueue('')
$memory=[Runtime.InteropServices.Marshal]::AllocHGlobal(320)
while($todo.Count){
 $relative=$todo.Dequeue();$path=if($relative){Join-Path $root $relative}else{$root}
 $h=[FindProbe]::FindFirstFileA((Join-Path $path '*.*'),$memory)
 if($h -eq [IntPtr](-1)){throw ('Directory capture failed: '+$relative)}
 $entries=New-Object 'System.Collections.Generic.List[object]'
 try{do{
  $name=[Runtime.InteropServices.Marshal]::PtrToStringAnsi([IntPtr]::Add($memory,44))
  $attr=[Runtime.InteropServices.Marshal]::ReadInt32($memory)
  if($attr -band 0x400){throw 'Reparse entries are outside readonly snapshot contract'}
  $entries.Add(@{name=$name;data=[FindProbe]::Hex($memory)})
  if(($attr -band 16) -and $name -ne '.' -and $name -ne '..'){$todo.Enqueue($(if($relative){$relative+'\'+$name}else{$name}))}
 }while([FindProbe]::FindNextFileA($h,$memory))
 if([Runtime.InteropServices.Marshal]::GetLastWin32Error() -ne 18){throw 'Unexpected enumeration error'}
 }finally{if(-not [FindProbe]::FindClose($h)){throw 'FindClose failed'}}
 $dirs.Add(@{path=$relative.Replace('\','/');entries=$entries.ToArray()})
}
[Runtime.InteropServices.Marshal]::FreeHGlobal($memory)
@{source='Native Windows/x86 FindFirstFileA/FindNextFileA over immutable owned game namespace';pointer_bits=32;directories=$dirs.ToArray()}|ConvertTo-Json -Depth 8 -Compress|Set-Content -Encoding UTF8 $Output
Write-Output ('Captured '+$dirs.Count+' real directories')
