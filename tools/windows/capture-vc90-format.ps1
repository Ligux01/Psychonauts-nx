param([Parameter(Mandatory=$true)][string]$OutputDirectory,[ValidateSet('_snprintf','_vsnprintf','vsprintf_s')][string]$Api='_snprintf',[switch]$NullBuffer)
$ErrorActionPreference='Stop'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class FormatProbe {
 [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)] public struct ACTCTX {
  public uint cbSize,dwFlags; public string lpSource; public ushort wProcessorArchitecture,wLangId;
  public string lpAssemblyDirectory;public IntPtr lpResourceName;public string lpApplicationName;public IntPtr hModule;
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern IntPtr CreateActCtx(ref ACTCTX c);
 [DllImport("kernel32.dll",SetLastError=true)] public static extern bool ActivateActCtx(IntPtr c,out UIntPtr cookie);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern IntPtr LoadLibrary(string p);
 [DllImport("kernel32.dll",CharSet=CharSet.Ansi,SetLastError=true)] public static extern IntPtr GetProcAddress(IntPtr m,string n);
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] public delegate int Format(IntPtr d,uint n,IntPtr f,uint a,uint b,uint c,uint e,uint g,uint h,uint i,uint j);
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] public delegate int FormatV(IntPtr d,uint n,IntPtr f,IntPtr args);
 public static FormatV GetV(IntPtr p){return (FormatV)Marshal.GetDelegateForFunctionPointer(p,typeof(FormatV));}
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] public delegate IntPtr Errno();
 public static Errno GetErrno(IntPtr p){return (Errno)Marshal.GetDelegateForFunctionPointer(p,typeof(Errno));}
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] public delegate void Invalid(IntPtr expression,IntPtr function,IntPtr file,uint line,UIntPtr reserved);
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] public delegate IntPtr SetInvalid(IntPtr handler);
 public static int InvalidCalls;
 public static Invalid RootedHandler=delegate(IntPtr e,IntPtr f,IntPtr file,uint line,UIntPtr reserved){++InvalidCalls;};
 public static void InstallInvalid(IntPtr p){var set=(SetInvalid)Marshal.GetDelegateForFunctionPointer(p,typeof(SetInvalid));set(Marshal.GetFunctionPointerForDelegate(RootedHandler));}
 public static Format Get(IntPtr p){return (Format)Marshal.GetDelegateForFunctionPointer(p,typeof(Format));}
 public static uint Pointer(IntPtr p){return unchecked((uint)p.ToInt32());}
}
"@
if([IntPtr]::Size -ne 4){throw 'Reference must execute in a real x86 Windows process'}
$context=New-Object FormatProbe+ACTCTX
$context.cbSize=[Runtime.InteropServices.Marshal]::SizeOf($context)
$context.lpSource=Join-Path $OutputDirectory 'vc90.manifest'
$handle=[FormatProbe]::CreateActCtx([ref]$context)
if($handle -eq [IntPtr](-1)){throw ('CreateActCtx '+[Runtime.InteropServices.Marshal]::GetLastWin32Error())}
$cookie=[UIntPtr]::Zero
if(-not [FormatProbe]::ActivateActCtx($handle,[ref]$cookie)){throw 'ActivateActCtx failed'}
$dll='C:\Windows\WinSxS\x86_microsoft.vc90.crt_1fc8b3b9a1e18e3b_9.0.30729.9635_none_508ff82ebcbafee0\msvcr90.dll'
$module=[FormatProbe]::LoadLibrary($dll)
if($module -eq [IntPtr]::Zero){throw ('LoadLibrary '+[Runtime.InteropServices.Marshal]::GetLastWin32Error())}
if($NullBuffer -and $Api -eq 'vsprintf_s'){throw 'Secure invalid-parameter paths are outside this capture contract'}
if($NullBuffer){[FormatProbe]::InstallInvalid([FormatProbe]::GetProcAddress($module,'_set_invalid_parameter_handler'))}
$symbol=[FormatProbe]::GetProcAddress($module,$Api)
if($symbol -eq [IntPtr]::Zero){throw ('Missing export '+$Api)}
$format=[FormatProbe]::Get($symbol)
$formatV=[FormatProbe]::GetV($symbol)
$inputFile=if($Api -eq 'vsprintf_s'){'secure-format-cases.json'}else{'format-cases.json'}
$outputFile=@{'_snprintf'='windows-vc90-reference.json';'_vsnprintf'='windows-vc90-vsnprintf-reference.json';'vsprintf_s'='windows-vc90-secure-reference.json'}[$Api]
if($NullBuffer){$inputFile='null-format-cases.json';$outputFile=if($Api -eq '_snprintf'){'windows-vc90-null-reference.json'}else{'windows-vc90-null-vsnprintf-reference.json'}}
$errnoFunction=[FormatProbe]::GetErrno([FormatProbe]::GetProcAddress($module,'_errno'))
$errnoPointer=$errnoFunction.Invoke()
$cases=Get-Content -Raw (Join-Path $OutputDirectory $inputFile)|ConvertFrom-Json
$rows=@()
foreach($case in $cases){
 $alloc=@();$values=New-Object uint32[] 8
 $fp=[Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($case.format);$alloc+=,$fp
 for($k=0;$k -lt $case.args.Count;$k++){
  $arg=$case.args[$k]
  if($arg.kind -eq 'string'){$v=[Runtime.InteropServices.Marshal]::StringToHGlobalAnsi($arg.value);$alloc+=,$v;$values[$k]=[FormatProbe]::Pointer($v)}
  else{$values[$k]=[uint32]$arg.value}
 }
 $mem=[Runtime.InteropServices.Marshal]::AllocHGlobal(96)
 $alloc+=,$mem;$raw=New-Object byte[] 96
 for($k=0;$k -lt 96;$k++){$raw[$k]=0xA5}
 [Runtime.InteropServices.Marshal]::Copy($raw,0,$mem,96)
 $dest=if($NullBuffer){[IntPtr]::Zero}else{[IntPtr]::Add($mem,8)}
 [FormatProbe]::InvalidCalls=0
 $va=[Runtime.InteropServices.Marshal]::AllocHGlobal(32);$alloc+=,$va
 for($k=0;$k -lt 8;$k++){[Runtime.InteropServices.Marshal]::WriteInt32($va,4*$k,[int32]([int64]$values[$k] -band 0x7fffffff));if($values[$k] -ge 2147483648){[Runtime.InteropServices.Marshal]::WriteInt32($va,4*$k,[int32]([int64]$values[$k]-4294967296))}}
 [Runtime.InteropServices.Marshal]::WriteInt32($errnoPointer,1234)
 if($Api -eq '_snprintf'){$ret=$format.Invoke($dest,[uint32]$case.count,$fp,$values[0],$values[1],$values[2],$values[3],$values[4],$values[5],$values[6],$values[7])}else{$ret=$formatV.Invoke($dest,[uint32]$case.count,$fp,$va)}
 [Runtime.InteropServices.Marshal]::Copy($mem,$raw,0,96)
 $row=@{id=$case.id;format=$case.format;args=$case.args;count=$case.count;result=$ret;errno_before=1234;errno_after=[Runtime.InteropServices.Marshal]::ReadInt32($errnoPointer);memory=([BitConverter]::ToString($raw).Replace('-','').ToLowerInvariant())}
 if($NullBuffer){$row['dest_null']=$true;$row['invalid_parameter_calls']=[FormatProbe]::InvalidCalls}
 $rows+=,$row
 foreach($v in $alloc){[Runtime.InteropServices.Marshal]::FreeHGlobal($v)}
}
@{dll=$dll;sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath $dll).Hash.ToLowerInvariant();pointer_bits=32;runtime_version=(Get-Item -LiteralPath $dll).VersionInfo.FileVersion;results=$rows}|ConvertTo-Json -Depth 8|Set-Content -Encoding UTF8 (Join-Path $OutputDirectory $outputFile)
Write-Output ('Captured '+$rows.Count+' real Windows/x86 VC90 cases')
