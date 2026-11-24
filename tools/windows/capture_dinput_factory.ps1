$ownedImage="\\wsl.localhost\Ubuntu\home\ligux\Documents\psychonauts-nx\game\Psychonauts.exe"
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ownedImage).Hash -ne "CEC69DA17E9A5A385F88B8667F9370BF25198A12604A4C251459F68CA077A7E3") { throw "Owned executable hash mismatch" }
Add-Type @"
using System;using System.Runtime.InteropServices;using System.Collections.Generic;
public static class DIProbe {
[DllImport("kernel32.dll",CharSet=CharSet.Ansi)]static extern IntPtr GetModuleHandle(string name);
[DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr LoadLibraryEx(string file,IntPtr reserved,uint flags);
[DllImport("kernel32.dll")]static extern bool FreeLibrary(IntPtr module);
[DllImport("dinput8.dll",CallingConvention=CallingConvention.StdCall)]static extern int DirectInput8Create(IntPtr h,uint version,ref Guid iid,IntPtr output,IntPtr outer);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate uint Release(IntPtr self);
static void Drop(IntPtr obj){IntPtr v=Marshal.ReadIntPtr(obj);IntPtr f=Marshal.ReadIntPtr(v,8);((Release)Marshal.GetDelegateForFunctionPointer(f,typeof(Release)))(obj);}
public static string Capture(){
if(IntPtr.Size!=4)throw new Exception("x86 required");var rows=new List<string>();Guid id=new Guid("bf798030-483a-4da2-aa99-5d64ed369700");IntPtr module=LoadLibraryEx(@"\\wsl.localhost\Ubuntu\home\ligux\Documents\psychonauts-nx\game\Psychonauts.exe",IntPtr.Zero,1);
if(module==IntPtr.Zero)throw new Exception("read-only PE image mapping failed: "+Marshal.GetLastWin32Error());IntPtr outer=Marshal.GetIUnknownForObject(new object());
string[] names={"current_module","observed_400000","null_output","aggregation","unsupported_iid","unsupported_version"};
for(int i=0;i<names.Length;i++){IntPtr mem=Marshal.AllocHGlobal(4);Marshal.WriteInt32(mem,0x12345678);Guid iid=i==4?Guid.Empty:id;uint version=i==5?0x700u:0x800u;IntPtr h=i==1?new IntPtr(0x400000):module;int hr=DirectInput8Create(h,version,ref iid,i==2?IntPtr.Zero:mem,i==3?outer:IntPtr.Zero);uint value=unchecked((uint)Marshal.ReadInt32(mem));string output=i==2?"not_supplied":value==0x12345678?"unchanged":value==0?"null":"issued";rows.Add("{\"case\":\""+names[i]+"\",\"hresult\":\""+unchecked((uint)hr).ToString("X8")+"\",\"output\":\""+output+"\"}");if(hr>=0&&value!=0&&value!=0x12345678)Drop(new IntPtr(unchecked((int)value)));Marshal.FreeHGlobal(mem);}
FreeLibrary(module);Marshal.Release(outer);return "{\"pointer_bytes\":4,\"module_base\":\""+unchecked((uint)module.ToInt32()).ToString("X8")+"\",\"rows\":["+string.Join(",",rows)+"]}";
}}
"@
[DIProbe]::Capture()
