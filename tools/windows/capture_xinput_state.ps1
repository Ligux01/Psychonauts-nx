Add-Type @"
using System;using System.Runtime.InteropServices;
public static class XIProbe{
[DllImport("xinput1_3.dll",EntryPoint="#2",CallingConvention=CallingConvention.StdCall)]static extern uint GetState(uint user,IntPtr state);
public static string Capture(){if(IntPtr.Size!=4)throw new Exception("x86 required");IntPtr p=Marshal.AllocHGlobal(16);for(int i=0;i<16;i++)Marshal.WriteByte(p,i,0xA5);uint r=GetState(0,p);byte[] b=new byte[16];Marshal.Copy(p,b,0,16);Marshal.FreeHGlobal(p);return "{\"pointer_bytes\":4,\"ordinal\":2,\"user\":0,\"result\":"+r+",\"state_hex\":\""+BitConverter.ToString(b).Replace("-","")+"\"}";}}
"@
[XIProbe]::Capture()
