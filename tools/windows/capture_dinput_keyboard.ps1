$ownedImage="\\wsl.localhost\Ubuntu\home\ligux\Documents\psychonauts-nx\game\Psychonauts.exe"
if ((Get-FileHash -Algorithm SHA256 -LiteralPath $ownedImage).Hash -ne "CEC69DA17E9A5A385F88B8667F9370BF25198A12604A4C251459F68CA077A7E3") { throw "Owned executable hash mismatch" }
# Maps the owned PE as data/code image without running its entry point. No game code executes.
Add-Type @"
using System;using System.Runtime.InteropServices;
public static class DIKeyboardProbe {
[DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr LoadLibraryEx(string file,IntPtr reserved,uint flags);
[DllImport("kernel32.dll")]static extern bool FreeLibrary(IntPtr module);
[DllImport("dinput8.dll",CallingConvention=CallingConvention.StdCall)]static extern int DirectInput8Create(IntPtr h,uint version,ref Guid iid,out IntPtr output,IntPtr outer);
[DllImport("user32.dll",CharSet=CharSet.Unicode)]static extern IntPtr CreateWindowEx(uint ex,string cls,string name,uint style,int x,int y,int w,int h,IntPtr parent,IntPtr menu,IntPtr instance,IntPtr param);
[DllImport("user32.dll")]static extern bool DestroyWindow(IntPtr w);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate int EnumCallback(IntPtr instance,IntPtr context);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate int Enumerate(IntPtr self,uint kind,IntPtr callback,IntPtr context,uint flags);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate uint Ref(IntPtr self);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate int QI(IntPtr self,ref Guid iid,out IntPtr output);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate int CreateDevice(IntPtr self,IntPtr guid,out IntPtr output,IntPtr outer);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate int Format(IntPtr self,IntPtr format);
[UnmanagedFunctionPointer(CallingConvention.StdCall)]delegate int Coop(IntPtr self,IntPtr window,uint flags);
static Delegate Method(IntPtr o,int slot,Type t){return Marshal.GetDelegateForFunctionPointer(Marshal.ReadIntPtr(Marshal.ReadIntPtr(o),slot*4),t);}
static uint Drop(IntPtr o){return ((Ref)Method(o,2,typeof(Ref)))(o);}
static IntPtr FormatCopy(IntPtr module,int rva,out IntPtr objects){
IntPtr original=IntPtr.Add(module,rva);int count=Marshal.ReadInt32(original,16);
if(Marshal.ReadInt32(original)!=24||Marshal.ReadInt32(original,4)!=16||count<1||count>256)throw new Exception("unexpected 32-bit format header");
uint raw=unchecked((uint)Marshal.ReadInt32(original,20));uint mapped=unchecked((uint)module.ToInt32());
IntPtr source=raw>=0x400000&&raw<0xC00000?IntPtr.Add(module,unchecked((int)raw)-0x400000):new IntPtr(unchecked((int)raw));
uint address=unchecked((uint)source.ToInt32());if(address<mapped||address+16u*count>mapped+0x800000)throw new Exception("format object bounds");
byte[] data=new byte[16*count];Marshal.Copy(source,data,0,data.Length);objects=Marshal.AllocHGlobal(data.Length);Marshal.Copy(data,0,objects,data.Length);
for(int n=0;n<count;n++){uint guid=unchecked((uint)Marshal.ReadInt32(objects,n*16));if(guid==0)continue;IntPtr gp=guid>=0x400000&&guid<0xC00000?IntPtr.Add(module,unchecked((int)guid)-0x400000):new IntPtr(unchecked((int)guid));uint g=unchecked((uint)gp.ToInt32());if(g<mapped||g+16>mapped+0x800000)throw new Exception("object GUID bounds");Marshal.WriteIntPtr(objects,n*16,gp);}
IntPtr copy=Marshal.AllocHGlobal(24);for(int n=0;n<5;n++)Marshal.WriteInt32(copy,n*4,Marshal.ReadInt32(original,n*4));Marshal.WriteIntPtr(copy,20,objects);return copy;
}
public static string Capture(){
if(IntPtr.Size!=4)throw new Exception("x86 required");
IntPtr module=LoadLibraryEx(@"\\wsl.localhost\Ubuntu\home\ligux\Documents\psychonauts-nx\game\Psychonauts.exe",IntPtr.Zero,1);if(module==IntPtr.Zero)throw new Exception("image map failed");
Guid iid=new Guid("bf798030-483a-4da2-aa99-5d64ed369700");IntPtr di;int factory=DirectInput8Create(module,0x800,ref iid,out di,IntPtr.Zero);if(factory!=0||di==IntPtr.Zero)throw new Exception("factory failed");
int enumerated=0;EnumCallback callback=(instance,context)=>{enumerated++;return 1;};int enumhr=((Enumerate)Method(di,4,typeof(Enumerate)))(di,4,Marshal.GetFunctionPointerForDelegate(callback),IntPtr.Zero,1);GC.KeepAlive(callback);
uint add=((Ref)Method(di,1,typeof(Ref)))(di);IntPtr qi;int q=((QI)Method(di,0,typeof(QI)))(di,ref iid,out qi);bool identity=qi==di;uint qr=Drop(qi);uint releaseExtra=Drop(di);
Guid unknown=new Guid("00000000-0000-0000-c000-000000000046");IntPtr uk;int ukhr=((QI)Method(di,0,typeof(QI)))(di,ref unknown,out uk);bool ukidentity=uk==di;IntPtr uk2,back;int uk2hr=((QI)Method(uk,0,typeof(QI)))(uk,ref unknown,out uk2);int backhr=((QI)Method(uk,0,typeof(QI)))(uk,ref iid,out back);bool canonical=uk2hr==0&&uk2==uk,backIdentity=backhr==0&&back==di;Drop(back);Drop(uk2);Drop(uk);
Guid unsupported=Guid.Empty;IntPtr bad;int badhr=((QI)Method(di,0,typeof(QI)))(di,ref unsupported,out bad);
IntPtr agg;int agghr=DirectInput8Create(module,0x800,ref iid,out agg,di);uint afterAgg=((Ref)Method(di,1,typeof(Ref)))(di);Drop(di);
IntPtr dev;int create=((CreateDevice)Method(di,3,typeof(CreateDevice)))(di,IntPtr.Add(module,0x320014),out dev,IntPtr.Zero);
IntPtr objectCopy;IntPtr fmt=FormatCopy(module,0x37875c,out objectCopy);uint objs=unchecked((uint)Marshal.ReadInt32(fmt,20));int set=unchecked((int)0xffffffff),coop=set;
IntPtr win=IntPtr.Zero;if(create==0&&dev!=IntPtr.Zero){Guid deviid=new Guid("54d41080-dc15-4833-a41b-748f73a38179");IntPtr devqi;int devqihr=((QI)Method(dev,0,typeof(QI)))(dev,ref deviid,out devqi);if(devqihr!=0||devqi!=dev)throw new Exception("device IID identity mismatch");Drop(devqi);set=((Format)Method(dev,11,typeof(Format)))(dev,fmt);win=CreateWindowEx(0,"STATIC","DirectInput reference",0,0,0,64,64,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero);if(win!=IntPtr.Zero)coop=((Coop)Method(dev,13,typeof(Coop)))(dev,win,6);Drop(dev);}Drop(di);if(win!=IntPtr.Zero)DestroyWindow(win);
string result="{\"pointer_bytes\":4,\"module_base\":\""+unchecked((uint)module.ToInt32()).ToString("X8")+"\",\"factory\":"+factory+",\"enum_hr\":"+enumhr+",\"enumerated_attached_controllers\":"+enumerated+",\"addref\":"+add+",\"query\":"+q+",\"identity\":"+identity.ToString().ToLower()+",\"query_release\":"+qr+",\"extra_release\":"+releaseExtra+",\"iunknown_query\":"+ukhr+",\"iunknown_identity\":"+ukidentity.ToString().ToLower()+",\"canonical_iunknown\":"+canonical.ToString().ToLower()+",\"query_back_identity\":"+backIdentity.ToString().ToLower()+",\"unsupported_query\":\""+unchecked((uint)badhr).ToString("X8")+"\",\"unsupported_query_null\":"+(bad==IntPtr.Zero).ToString().ToLower()+",\"aggregation_hr\":"+agghr+",\"aggregation_null\":"+(agg==IntPtr.Zero).ToString().ToLower()+",\"after_aggregation_addref\":"+afterAgg+",\"create_device\":\""+unchecked((uint)create).ToString("X8")+"\",\"dataformat\":\""+unchecked((uint)set).ToString("X8")+"\",\"cooperative\":\""+unchecked((uint)coop).ToString("X8")+"\",\"format_words\":["+Marshal.ReadInt32(fmt)+","+Marshal.ReadInt32(fmt,4)+","+Marshal.ReadInt32(fmt,8)+","+Marshal.ReadInt32(fmt,12)+","+Marshal.ReadInt32(fmt,16)+"],\"object_array_in_mapped_image\":"+(objs>=unchecked((uint)module.ToInt32())&&objs<unchecked((uint)module.ToInt32())+0x800000).ToString().ToLower()+"}";Marshal.FreeHGlobal(objectCopy);Marshal.FreeHGlobal(fmt);FreeLibrary(module);return result;
}}
"@
[DIKeyboardProbe]::Capture()
