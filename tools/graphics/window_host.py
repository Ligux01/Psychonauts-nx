"""Actual local SH2 SDL window provider; Unix IPC only for Linux CPU validation.

ARM64 Linux SDL is not installed. This narrow test transport keeps SDL on the
native host and all translated guest callbacks on their original guest thread.
Horizon links the generated same-source SDL backend directly, without IPC.
"""
import ctypes,hashlib,json,os,socket,struct,subprocess,threading,sys,tempfile
from multiprocessing import Pipe
from multiprocessing.connection import Connection
from pathlib import Path
from tools.validation import validate_recomp as V
ROOT=V.ROOT
def receive_packet(connection,stop):
    packet=bytearray()
    while len(packet)<256 and not stop.is_set():
        try:chunk=connection.recv(256-len(packet))
        except TimeoutError:
            if packet:raise # A partial packet must complete within the timeout.
            continue # No packet: the guest may still be computing.
        if not chunk:break
        packet+=chunk
    return packet
def source():
    path=ROOT/"references/sh2-nx/src/win32/user32.c";original=path.read_text()
    body=original[original.index("    if (!rt_window) {"):original.index("    return HWND_MAIN;")]
    replacements={
        "SDL_INIT_VIDEO | SDL_INIT_AUDIO | SDL_INIT_GAMECONTROLLER | SDL_INIT_TIMER":"SDL_INIT_VIDEO | SDL_INIT_TIMER",
        '"Silent Hill 2", SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, 1280, 720':'title, SDL_WINDOWPOS_CENTERED, SDL_WINDOWPOS_CENTERED, width, height',
        '(getenv("SH2_KEYS") && !getenv("SH2_SHOW") ? SDL_WINDOW_HIDDEN : 0)':'(getenv("PSYCHONAUTS_WINDOW_HIDDEN") ? SDL_WINDOW_HIDDEN : 0)',
        'rt_fatal("SDL_Init: %s", SDL_GetError());':"return 0;",
        'rt_fatal("SDL_CreateWindow: %s", SDL_GetError());':"return 0;",
    }
    for old,new in replacements.items():
        if body.count(old)!=1:raise ValueError("SH2 SDL source changed: "+old)
        body=body.replace(old,new)
    return """#include <SDL2/SDL.h>
#include <stdint.h>
#include <stdlib.h>
#ifdef __SWITCH__
#include <EGL/egl.h>
#endif
SDL_Window *rt_window;
uint32_t sh2_window_create(const char *title,uint32_t width,uint32_t height) {
    if(rt_window)return 0;
"""+body+"""
    return SDL_GetWindowID(rt_window);
}
uint32_t sh2_window_alive(uint32_t id) {
    return rt_window && id && SDL_GetWindowID(rt_window)==id ? id:0;
}
uint32_t sh2_window_destroy(uint32_t id) {
    if(!sh2_window_alive(id))return 0;
    SDL_DestroyWindow(rt_window);rt_window=NULL;
#ifdef __SWITCH__
    if(!eglReleaseThread()) { SDL_Quit();return 0; }
#endif
    SDL_Quit();return 1;
}
int32_t sh2_window_input_focus(uint32_t id) {
    if(!sh2_window_alive(id))return -1;
    return (SDL_GetWindowFlags(rt_window)&SDL_WINDOW_INPUT_FOCUS)!=0;
}
int32_t sh2_input_count(void) {
    if(SDL_InitSubSystem(SDL_INIT_GAMECONTROLLER)!=0)return -1;
    SDL_JoystickUpdate();return SDL_NumJoysticks();
}
const char *sh2_window_error(void) {return SDL_GetError();}
"""
def prepare(destination):
    destination=Path(destination);destination.mkdir(parents=True,exist_ok=True)
    code=source();(destination/"sh2_window_backend.c").write_text(code)
    return dict(source="references/sh2-nx/src/win32/user32.c",
        source_sha256=V.digest(ROOT/"references/sh2-nx/src/win32/user32.c"),
        generated_sha256=hashlib.sha256(code.encode()).hexdigest())
def library():
    build=ROOT/"build/fixtures/phase21/window-host";meta=prepare(build)
    key=meta["generated_sha256"];path=build/("libsh2window-"+key[:16]+".so")
    if not path.exists():
        flags=subprocess.check_output(["sdl2-config","--cflags","--libs"],text=True).split()
        r=subprocess.run(["cc","-shared","-fPIC","-O2",str(build/"sh2_window_backend.c"),"-o",str(path),*flags],capture_output=True,text=True)
        (build/"compile.log").write_text(r.stdout+r.stderr)
        if r.returncode:raise RuntimeError("Installed native SDL backend compile failed; see build/fixtures/phase21/window-host/compile.log")
        (build/"key").write_text(key)
    return path
class _WindowServer:
    """One actual SDL object per connection; opaque guest handles stay in guest runtime."""
    def __enter__(self):
        self.lib=ctypes.CDLL(str(library()))
        self.lib.sh2_window_create.argtypes=[ctypes.c_char_p,ctypes.c_uint32,ctypes.c_uint32]
        for name in ("sh2_window_create","sh2_window_alive","sh2_window_destroy"):getattr(self.lib,name).restype=ctypes.c_uint32
        self.lib.sh2_window_input_focus.argtypes=[ctypes.c_uint32]
        self.lib.sh2_window_input_focus.restype=ctypes.c_int32
        self.lib.sh2_input_count.restype=ctypes.c_int32
        self.lib.sh2_window_error.restype=ctypes.c_char_p
        self.path=ROOT/("build/fixtures/phase21/window-"+str(os.getpid())+".sock")
        self.server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        if self.path.exists():raise RuntimeError("Window socket already exists")
        self.server.bind(str(self.path));self.server.listen(4);self.server.settimeout(.2)
        self.stop=threading.Event();self.events=[];self.error=None;self.active_connection=None
        self.old_hidden=os.environ.get("PSYCHONAUTS_WINDOW_HIDDEN");self.old=os.environ.get("PSYCHONAUTS_WINDOW_SOCKET")
        os.environ.setdefault("PSYCHONAUTS_WINDOW_HIDDEN","1");os.environ["PSYCHONAUTS_WINDOW_SOCKET"]=str(self.path)
        self.thread=threading.Thread(target=self.serve,daemon=True);self.thread.start()
        return self
    def serve(self):
        try:
            while not self.stop.is_set():
                try:c,_=self.server.accept()
                except TimeoutError:continue
                with c:
                    self.active_connection=c
                    identifier=0;device=None;c.settimeout(30)
                    try:
                        while not self.stop.is_set():
                            packet=receive_packet(c,self.stop)
                            if not packet:break
                            if len(packet)!=256:raise ValueError("Incomplete window request")
                            op,w,h=struct.unpack_from("<3I",packet)
                            response_id=identifier
                            if op==6 and identifier and device is None and(w,h)==(640,480):
                                from tools.graphics.d3d9_host import DeviceContext
                                device=DeviceContext(identifier);ok=True;self.events.append(dict(op='device_create',success=True,events=list(device.events),owner_thread=device.owner))
                            elif op==30 and device is not None:
                                length=struct.unpack_from('<I',packet,12)[0]
                                if not 0<length<=65536:raise ValueError('Invalid shader upload size')
                                data=bytearray()
                                while len(data)<length:
                                    chunk=c.recv(length-len(data))
                                    if not chunk:raise ValueError('Incomplete shader upload')
                                    data.extend(chunk)
                                backend=device.shader_backend();backend.stage_limit=4096
                                try:response_id=backend.create(bytes(data));ok=True
                                except ValueError as why:response_id=0;ok=False;self.events.append(dict(op='shader_refused',why=str(why)[:300]))
                                self.events.append(dict(op='shader_create',bytes=length,sha256=hashlib.sha256(data).hexdigest(),handle=response_id,success=ok))
                            elif op==31 and device is not None:
                                try:device.shader_backend().release(w);ok=True
                                except ValueError:ok=False
                            elif op in(18,20,22) and device is not None:
                                length=struct.unpack_from('<I',packet,12)[0]
                                if not 0<length<=(262144 if op==20 else 393216 if op==22 else 1048576):raise ValueError('Invalid binary upload size')
                                data=bytearray()
                                while len(data)<length:
                                    chunk=c.recv(length-len(data))
                                    if not chunk:raise ValueError('Incomplete binary upload')
                                    data.extend(chunk)
                                response_id=(device.cube_upload if op==20 else device.buffer_upload if op==22 else device.texture_upload)(w,h,bytes(data));ok=True
                                self.events.append(dict(op='cube_upload'if op==20 else'buffer_upload'if op==22 else'texture_upload',handle=w,level=h,bytes=length,sha256=hashlib.sha256(data).hexdigest(),readback_verified=True))
                            elif op in(11,12,13,14,15,16,17,19,21,23,24,25,26,27,28,29) and device is not None:
                                response_id=device.texture_request(op,w,h);ok=True
                                self.events.append(dict(op='texture',operation=op,width_or_handle=w,height=h,result=response_id,events=list(device.events)))
                            elif op in(8,9,10) and device is not None:
                                response_id=device.query_request(op,w);ok=True
                                self.events.append(dict(op='query',operation=op,handle=w,result=response_id))
                            elif op==7 and device is not None:
                                device.close();self.events.append(dict(op='device_release',success=True,events=list(device.events)));device=None;ok=True
                            elif op==4:
                                count=self.lib.sh2_input_count();ok=count>=0;response_id=count+1
                                self.events.append(dict(op="attached_input_count",count=count,success=ok))
                            elif op==5:
                                focus=self.lib.sh2_window_input_focus(identifier);ok=focus>=0;response_id=focus+1
                                self.events.append(dict(op="input_focus",focus=focus,success=ok))
                            elif op==1 and not identifier and 0<w<=16384 and 0<h<=16384:
                                title=bytes(packet[16:]).split(b"\0")[0]
                                identifier=self.lib.sh2_window_create(title,w,h);ok=bool(identifier)
                                self.events.append(dict(op="create",success=ok,width=w,height=h))
                            elif op==2:ok=bool(self.lib.sh2_window_alive(identifier))
                            elif op==3:
                                if device is not None:device.close();device=None
                                ok=bool(self.lib.sh2_window_destroy(identifier));identifier=0
                            else:ok=False
                            if op not in(4,5,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30):response_id=identifier
                            c.sendall(struct.pack("<4I",0 if ok else 1,response_id,w,h))
                            if not ok:
                                self.error=(self.lib.sh2_window_error()or b"Window ownership failure").decode(errors="replace")
                    finally:
                        if device is not None:
                            device.close();self.events.append(dict(op='device_diagnostic_cleanup',events=list(device.events)));device=None
                        if identifier:self.lib.sh2_window_destroy(identifier)
        except Exception as e:self.error=repr(e)
    def __exit__(self,*_):
        self.stop.set()
        if self.active_connection is not None:
            try:self.active_connection.shutdown(socket.SHUT_RDWR)
            except OSError:pass # Already closed after the final request.
        self.thread.join(35)
        if self.thread.is_alive():raise RuntimeError("SDL host thread failed to stop")
        if self.old is None:os.environ.pop("PSYCHONAUTS_WINDOW_SOCKET",None)
        else:os.environ["PSYCHONAUTS_WINDOW_SOCKET"]=self.old
        if self.old_hidden is None:os.environ.pop("PSYCHONAUTS_WINDOW_HIDDEN",None)
        else:os.environ["PSYCHONAUTS_WINDOW_HIDDEN"]=self.old_hidden
        self.server.close();self.path.unlink(missing_ok=True)
        (ROOT/"build/fixtures/phase21/window-host/latest.json").write_text(json.dumps(dict(events=self.events,error=self.error),indent=2)+"\n")
def _run_window_host(pipe):
    # SDL/Mesa getenv calls must never share an environment with patch.dict(clear=True).
    with _WindowServer() as server:
        pipe.send(("ready",str(server.path)))
        while True:
            try:command=pipe.recv()
            except EOFError:break
            if command=="snapshot":pipe.send(("snapshot",list(server.events),server.error))
            elif command=="stop":break
            else:raise ValueError("Unknown SDL control operation")
    pipe.send(("stopped",list(server.events),server.error));pipe.close()

class WindowHost:
    """Existing real SDL backend in a child with a stable private environment.

    Guest IPC and native/QEMU validation are unchanged. In-process environment
    patching cannot race native getenv in SDL, Mesa or their helper threads.
    """
    def __enter__(self):
        library() # Reuse/prepare the existing backend; never dlopen SDL in this process.
        self.old=os.environ.get("PSYCHONAUTS_WINDOW_SOCKET");self.old_hidden=os.environ.get("PSYCHONAUTS_WINDOW_HIDDEN")
        self.control,child=Pipe();self._events=[];self.error=None
        log=tempfile.NamedTemporaryFile(prefix="process-",suffix=".log",dir=ROOT/"build/fixtures/phase21/window-host",delete=False);self.log=Path(log.name)
        try:
            self.process=subprocess.Popen([sys.executable,"-X","faulthandler","-m","tools.graphics.window_host","--server",str(child.fileno())],pass_fds=(child.fileno(),),stdout=log,stderr=subprocess.STDOUT,env=dict(os.environ))
        finally:child.close();log.close()
        answer=self._receive()
        if answer[0]!="ready":raise RuntimeError("SDL host did not become ready: "+str(self.log))
        self.path=Path(answer[1]);os.environ["PSYCHONAUTS_WINDOW_SOCKET"]=str(self.path);os.environ.setdefault("PSYCHONAUTS_WINDOW_HIDDEN","1")
        return self
    def _receive(self):
        if not self.control.poll(40):raise RuntimeError("SDL host response timeout; "+str(self.log))
        try:return self.control.recv()
        except EOFError as error:
            code=self.process.wait(timeout=5)
            raise RuntimeError("SDL host exited "+str(code)+"; "+str(self.log))from error
    @property
    def events(self):
        if self.process.poll() is None:
            self.control.send("snapshot");answer=self._receive()
            if answer[0]!="snapshot":raise RuntimeError("Invalid SDL snapshot")
            self._events,self.error=answer[1:]
        return self._events
    def __exit__(self,*_):
        try:
            if self.process.poll() is not None:raise RuntimeError("SDL host exited "+str(self.process.returncode)+"; "+str(self.log))
            self.control.send("stop");answer=self._receive()
            if answer[0]!="stopped":raise RuntimeError("SDL host did not stop cleanly")
            self._events,self.error=answer[1:]
            code=self.process.wait(timeout=5)
            if code:raise RuntimeError("SDL host exited "+str(code)+"; "+str(self.log))
        finally:
            self.control.close()
            if self.old is None:os.environ.pop("PSYCHONAUTS_WINDOW_SOCKET",None)
            else:os.environ["PSYCHONAUTS_WINDOW_SOCKET"]=self.old
            if self.old_hidden is None:os.environ.pop("PSYCHONAUTS_WINDOW_HIDDEN",None)
            else:os.environ["PSYCHONAUTS_WINDOW_HIDDEN"]=self.old_hidden

class Client:
    def __init__(self):
        path=os.environ.get("PSYCHONAUTS_WINDOW_SOCKET")
        if not path:raise ValueError("actual_SDL_window_provider_missing")
        self.socket=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);self.socket.settimeout(10)
        try:self.socket.connect(path)
        except BaseException:
            self.socket.close();raise
        self.identifier=0
    def request(self,op,width=0,height=0,title=b""):
        if len(title)>239:raise ValueError("window_title_capacity")
        self.socket.sendall(struct.pack("<4I",op,width,height,0)+title+bytes(240-len(title)))
        result=bytearray()
        while len(result)<16:
            p=self.socket.recv(16-len(result))
            if not p:raise ValueError("actual_SDL_window_provider_closed")
            result+=p
        rc,identifier,w,h=struct.unpack("<4I",result)
        if rc:raise ValueError("actual_SDL_window_failed")
        self.identifier=identifier;return identifier
    def upload(self,handle,level,data):return self._upload(18,handle,level,data)
    def upload_cube(self,handle,face,data):return self._upload(20,handle,face,data)
    def upload_buffer(self,handle,offset,data):return self._upload(22,handle,offset,data)
    def create_shader(self,data):
        if not isinstance(data,bytes)or not 0<len(data)<=65536:raise ValueError('Invalid bounded shader packet')
        self.socket.sendall(struct.pack('<4I',30,0,0,len(data))+bytes(240)+data)
        reply=bytearray()
        while len(reply)<16:
            chunk=self.socket.recv(16-len(reply))
            if not chunk:raise ValueError('Incomplete shader reply')
            reply.extend(chunk)
        rc,result,_,_=struct.unpack('<4I',reply)
        if rc or not result:raise ValueError('Host refused shader')
        return result
    def release_shader(self,handle):return self.request(31,handle,0)
    def _upload(self,op,handle,level,data):
        if op not in(18,20,22)or not isinstance(data,bytes)or not 0<len(data)<=(262144 if op==20 else 393216 if op==22 else 1048576):raise ValueError('Invalid bounded texture packet')
        self.socket.sendall(struct.pack('<4I',op,handle,level,len(data))+bytes(240)+data)
        reply=bytearray()
        while len(reply)<16:
            chunk=self.socket.recv(16-len(reply))
            if not chunk:raise ValueError('Incomplete texture upload reply')
            reply.extend(chunk)
        rc,result,_,_=struct.unpack('<4I',reply)
        if rc or result!=1:raise ValueError('Native texture upload failed')
        return result
    def close(self):self.socket.close()

if __name__=="__main__":
    if len(sys.argv)!=3 or sys.argv[1]!="--server":raise SystemExit("Expected private SDL server descriptor")
    _run_window_host(Connection(int(sys.argv[2])))
