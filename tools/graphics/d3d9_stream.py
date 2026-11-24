"""Direct3D 9 device call streams: the Windows reference log and the port's recording.

The Windows log is written by tools/windows/d3d9_logger.c. The port's stream is read from
a replay recording (runtime/guest/record_fixture.h): every IDirect3DDevice9 method the game
calls crosses into host code through a token 0xFD180000 + 4 * slot, and the crossing record
holds the eight stack words at the call (return address, the device, then the arguments).
"""
import struct
from pathlib import Path

SLOTS = 119
ARGUMENT_COUNT = (
    2, 0, 0, 0, 0, 0, 1, 1, 2, 1, 3, 3, 1, 2, 2, 0, 1, 4, 4, 2,
    1, 3, 2, 8, 9, 7, 6, 6, 8, 8, 4, 2, 2, 2, 5, 3, 6, 2, 2, 1,
    1, 0, 0, 6, 2, 2, 2, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2,
    0, 1, 1, 1, 2, 2, 3, 3, 3, 3, 1, 2, 2, 1, 1, 1, 1, 1, 0, 1,
    0, 3, 6, 4, 8, 6, 2, 1, 1, 1, 1, 2, 1, 1, 3, 3, 3, 3, 3, 3,
    4, 4, 2, 2, 1, 1, 2, 1, 1, 3, 3, 3, 3, 3, 3, 3, 3, 1, 2,
)
assert len(ARGUMENT_COUNT) == SLOTS
NAMES = (
    "QueryInterface AddRef Release TestCooperativeLevel GetAvailableTextureMem EvictManagedResources GetDirect3D "
    "GetDeviceCaps GetDisplayMode GetCreationParameters SetCursorProperties SetCursorPosition ShowCursor "
    "CreateAdditionalSwapChain GetSwapChain GetNumberOfSwapChains Reset Present GetBackBuffer GetRasterStatus "
    "SetDialogBoxMode SetGammaRamp GetGammaRamp CreateTexture CreateVolumeTexture CreateCubeTexture "
    "CreateVertexBuffer CreateIndexBuffer CreateRenderTarget CreateDepthStencilSurface UpdateSurface UpdateTexture "
    "GetRenderTargetData GetFrontBufferData StretchRect ColorFill CreateOffscreenPlainSurface SetRenderTarget "
    "GetRenderTarget SetDepthStencilSurface GetDepthStencilSurface BeginScene EndScene Clear SetTransform "
    "GetTransform MultiplyTransform SetViewport GetViewport SetMaterial GetMaterial SetLight GetLight LightEnable "
    "GetLightEnable SetClipPlane GetClipPlane SetRenderState GetRenderState CreateStateBlock BeginStateBlock "
    "EndStateBlock SetClipStatus GetClipStatus GetTexture SetTexture GetTextureStageState SetTextureStageState "
    "GetSamplerState SetSamplerState ValidateDevice SetPaletteEntries GetPaletteEntries SetCurrentTexturePalette "
    "GetCurrentTexturePalette SetScissorRect GetScissorRect SetSoftwareVertexProcessing "
    "GetSoftwareVertexProcessing SetNPatchMode GetNPatchMode DrawPrimitive DrawIndexedPrimitive DrawPrimitiveUP "
    "DrawIndexedPrimitiveUP ProcessVertices CreateVertexDeclaration SetVertexDeclaration GetVertexDeclaration "
    "SetFVF GetFVF CreateVertexShader SetVertexShader GetVertexShader SetVertexShaderConstantF "
    "GetVertexShaderConstantF SetVertexShaderConstantI GetVertexShaderConstantI SetVertexShaderConstantB "
    "GetVertexShaderConstantB SetStreamSource GetStreamSource SetStreamSourceFreq GetStreamSourceFreq SetIndices "
    "GetIndices CreatePixelShader SetPixelShader GetPixelShader SetPixelShaderConstantF GetPixelShaderConstantF "
    "SetPixelShaderConstantI GetPixelShaderConstantI SetPixelShaderConstantB GetPixelShaderConstantB "
    "DrawRectPatch DrawTriPatch DeletePatch CreateQuery").split()
assert len(NAMES) == SLOTS
D3D_NAMES = ("QueryInterface AddRef Release RegisterSoftwareDevice GetAdapterCount GetAdapterIdentifier "
             "GetAdapterModeCount EnumAdapterModes GetAdapterDisplayMode CheckDeviceType CheckDeviceFormat "
             "CheckDeviceMultiSampleType CheckDepthStencilMatch CheckDeviceFormatConversion GetDeviceCaps "
             "GetAdapterMonitor CreateDevice").split()
BLOB_SLOTS = {43, 44, 47, 75, 94, 96, 109, 111, 98, 113, 86, 91, 106, 83, 84}
BINK_NAMES = {1: "BinkOpen", 2: "BinkClose", 3: "BinkDoFrame", 4: "BinkNextFrame", 5: "BinkWait", 6: "BinkCopyToBuffer",
              7: "BinkSetSoundTrack", 8: "BinkGetTrackID", 9: "BinkSetVolume", 10: "BinkSetSoundSystem",
              11: "BinkOpenDirectSound"}
DEVICE_TOKEN = 0xFD180000


class Reader:
    def __init__(self, data):
        self.data, self.at = data, 0

    def words(self, n):
        values = struct.unpack_from("<%dI" % n, self.data, self.at)
        self.at += 4 * n
        return values

    def u64(self):
        value = struct.unpack_from("<Q", self.data, self.at)[0]
        self.at += 8
        return value

    def blob(self):
        (size,) = self.words(1)
        value = self.data[self.at:self.at + size]
        self.at += size
        return value


def read_windows_log(path):
    """Parse calls.bin. Returns calls (device method calls in order, each with the number of
    presents and Bink copies before it), Bink events, captures and device creation."""
    data = Path(path).read_bytes()
    r = Reader(data)
    magic, version = r.words(2)
    if magic != 0x39443350 or version != 2:
        raise ValueError("not a d3d9 logger stream (version 2)")
    (profile,) = r.words(1)
    calls, bink, captures, presents_done, d3d_calls, keys = [], [], [], [], [], []
    create_device = dict()
    ended = None
    presents = copies = 0
    while r.at < len(data):
        if len(data) - r.at < 4:
            break
        (head,) = r.words(1)
        kind, n = head & 0xFFFF, (head >> 16) & 0xFF
        if kind < SLOTS:
            ret, this = r.words(2)
            arguments = r.words(n)
            blob = r.blob() if kind in BLOB_SLOTS else None
            calls.append(dict(slot=kind, ret=ret, this=this, args=arguments, blob=blob, present=presents, copy=copies))
        elif kind & 0xF000 == 0x4000:
            ret, this = r.words(2)
            d3d_calls.append(dict(slot=kind & 0xFFF, name=D3D_NAMES[kind & 0xFFF], ret=ret, this=this, args=r.words(n),
                                  present=presents))
        elif kind & 0xF000 == 0x1000:
            what = kind & 0xFFF
            time = r.u64()
            values = r.words(n)
            event = dict(name=BINK_NAMES.get(what, what), time=time, values=values, call=len(calls), present=presents)
            if what == 1:
                event["file"] = r.blob().decode("latin-1")
            if what == 6:
                (event["hash"],) = r.words(1)
                copies += 1
            bink.append(event)
        elif kind == 0x2000:
            index, frame_num, width, height, fmt = r.words(5)
            captures.append(dict(present=index, bink_frame_num=frame_num, width=width, height=height, format=fmt,
                                 copies=copies))
        elif kind == 0x3100:
            sdk, d3d = r.words(2)
            create_device["direct3d_create9"] = dict(sdk=sdk, object=d3d)
        elif kind == 0x3000:
            values = r.words(4 + 14)
            create_device["request"] = dict(adapter=values[0], type=values[1], behaviour=values[3],
                                            parameters=list(values[4:]))
        elif kind == 0x3003:
            values = r.words(2 + 14)
            create_device["result"] = dict(hresult=values[0], parameters_after=list(values[2:]))
        elif kind == 0x3001:
            create_device.setdefault("resets", []).append(list(r.words(14)))
        elif kind == 0x3002:
            (index,) = r.words(1)
            presents_done.append(dict(index=index, time=r.u64()))
            presents = index + 1
        elif kind == 0x3004:
            index, scan, down, sent = r.words(4)
            keys.append(dict(present=index, scan=scan, down=bool(down), sent=bool(sent)))
        elif kind == 0x3FFF:
            ended = dict(zip(("presents", "copies"), r.words(2)))
        else:
            raise ValueError("unknown record %#x at byte %d" % (head, r.at - 4))
    return dict(port_adapter_profile=bool(profile), d3d_calls=d3d_calls, calls=calls, bink=bink, captures=captures, presents=presents, copies=copies,
                create_device=create_device, ended=ended, present_times=presents_done, keys=keys)


def read_port_calls(recording_directory, limit=None):
    """Device method calls from a replay recording, in order: slot, return address, the device
    and up to six argument words (the record keeps eight stack words)."""
    from tools.replay.engine import Recording, REC_IN
    recording = Recording(recording_directory)
    calls = []
    try:
        recording.stream.seek(recording.offsets[0])
        while True:
            record = recording.next()
            if record is None:
                break
            if record["kind"] != REC_IN:
                continue
            address = record["address"]
            if DEVICE_TOKEN <= address < DEVICE_TOKEN + 4 * SLOTS and address % 4 == 0:
                slot = (address - DEVICE_TOKEN) // 4
                stack = record["stack"]
                n = min(ARGUMENT_COUNT[slot], 6)
                calls.append(dict(slot=slot, ret=stack[0], this=stack[1], args=tuple(stack[2:2 + n]),
                                  index=record["index"]))
                if limit and len(calls) >= limit:
                    break
    finally:
        recording.close()
    return calls
