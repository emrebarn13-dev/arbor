import asyncio
import os
import sys

_spawn_lock=asyncio.Lock()

async def spawn(*args,**kwargs):
    # Frozen applications change DLL lookup paths. External scanners and private
    # Python runtimes must load their own libraries, not Arbor's bundled DLLs.
    async with _spawn_lock:
        frozen_windows=os.name=='nt' and getattr(sys,'frozen',False)
        if frozen_windows:
            import ctypes
            ctypes.windll.kernel32.SetDllDirectoryW.argtypes=[ctypes.c_wchar_p]
            ctypes.windll.kernel32.SetDllDirectoryW.restype=ctypes.c_bool
            ctypes.windll.kernel32.SetDllDirectoryW(None)
        try:return await asyncio.create_subprocess_exec(*args,**kwargs)
        finally:
            if frozen_windows:ctypes.windll.kernel32.SetDllDirectoryW(str(sys._MEIPASS))
