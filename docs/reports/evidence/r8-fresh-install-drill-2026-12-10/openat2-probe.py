import ctypes, os, struct
libc = ctypes.CDLL(None, use_errno=True)
how = struct.pack('QQQ', os.O_RDONLY | os.O_DIRECTORY, 0, 0)
fd = libc.syscall(437, -100, b'/', how, len(how))
print('openat2 ->', 'ok' if fd >= 0 else os.strerror(ctypes.get_errno()))
