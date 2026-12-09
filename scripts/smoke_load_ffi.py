"""Load libchat_xdk_ffi and make a few real calls through the C ABI.

Run on an old-glibc distro to prove the prebuilt library loads there:
the dynamic loader resolves every versioned glibc symbol at load time, and
creating a chat and generating keypairs exercises threads, the RNG and the
crypto code.

Usage: python3 scripts/smoke_load_ffi.py <path/to/libchat_xdk_ffi.so>
"""

import ctypes
import json
import os
import platform
import sys


class FfiResult(ctypes.Structure):
    _fields_ = [("data", ctypes.c_void_p), ("error", ctypes.c_void_p)]


def take(lib, res):
    error = ctypes.string_at(res.error).decode() if res.error else None
    data = ctypes.string_at(res.data).decode() if res.data else None
    if res.error:
        lib.chat_xdk_free_string(res.error)
    if res.data:
        lib.chat_xdk_free_string(res.data)
    if error is not None:
        raise RuntimeError(error)
    return data


def main(path):
    print("running on", os.confstr("CS_GNU_LIBC_VERSION"), platform.machine())
    lib = ctypes.CDLL(path)

    lib.chat_xdk_abi_version.restype = ctypes.c_uint32
    lib.chat_xdk_free_string.argtypes = [ctypes.c_void_p]
    lib.chat_xdk_free_string.restype = None
    lib.chat_xdk_new.argtypes = [ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.chat_xdk_new.restype = FfiResult
    lib.chat_xdk_generate_keypairs.argtypes = [ctypes.c_void_p]
    lib.chat_xdk_generate_keypairs.restype = FfiResult
    lib.chat_xdk_get_public_keys.argtypes = [ctypes.c_void_p]
    lib.chat_xdk_get_public_keys.restype = FfiResult
    lib.chat_xdk_free.argtypes = [ctypes.c_void_p]
    lib.chat_xdk_free.restype = None

    print("abi version:", lib.chat_xdk_abi_version())

    handle = ctypes.c_void_p()
    take(lib, lib.chat_xdk_new(None, ctypes.byref(handle)))
    if not handle.value:
        raise RuntimeError("chat_xdk_new returned a NULL handle")
    try:
        take(lib, lib.chat_xdk_generate_keypairs(handle))
        public_keys = json.loads(take(lib, lib.chat_xdk_get_public_keys(handle)))
        if not public_keys:
            raise RuntimeError("chat_xdk_get_public_keys returned no keys")
        print("public key fields:", sorted(public_keys))
    finally:
        lib.chat_xdk_free(handle)
    print("OK: loaded", path)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: smoke_load_ffi.py <libchat_xdk_ffi.so>")
    main(sys.argv[1])
