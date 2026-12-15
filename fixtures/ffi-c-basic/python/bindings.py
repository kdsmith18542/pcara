import ctypes

lib = ctypes.CDLL("./libpcara.so")
lib.pcara_add.argtypes = [ctypes.c_int, ctypes.c_int]
lib.pcara_add.restype = ctypes.c_int


def add(a: int, b: int) -> int:
    return lib.pcara_add(a, b)
