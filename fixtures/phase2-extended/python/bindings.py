import ctypes

lib = ctypes.CDLL("./libcalc.so")
lib.calc_add.argtypes = [ctypes.c_int, ctypes.c_int]
lib.calc_add.restype = ctypes.c_int
