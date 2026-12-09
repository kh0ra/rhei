import contextlib
import ctypes
import hashlib

import oqs

LIBOQS_VERSION = oqs.oqs_version()

_native = oqs.native()
_RANDOM_CALLBACK = ctypes.CFUNCTYPE(None, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
_native.OQS_randombytes_custom_algorithm.argtypes = [_RANDOM_CALLBACK]
_native.OQS_randombytes_custom_algorithm.restype = None
_native.OQS_randombytes_switch_algorithm.argtypes = [ctypes.c_char_p]
_native.OQS_randombytes_switch_algorithm.restype = ctypes.c_int


class ShakeStream:
    def __init__(self, seed):
        self._xof = hashlib.shake_256(seed)
        self._offset = 0

    def read(self, length):
        out = self._xof.digest(self._offset + length)[self._offset:]
        self._offset += length
        return out


@contextlib.contextmanager
def deterministic_rng(read):
    def fill(buffer, length):
        ctypes.memmove(buffer, read(length), length)

    callback = _RANDOM_CALLBACK(fill)
    _native.OQS_randombytes_custom_algorithm(callback)
    try:
        yield
    finally:
        if _native.OQS_randombytes_switch_algorithm(b"system") != 0:
            raise RuntimeError("could not switch liboqs back to the system random source")


class OQSComponent:
    real = True

    def __init__(self, name):
        self.name = name

    def keygen(self):
        with oqs.KeyEncapsulation(self.name) as kem:
            public_key = kem.generate_keypair()
            return public_key, kem.export_secret_key()

    def encaps(self, pk):
        with oqs.KeyEncapsulation(self.name) as kem:
            ciphertext, shared_secret = kem.encap_secret(pk)
            return shared_secret, ciphertext

    def decaps(self, sk, c):
        with oqs.KeyEncapsulation(self.name, sk) as kem:
            return kem.decap_secret(c)
