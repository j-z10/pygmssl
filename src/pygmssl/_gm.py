from ctypes import cdll, c_char_p
from ctypes.util import find_library

libgm = find_library('gmssl')
if not libgm:  # pragma: no cover
    raise ImportError("GmSSL library not found. Install GmSSL v3.1.1 and check the shared library path: "
                      "https://github.com/guanzhi/GmSSL")

_gm = cdll.LoadLibrary(libgm)
_gm.gmssl_version_str.restype = c_char_p
