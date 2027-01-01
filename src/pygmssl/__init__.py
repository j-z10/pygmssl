from . import _native
from .sm2 import SM2
from .sm3 import SM3
from .sm4 import SM4


def get_gmssl_version_str() -> str:
    return _native.VERSION_STR


def get_gmssl_version_num() -> int:
    return _native.VERSION_NUM


VERSION = __version__ = '0.2.0'
__all__ = ['SM2', 'SM3', 'SM4', 'get_gmssl_version_str', 'get_gmssl_version_num', 'VERSION', '__version__']
