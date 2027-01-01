from . import _native
from .sm2 import SM2, CiphertextFormat, convert_ciphertext
from .envelope import seal, unseal, encrypt_file, decrypt_file
from .sm3 import SM3
from .sm4 import SM4, SM4GCM, SM4CCM


def get_gmssl_version_str() -> str:
    return _native.VERSION_STR


def get_gmssl_version_num() -> int:
    return _native.VERSION_NUM


VERSION = __version__ = '0.4.0'
__all__ = ["SM2", "SM3", "SM4", "SM4GCM", "SM4CCM", "get_gmssl_version_str", "get_gmssl_version_num",
           "CiphertextFormat", "convert_ciphertext", "seal", "unseal", "encrypt_file", "decrypt_file",
           "VERSION", "__version__"]
