class GmSSLException(Exception):
    pass


class InvalidTag(GmSSLException):
    """Authenticated decryption failed. No plaintext is returned."""
