#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <gmssl/sm2.h>
#include <gmssl/mem.h>
#include <string.h>

typedef struct { SM2_KEY value; int private_part; } Key;

static void key_free(PyObject *cap) {
    Key *key = PyCapsule_GetPointer(cap, "pygmssl.key");
    gmssl_secure_clear(key, sizeof(*key));
    PyMem_Free(key);
}

static Key *get_key(PyObject *cap, int private_part) {
    Key *key = PyCapsule_GetPointer(cap, "pygmssl.key");
    if (key && private_part && !key->private_part) {
        PyErr_SetString(PyExc_ValueError, "private key required");
        return NULL;
    }
    return key;
}

static PyObject *key_new(PyObject *self, PyObject *args) {
    const uint8_t *data = NULL;
    Py_ssize_t n = 0;
    if (!PyArg_ParseTuple(args, "|y#", &data, &n)) return NULL;
    Key *key = PyMem_Calloc(1, sizeof(*key));
    if (!key) return PyErr_NoMemory();
    PyObject *cap = PyCapsule_New(key, "pygmssl.key", key_free);
    if (!cap) { PyMem_Free(key); return NULL; }
    int ok = 0;
    if (!data) {
        ok = sm2_key_generate(&key->value);
    } else if (n == 32) {
        sm2_z256_t scalar;
        sm2_z256_from_bytes(scalar, data);
        ok = sm2_key_set_private_key(&key->value, scalar);
        gmssl_secure_clear(scalar, sizeof(scalar));
    } else if (n == 64) {
        ok = sm2_z256_point_from_bytes(&key->value.public_key, data);
    }
    if (ok != 1) {
        Py_DECREF(cap);
        return PyErr_Format(PyExc_ValueError, "invalid SM2 key");
    }
    key->private_part = n != 64;
    return cap;
}

static PyObject *key_bytes(PyObject *self, PyObject *args) {
    PyObject *cap;
    int priv;
    if (!PyArg_ParseTuple(args, "Op", &cap, &priv)) return NULL;
    Key *key = get_key(cap, priv);
    if (!key) return NULL;
    uint8_t out[64];
    if (priv) sm2_z256_to_bytes(key->value.private_key, out);
    else if (sm2_z256_point_to_bytes(&key->value.public_key, out) != 1)
        return PyErr_Format(PyExc_ValueError, "invalid public key");
    PyObject *result = PyBytes_FromStringAndSize((char *)out, priv ? 32 : 64);
    gmssl_secure_clear(out, sizeof(out));
    return result;
}

static PyObject *key_encode(PyObject *self, PyObject *args) {
    PyObject *cap;
    const char *password = NULL;
    Py_ssize_t n = 0;
    int plain = 0;
    if (!PyArg_ParseTuple(args, "O|y#p", &cap, &password, &n, &plain)) return NULL;
    if (password && memchr(password, 0, n))
        return PyErr_Format(PyExc_ValueError, "embedded NUL in password");
    // The plain flag is positional and requires the password slot (empty bytes).
    Key *key = get_key(cap, password != NULL);
    if (!key) return NULL;
    uint8_t der[4096], *p = der;
    size_t len = 0;
    int ok = plain ? sm2_private_key_info_to_der(&key->value, &p, &len)
             : password ? sm2_private_key_info_encrypt_to_der(&key->value, password, &p, &len)
                      : sm2_public_key_info_to_der(&key->value, &p, &len);
    PyObject *result = ok == 1 ? PyBytes_FromStringAndSize((char *)der, len)
                               : PyErr_Format(PyExc_ValueError, "SM2 export failed");
    gmssl_secure_clear(der, sizeof(der));
    return result;
}

static PyObject *key_decode(PyObject *self, PyObject *args) {
    const char *password = NULL;
    const uint8_t *p, *attrs = NULL;
    Py_ssize_t n, passlen = 0;
    int plain = 0;
    if (!PyArg_ParseTuple(args, "y#|y#p", &p, &n, &password, &passlen, &plain)) return NULL;
    if (password && memchr(password, 0, passlen))
        return PyErr_Format(PyExc_ValueError, "embedded NUL in password");
    SM2_KEY key = {0};
    size_t len = n, attrlen = 0;
    int ok = plain ? sm2_private_key_info_from_der(&key, &attrs, &attrlen, &p, &len)
             : password ? sm2_private_key_info_decrypt_from_der(&key, &attrs, &attrlen, password, &p, &len)
                      : sm2_public_key_info_from_der(&key, &p, &len);
    uint8_t out[64];
    PyObject *result = NULL;
    if (ok == 1 && !len) {
        if (password) sm2_z256_to_bytes(key.private_key, out);
        else ok = sm2_z256_point_to_bytes(&key.public_key, out);
        if (ok == 1) result = PyBytes_FromStringAndSize((char *)out, password ? 32 : 64);
    }
    gmssl_secure_clear(out, sizeof(out));
    gmssl_secure_clear(&key, sizeof(key));
    if (!result && !PyErr_Occurred()) PyErr_SetString(PyExc_ValueError, "invalid SM2 key encoding or password");
    return result;
}

static PyObject *compute_z(PyObject *self, PyObject *args) {
    PyObject *cap;
    const char *id;
    Py_ssize_t n;
    if (!PyArg_ParseTuple(args, "Oy#", &cap, &id, &n)) return NULL;
    Key *key = get_key(cap, 0);
    if (!key) return NULL;
    uint8_t out[32];
    if (!n || n > SM2_MAX_ID_LENGTH || sm2_compute_z(out, &key->value.public_key, id, n) != 1)
        return PyErr_Format(PyExc_ValueError, "invalid SM2 ID");
    return PyBytes_FromStringAndSize((char *)out, sizeof(out));
}

// GmSSL uses DER signatures. The historical asn1=True API uses fixed-width r || s.
static PyObject *signature_to_raw(PyObject *self, PyObject *args) {
    const uint8_t *p;
    Py_ssize_t n;
    if (!PyArg_ParseTuple(args, "y#", &p, &n)) return NULL;
    size_t remaining = n;
    SM2_SIGNATURE sig;
    if (n > SM2_MAX_SIGNATURE_SIZE ||
        sm2_signature_from_der(&sig, &p, &remaining) != 1 || remaining)
        return PyErr_Format(PyExc_ValueError, "invalid SM2 DER signature");
    uint8_t raw[64];
    memcpy(raw, sig.r, 32);
    memcpy(raw + 32, sig.s, 32);
    return PyBytes_FromStringAndSize((char *)raw, sizeof(raw));
}

static PyObject *signature_to_der(PyObject *self, PyObject *args) {
    const uint8_t *raw;
    Py_ssize_t n;
    if (!PyArg_ParseTuple(args, "y#", &raw, &n)) return NULL;
    if (n != 64) return PyErr_Format(PyExc_ValueError, "expected a 64-byte SM2 signature");
    SM2_SIGNATURE sig;
    memcpy(sig.r, raw, 32);
    memcpy(sig.s, raw + 32, 32);
    uint8_t der[SM2_MAX_SIGNATURE_SIZE], *p = der;
    size_t len = 0;
    if (sm2_signature_to_der(&sig, &p, &len) != 1)
        return PyErr_Format(PyExc_ValueError, "cannot encode SM2 signature");
    return PyBytes_FromStringAndSize((char *)der, len);
}

static PyObject *signature(PyObject *self, PyObject *args) {
    PyObject *cap;
    const char *id;
    const uint8_t *msg, *sig = NULL;
    Py_ssize_t n, idlen, siglen = 0;
    if (!PyArg_ParseTuple(args, "Oy#y#|y#", &cap, &msg, &n, &id, &idlen, &sig, &siglen)) return NULL;
    Key *key = get_key(cap, sig == NULL);
    if (!key) return NULL;
    if (!idlen || idlen > SM2_MAX_ID_LENGTH)
        return PyErr_Format(PyExc_ValueError, "invalid SM2 ID");
    if (sig) {
        SM2_VERIFY_CTX ctx;
        if (sm2_verify_init(&ctx, &key->value, id, idlen) != 1 ||
            (n && sm2_verify_update(&ctx, msg, n) != 1))
            return PyErr_Format(PyExc_RuntimeError, "SM2 verifier initialization failed");
        return PyBool_FromLong(sm2_verify_finish(&ctx, sig, siglen) == 1);
    }
    SM2_SIGN_CTX ctx;
    uint8_t out[SM2_MAX_SIGNATURE_SIZE];
    size_t len = 0;
    int ok;
    Py_BEGIN_ALLOW_THREADS
    ok = sm2_sign_init(&ctx, &key->value, id, idlen) == 1 &&
         (!n || sm2_sign_update(&ctx, msg, n) == 1) &&
         sm2_sign_finish(&ctx, out, &len) == 1;
    gmssl_secure_clear(&ctx, sizeof(ctx));
    Py_END_ALLOW_THREADS
    if (!ok) return PyErr_Format(PyExc_RuntimeError, "SM2 signing failed");
    return PyBytes_FromStringAndSize((char *)out, len);
}

static PyObject *sm2_cipher(PyObject *self, PyObject *args) {
    PyObject *cap;
    const uint8_t *data;
    Py_ssize_t n;
    int decrypt;
    if (!PyArg_ParseTuple(args, "Oy#p", &cap, &data, &n, &decrypt)) return NULL;
    Key *key = get_key(cap, decrypt);
    if (!key) return NULL;
    if (decrypt ? (n < SM2_MIN_CIPHERTEXT_SIZE || n > SM2_MAX_CIPHERTEXT_SIZE)
                : (n < SM2_MIN_PLAINTEXT_SIZE || n > SM2_MAX_PLAINTEXT_SIZE))
        return PyErr_Format(PyExc_ValueError, "invalid SM2 input length");
    uint8_t out[SM2_MAX_CIPHERTEXT_SIZE];
    size_t len = 0;
    int ok = decrypt ? sm2_decrypt(&key->value, data, n, out, &len)
                     : sm2_encrypt(&key->value, data, n, out, &len);
    PyObject *result = ok == 1 ? PyBytes_FromStringAndSize((char *)out, len)
                               : PyErr_Format(PyExc_RuntimeError, "SM2 operation failed");
    gmssl_secure_clear(out, sizeof(out));
    return result;
}

static PyObject *ecdh(PyObject *self, PyObject *args) {
    PyObject *local, *peer;
    if (!PyArg_ParseTuple(args, "OO", &local, &peer)) return NULL;
    Key *a = get_key(local, 1);
    if (!a) return NULL;
    Key *b = get_key(peer, 0);
    if (!b) return NULL;
    uint8_t secret[32];
    int ok = sm2_do_ecdh(&a->value, &b->value, secret);
    PyObject *result = ok == 1 ? PyBytes_FromStringAndSize((char *)secret, sizeof(secret))
                               : PyErr_Format(PyExc_RuntimeError, "SM2 ECDH failed");
    gmssl_secure_clear(secret, sizeof(secret));
    return result;
}

typedef struct {
    int verify, done;
    union { SM2_SIGN_CTX sign; SM2_VERIFY_CTX verify; } state;
} SignatureStream;

static void stream_free(PyObject *cap) {
    SignatureStream *s = PyCapsule_GetPointer(cap, "pygmssl.signature");
    gmssl_secure_clear(s, sizeof(*s));
    PyMem_Free(s);
}

static PyObject *stream_new(PyObject *self, PyObject *args) {
    PyObject *cap;
    const char *id;
    Py_ssize_t n;
    int verify;
    if (!PyArg_ParseTuple(args, "Oy#p", &cap, &id, &n, &verify)) return NULL;
    Key *key = get_key(cap, !verify);
    if (!key) return NULL;
    if (!n || n > SM2_MAX_ID_LENGTH) return PyErr_Format(PyExc_ValueError, "invalid SM2 ID");
    SignatureStream *s = PyMem_Calloc(1, sizeof(*s));
    if (!s) return PyErr_NoMemory();
    PyObject *obj = PyCapsule_New(s, "pygmssl.signature", stream_free);
    if (!obj) { PyMem_Free(s); return NULL; }
    s->verify = verify;
    int ok = verify ? sm2_verify_init(&s->state.verify, &key->value, id, n)
                    : sm2_sign_init(&s->state.sign, &key->value, id, n);
    if (ok != 1) {
        Py_DECREF(obj);
        return PyErr_Format(PyExc_RuntimeError, "SM2 initialization failed");
    }
    return obj;
}

static PyObject *stream_update(PyObject *self, PyObject *args) {
    PyObject *cap;
    const uint8_t *data;
    Py_ssize_t n;
    if (!PyArg_ParseTuple(args, "Oy#", &cap, &data, &n)) return NULL;
    SignatureStream *s = PyCapsule_GetPointer(cap, "pygmssl.signature");
    if (!s) return NULL;
    if (s->done) return PyErr_Format(PyExc_ValueError, "stream already finalized");
    int ok = s->verify ? sm2_verify_update(&s->state.verify, data, n)
                       : sm2_sign_update(&s->state.sign, data, n);
    if (ok != 1) return PyErr_Format(PyExc_RuntimeError, "SM2 update failed");
    Py_RETURN_NONE;
}

static PyObject *stream_finish(PyObject *self, PyObject *args) {
    PyObject *cap;
    const uint8_t *sig = NULL;
    Py_ssize_t n = 0;
    if (!PyArg_ParseTuple(args, "O|y#", &cap, &sig, &n)) return NULL;
    SignatureStream *s = PyCapsule_GetPointer(cap, "pygmssl.signature");
    if (!s) return NULL;
    if (s->done || (sig != NULL) != s->verify)
        return PyErr_Format(PyExc_ValueError, "finalized stream or invalid signature argument");
    s->done = 1;
    uint8_t out[SM2_MAX_SIGNATURE_SIZE];
    size_t len = 0;
    int ok = s->verify ? sm2_verify_finish(&s->state.verify, sig, n)
                       : sm2_sign_finish(&s->state.sign, out, &len);
    gmssl_secure_clear(&s->state, sizeof(s->state));
    if (s->verify) return PyBool_FromLong(ok == 1);
    if (ok != 1) return PyErr_Format(PyExc_RuntimeError, "SM2 signing failed");
    return PyBytes_FromStringAndSize((char *)out, len);
}

// The raw bridge always uses uncompressed C1 || C3 || C2.
static PyObject *ciphertext_der(PyObject *self, PyObject *args) {
    const uint8_t *data;
    Py_ssize_t n;
    int encode;
    if (!PyArg_ParseTuple(args, "y#p", &data, &n, &encode)) return NULL;
    SM2_CIPHERTEXT c = {0};
    uint8_t raw[97 + SM2_MAX_PLAINTEXT_SIZE] = {4};
    uint8_t der[SM2_MAX_CIPHERTEXT_SIZE], *out = der;
    size_t len = 0;
    if (encode) {
        if (n <= 97 || n > (Py_ssize_t)sizeof(raw) || data[0] != 4)
            return PyErr_Format(PyExc_ValueError, "expected uncompressed SM2 ciphertext");
        memcpy(c.point.x, data + 1, 32);
        memcpy(c.point.y, data + 33, 32);
        memcpy(c.hash, data + 65, 32);
        c.ciphertext_size = (uint8_t)(n - 97);
        memcpy(c.ciphertext, data + 97, c.ciphertext_size);
    } else {
        const uint8_t *p = data;
        size_t remaining = n;
        if (n > SM2_MAX_CIPHERTEXT_SIZE || sm2_ciphertext_from_der(&c, &p, &remaining) != 1 ||
            remaining || !c.ciphertext_size)
            return PyErr_Format(PyExc_ValueError, "invalid SM2 ciphertext DER");
    }
    memcpy(raw + 1, c.point.x, 32);
    memcpy(raw + 33, c.point.y, 32);
    SM2_Z256_POINT point;
    if (sm2_z256_point_from_bytes(&point, raw + 1) != 1)
        return PyErr_Format(PyExc_ValueError, "invalid C1 point");
    if (sm2_ciphertext_to_der(&c, &out, &len) != 1)
        return PyErr_Format(PyExc_ValueError, "SM2 ciphertext encoding failed");
    if (encode) return PyBytes_FromStringAndSize((char *)der, len);
    if (len != (size_t)n || memcmp(data, der, len))
        return PyErr_Format(PyExc_ValueError, "noncanonical SM2 ciphertext");
    memcpy(raw + 65, c.hash, 32);
    memcpy(raw + 97, c.ciphertext, c.ciphertext_size);
    return PyBytes_FromStringAndSize((char *)raw, 97 + c.ciphertext_size);
}

PyMethodDef key_methods[] = {
    {"ciphertext_der", ciphertext_der, METH_VARARGS, NULL},
    {"ecdh", ecdh, METH_VARARGS, NULL},
    {"stream_new", stream_new, METH_VARARGS, NULL},
    {"stream_update", stream_update, METH_VARARGS, NULL},
    {"stream_finish", stream_finish, METH_VARARGS, NULL},
    {"key_new", key_new, METH_VARARGS, NULL},
    {"key_bytes", key_bytes, METH_VARARGS, NULL},
    {"key_encode", key_encode, METH_VARARGS, NULL},
    {"key_decode", key_decode, METH_VARARGS, NULL},
    {"compute_z", compute_z, METH_VARARGS, NULL},
    {"signature_to_raw", signature_to_raw, METH_VARARGS, NULL},
    {"signature_to_der", signature_to_der, METH_VARARGS, NULL},
    {"signature", signature, METH_VARARGS, NULL},
    {"sm2_cipher", sm2_cipher, METH_VARARGS, NULL},
    {NULL}
};
