#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <string.h>
#include <gmssl/mem.h>
#include <gmssl/sm4.h>

PyObject *cbc(PyObject *self, PyObject *args) {
    const uint8_t *key, *iv, *data;
    Py_ssize_t k, v, n;
    int decrypt;
    if (!PyArg_ParseTuple(args, "y#y#y#p", &key, &k, &iv, &v, &data, &n, &decrypt)) return NULL;
    if (k != SM4_KEY_SIZE || v != SM4_BLOCK_SIZE)
        return PyErr_Format(PyExc_ValueError, "SM4-CBC requires a 16-byte key and IV");
    if (decrypt && (!n || n % SM4_BLOCK_SIZE))
        return PyErr_Format(PyExc_ValueError, "invalid SM4 ciphertext length");
    if (n > PY_SSIZE_T_MAX - SM4_BLOCK_SIZE) return PyErr_NoMemory();
    uint8_t *out = PyMem_Malloc(n + SM4_BLOCK_SIZE);
    if (!out) return PyErr_NoMemory();
    SM4_KEY schedule;
    size_t len = 0;
    int ok;
    Py_BEGIN_ALLOW_THREADS
    if (decrypt) {
        sm4_set_decrypt_key(&schedule, key);
        ok = sm4_cbc_padding_decrypt(&schedule, iv, data, n, out, &len);
    } else {
        sm4_set_encrypt_key(&schedule, key);
        ok = sm4_cbc_padding_encrypt(&schedule, iv, data, n, out, &len);
    }
    gmssl_secure_clear(&schedule, sizeof(schedule));
    Py_END_ALLOW_THREADS
    PyObject *result = ok == 1 ? PyBytes_FromStringAndSize((char *)out, len)
                               : PyErr_Format(PyExc_RuntimeError, "SM4-CBC operation failed");
    gmssl_secure_clear(out, n + SM4_BLOCK_SIZE);
    PyMem_Free(out);
    return result;
}

// GCM and CCM use a fixed 16-byte tag appended to the ciphertext.
static PyObject *aead(PyObject *self, PyObject *args) {
    const uint8_t *key, *nonce, *aad, *data;
    Py_ssize_t k, v, a, n;
    int ccm, decrypt;
    if (!PyArg_ParseTuple(args, "y#y#y#y#pp", &key, &k, &nonce, &v, &aad, &a, &data, &n,
                          &ccm, &decrypt)) return NULL;
    if (k != 16 || (ccm ? (v < 7 || v > 13) : v != 12))
        return PyErr_Format(PyExc_ValueError, "invalid SM4 key or nonce length");
    if ((decrypt && n < 16) || n > PY_SSIZE_T_MAX - 16 || a > SM4_GCM_MAX_AAD_SIZE)
        return PyErr_Format(PyExc_ValueError, "invalid authenticated input length");
    Py_ssize_t len = decrypt ? n - 16 : n;
    if ((ccm && v > 7 && (uint64_t)len >= (UINT64_C(1) << (8 * (15 - v)))) ||
        (!ccm && (uint64_t)len > SM4_GCM_MAX_PLAINTEXT_SIZE))
        return PyErr_Format(PyExc_ValueError, "message too long for nonce");

    Py_ssize_t size = decrypt ? len : len + 16;
    PyObject *result = PyBytes_FromStringAndSize(NULL, size);
    if (!result) return NULL;
    uint8_t *out = (uint8_t *)PyBytes_AsString(result);
    SM4_KEY schedule;
    int ok;
    Py_BEGIN_ALLOW_THREADS
    sm4_set_encrypt_key(&schedule, key);
    if (decrypt) {
        ok = (ccm ? sm4_ccm_decrypt : sm4_gcm_decrypt)(
            &schedule, nonce, v, aad, a, data, len, data + len, 16, out);
    } else {
        ok = (ccm ? sm4_ccm_encrypt : sm4_gcm_encrypt)(
            &schedule, nonce, v, aad, a, data, len, out, 16, out + len);
    }
    gmssl_secure_clear(&schedule, sizeof(schedule));
    Py_END_ALLOW_THREADS
    if (ok != 1) {
        gmssl_secure_clear(out, size);
        Py_DECREF(result);
        return PyErr_Format(PyExc_RuntimeError, "SM4 authenticated operation failed");
    }
    return result;
}

enum { CTR, CFB, OFB, XTS };

static PyObject *transform(PyObject *self, PyObject *args) {
    const uint8_t *key, *iv, *data;
    Py_ssize_t k, v, n;
    int mode, decrypt;
    if (!PyArg_ParseTuple(args, "y#y#y#ip", &key, &k, &iv, &v, &data, &n, &mode, &decrypt)) return NULL;
    if (mode < CTR || mode > XTS || v != 16 || k != (mode == XTS ? 32 : 16))
        return PyErr_Format(PyExc_ValueError, "invalid SM4 mode, key or IV");
    if (mode == XTS && (n < 16 || memcmp(key, key + 16, 16) == 0))
        return PyErr_Format(PyExc_ValueError, "XTS needs distinct keys and at least 16 bytes");
    PyObject *result = PyBytes_FromStringAndSize(NULL, n);
    if (!result) return NULL;
    uint8_t *out = (uint8_t *)PyBytes_AsString(result);
    uint8_t block[16];
    memcpy(block, iv, sizeof(block));
    SM4_KEY first, second;
    int ok = 1;
    Py_BEGIN_ALLOW_THREADS
    if (mode == XTS && decrypt) sm4_set_decrypt_key(&first, key);
    else sm4_set_encrypt_key(&first, key);
    switch (mode) {
    case CTR:
        sm4_ctr_encrypt(&first, block, data, n, out);
        break;
    case CFB:
        (decrypt ? sm4_cfb_decrypt : sm4_cfb_encrypt)(&first, 16, block, data, n, out);
        break;
    case OFB:
        sm4_ofb_encrypt(&first, block, data, n, out);
        break;
    case XTS:
        sm4_set_encrypt_key(&second, key + 16);
        ok = (decrypt ? sm4_xts_decrypt : sm4_xts_encrypt)(&first, &second, block, data, n, out);
        gmssl_secure_clear(&second, sizeof(second));
        break;
    }
    gmssl_secure_clear(&first, sizeof(first));
    Py_END_ALLOW_THREADS
    if (ok != 1) {
        Py_DECREF(result);
        return PyErr_Format(PyExc_RuntimeError, "SM4 operation failed");
    }
    return result;
}

typedef struct { SM4_CTR_CTX ctx; int done; } Counter;

static void counter_free(PyObject *cap) {
    Counter *c = PyCapsule_GetPointer(cap, "pygmssl.ctr");
    gmssl_secure_clear(c, sizeof(*c));
    PyMem_Free(c);
}

static PyObject *counter_new(PyObject *self, PyObject *args) {
    const uint8_t *key, *iv;
    Py_ssize_t k, v;
    if (!PyArg_ParseTuple(args, "y#y#", &key, &k, &iv, &v)) return NULL;
    if (k != 16 || v != 16) return PyErr_Format(PyExc_ValueError, "invalid SM4-CTR key or IV");
    Counter *c = PyMem_Calloc(1, sizeof(*c));
    if (!c) return PyErr_NoMemory();
    PyObject *cap = PyCapsule_New(c, "pygmssl.ctr", counter_free);
    if (!cap) { PyMem_Free(c); return NULL; }
    if (sm4_ctr_encrypt_init(&c->ctx, key, iv) != 1) {
        Py_DECREF(cap);
        return PyErr_Format(PyExc_RuntimeError, "SM4-CTR initialization failed");
    }
    return cap;
}

static PyObject *counter_update(PyObject *self, PyObject *args) {
    PyObject *cap;
    const uint8_t *data = NULL;
    Py_ssize_t n = 0;
    if (!PyArg_ParseTuple(args, "O|y#", &cap, &data, &n)) return NULL;
    Counter *c = PyCapsule_GetPointer(cap, "pygmssl.ctr");
    if (!c) return NULL;
    if (c->done) return PyErr_Format(PyExc_ValueError, "stream already finalized");
    if (n > PY_SSIZE_T_MAX - 16) return PyErr_NoMemory();
    uint8_t *out = PyMem_Malloc(n + 16);
    if (!out) return PyErr_NoMemory();
    size_t len = 0;
    int ok;
    if (data) {
        ok = sm4_ctr_encrypt_update(&c->ctx, data, n, out, &len);
    } else {
        ok = sm4_ctr_encrypt_finish(&c->ctx, out, &len);
        gmssl_secure_clear(&c->ctx, sizeof(c->ctx));
        c->done = 1;
    }
    PyObject *result = ok == 1 ? PyBytes_FromStringAndSize((char *)out, len)
                               : PyErr_Format(PyExc_RuntimeError, "SM4-CTR failed");
    gmssl_secure_clear(out, n + 16);
    PyMem_Free(out);
    return result;
}

PyMethodDef cipher_methods[] = {
    {"aead", aead, METH_VARARGS, NULL},
    {"transform", transform, METH_VARARGS, NULL},
    {"counter_new", counter_new, METH_VARARGS, NULL},
    {"counter_update", counter_update, METH_VARARGS, NULL},
    {NULL}
};
