#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <gmssl/sm3.h>
#include <gmssl/hkdf.h>
#include <gmssl/mem.h>

// All lengths are bytes. Keep allocations bounded even for direct native calls.
static PyObject *derive(PyObject *self, PyObject *args) {
    const uint8_t *data, *salt, *info;
    Py_ssize_t n, saltlen, infolen, length, count;
    int mode;
    if (!PyArg_ParseTuple(args, "iy#y#y#nn", &mode, &data, &n, &salt, &saltlen,
                          &info, &infolen, &length, &count)) return NULL;
    if (mode < 0 || mode > 2 || length <= 0 || length > 16777216 ||
        (mode == 1 && length > 255 * SM3_DIGEST_SIZE))
        return PyErr_Format(PyExc_ValueError, "invalid KDF mode or output length");
    if (mode == 2 && (!saltlen || saltlen > SM3_PBKDF2_MAX_SALT_SIZE ||
                      count < SM3_PBKDF2_MIN_ITER || count > SM3_PBKDF2_MAX_ITER))
        return PyErr_Format(PyExc_ValueError, "invalid PBKDF2 salt or iteration count");

    PyObject *result = PyBytes_FromStringAndSize(NULL, length);
    if (!result) return NULL;
    uint8_t *out = (uint8_t *)PyBytes_AsString(result);
    int ok = 1;
    Py_BEGIN_ALLOW_THREADS
    if (mode == 0) {
        SM3_KDF_CTX ctx;
        sm3_kdf_init(&ctx, length);
        sm3_kdf_update(&ctx, data, n);
        sm3_kdf_finish(&ctx, out);
        gmssl_secure_clear(&ctx, sizeof(ctx));
    } else if (mode == 1) {
        uint8_t prk[SM3_DIGEST_SIZE];
        ok = sm3_hkdf_extract(salt, saltlen, data, n, prk) == 1 &&
             sm3_hkdf_expand(prk, info, infolen, length, out) == 1;
        gmssl_secure_clear(prk, sizeof(prk));
    } else {
        ok = sm3_pbkdf2((const char *)data, n, salt, saltlen, count, length, out);
    }
    Py_END_ALLOW_THREADS
    if (ok != 1) {
        gmssl_secure_clear(out, length);
        Py_DECREF(result);
        return PyErr_Format(PyExc_RuntimeError, "SM3 key derivation failed");
    }
    return result;
}

PyMethodDef kdf_methods[] = {
    {"derive", derive, METH_VARARGS, NULL},
    {NULL}
};
