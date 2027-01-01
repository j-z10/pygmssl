#define PY_SSIZE_T_CLEAN
#include <Python.h>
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
