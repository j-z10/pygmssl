#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <gmssl/version.h>
#include <gmssl/mem.h>
#include <gmssl/sm3.h>

typedef struct {
    int keyed;
    union { SM3_CTX hash; SM3_HMAC_CTX mac; } state;
} Hash;

static void hash_free(PyObject *cap) {
    Hash *h = PyCapsule_GetPointer(cap, "pygmssl.hash");
    gmssl_secure_clear(h, sizeof(*h));
    PyMem_Free(h);
}

static PyObject *hash_new(PyObject *self, PyObject *args) {
    const char *key = NULL;
    Py_ssize_t n = 0;
    if (!PyArg_ParseTuple(args, "|y#", &key, &n)) return NULL;
    Hash *h = PyMem_Calloc(1, sizeof(*h));
    if (!h) return PyErr_NoMemory();
    PyObject *cap = PyCapsule_New(h, "pygmssl.hash", hash_free);
    if (!cap) { PyMem_Free(h); return NULL; }
    h->keyed = key != NULL;
    if (key) sm3_hmac_init(&h->state.mac, (const uint8_t *)key, n);
    else sm3_init(&h->state.hash);
    return cap;
}

static PyObject *hash_update(PyObject *self, PyObject *args) {
    PyObject *cap;
    const uint8_t *data;
    Py_ssize_t n;
    if (!PyArg_ParseTuple(args, "Oy#", &cap, &data, &n)) return NULL;
    Hash *h = PyCapsule_GetPointer(cap, "pygmssl.hash");
    if (!h) return NULL;
    if (h->keyed) sm3_hmac_update(&h->state.mac, data, n);
    else sm3_update(&h->state.hash, data, n);
    Py_RETURN_NONE;
}

static PyObject *hash_digest(PyObject *self, PyObject *cap) {
    Hash *h = PyCapsule_GetPointer(cap, "pygmssl.hash");
    if (!h) return NULL;
    Hash copy = *h;
    uint8_t out[SM3_DIGEST_SIZE];
    if (copy.keyed) sm3_hmac_finish(&copy.state.mac, out);
    else sm3_finish(&copy.state.hash, out);
    gmssl_secure_clear(&copy, sizeof(copy));
    return PyBytes_FromStringAndSize((char *)out, sizeof(out));
}

extern PyMethodDef key_methods[], cipher_methods[], kdf_methods[];
extern PyObject *certificate(PyObject *, PyObject *);
extern PyObject *cbc(PyObject *, PyObject *);

static PyMethodDef methods[] = {
    {"certificate", certificate, METH_VARARGS, NULL},
    {"cbc", cbc, METH_VARARGS, NULL},
    {"hash_new", hash_new, METH_VARARGS, NULL},
    {"hash_update", hash_update, METH_VARARGS, NULL},
    {"hash_digest", hash_digest, METH_O, NULL},
    {NULL}
};
static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "_native", NULL, 0, methods};
PyMODINIT_FUNC PyInit__native(void) {
    PyObject *m = PyModule_Create(&module);
    if (!m) return NULL;
    if (PyModule_AddFunctions(m, key_methods) < 0 ||
        PyModule_AddFunctions(m, cipher_methods) < 0 ||
        PyModule_AddFunctions(m, kdf_methods) < 0 ||
        PyModule_AddIntConstant(m, "VERSION_NUM", gmssl_version_num()) < 0 ||
        PyModule_AddStringConstant(m, "VERSION_STR", gmssl_version_str()) < 0) {
        Py_DECREF(m);
        return NULL;
    }
    return m;
}
