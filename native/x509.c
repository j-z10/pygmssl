#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <gmssl/x509_cer.h>
#include <gmssl/oid.h>

// Parse one certificate. No trust-store or chain verification is implied.
PyObject *certificate(PyObject *self, PyObject *args) {
    const uint8_t *der, *serial, *subject, *issuer;
    Py_ssize_t n;
    if (!PyArg_ParseTuple(args, "y#", &der, &n)) return NULL;
    int version;
    size_t sn, subject_len, issuer_len;
    time_t start, end;
    X509_KEY key;
    if (x509_cert_get_details(der, n, &version, &serial, &sn, NULL, &issuer, &issuer_len,
                              &start, &end, &subject, &subject_len, &key, NULL, NULL,
                              NULL, NULL, NULL, NULL, NULL, NULL, NULL) != 1)
        return PyErr_Format(PyExc_ValueError, "invalid X.509 certificate");
    uint8_t pub[64];
    if (key.algor != OID_ec_public_key || key.algor_param != OID_sm2 ||
        sm2_z256_point_to_bytes(&key.u.sm2_key.public_key, pub) != 1)
        return PyErr_Format(PyExc_ValueError, "expected an SM2 certificate");
    return Py_BuildValue("(iy#LLy#y#y#)", version + 1, serial, (Py_ssize_t)sn,
                         (long long)start, (long long)end,
                         subject, (Py_ssize_t)subject_len, issuer, (Py_ssize_t)issuer_len,
                         pub, (Py_ssize_t)sizeof(pub));
}
