/*
 * mbedtls4_compat: minimal X.509 / PKCS#10 DER writers.
 *
 * Mbed TLS 4.x / TF-PSA-Crypto removed the `x509write` module (certificate and
 * CSR generation). Pico Keys only needs two fixed-shape artifacts:
 *   - a self-signed attestation certificate (EC P-256 key), and
 *   - a PKCS#10 CSR carrying the FIDO AAGUID extension.
 *
 * This file emits standards-compliant DER for those two shapes using the ASN.1
 * primitives and ECDSA signing helpers that still exist in 4.x. Buffers are
 * filled forward via a tiny append helper; nested structures are built in
 * scratch buffers so their content length is known before the header is written.
 */

#include <string.h>

#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/sha256.h"
#include "mbedtls/x509.h"
#include "mbedtls/platform_util.h"

#include "mbedtls4_x509write.h"

/* ---- fixed DER fragments ---- */

/* AlgorithmIdentifier: ecdsa-with-SHA256 (1.2.840.10045.4.3.2) */
static const uint8_t k_alg_ecdsa_sha256[] = {
    0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02
};
/* AlgorithmIdentifier: id-ecPublicKey (1.2.840.10045.2.1) + prime256v1 */
static const uint8_t k_alg_ec_p256[] = {
    0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07
};
/* Name / RDNSequence: CN=Pico FIDO */
static const uint8_t k_name[] = {
    0x30, 0x14,
    0x31, 0x12,
    0x30, 0x10,
    0x06, 0x03, 0x55, 0x04, 0x03,
    0x0C, 0x09, 'P', 'i', 'c', 'o', ' ', 'F', 'I', 'D', 'O'
};
/* FIDO AAGUID extension OID (1.3.6.1.4.1.45724.1.1.4) */
static const uint8_t k_oid_aaguid[] = {
    0x06, 0x0B, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xE5, 0x1C, 0x01, 0x01, 0x04
};

/* ---- forward DER helpers ---- */

static size_t der_len_bytes(size_t len)
{
    if (len < 0x80) {
        return 1;
    }
    size_t n = 0, v = len;
    while (v) { n++; v >>= 8; }
    return 1 + n;
}

/* Append tag + length + content to buf[*pos]; returns 0 or -1 if no room. */
static int der_put(uint8_t *buf, size_t cap, size_t *pos, uint8_t tag,
                   const uint8_t *content, size_t clen)
{
    size_t lsz = der_len_bytes(clen);
    if (*pos + 1 + lsz + clen > cap) {
        return -1;
    }
    uint8_t *p = buf + *pos;
    p[0] = tag;
    if (lsz == 1) {
        p[1] = (uint8_t)clen;
    } else {
        size_t n = lsz - 1;
        p[1] = (uint8_t)(0x80 | n);
        for (size_t i = 0; i < n; i++) {
            p[2 + i] = (uint8_t)(clen >> (8 * (n - 1 - i)));
        }
    }
    if (clen) {
        memcpy(p + 1 + lsz, content, clen);
    }
    *pos += 1 + lsz + clen;
    return 0;
}

/* DER INTEGER from big-endian magnitude bytes (adds a 0x00 pad if needed). */
static int der_put_uint(uint8_t *buf, size_t cap, size_t *pos,
                        const uint8_t *be, size_t len)
{
    size_t i = 0;
    while (i < len && be[i] == 0) {
        i++;
    }
    const uint8_t *p = be + i;
    size_t n = len - i;
    if (n == 0) {
        uint8_t zero = 0;
        return der_put(buf, cap, pos, 0x02, &zero, 1);
    }
    size_t pad = (p[0] & 0x80) ? 1 : 0;
    uint8_t tmp[80];
    if (n + pad > sizeof(tmp)) {
        return -1;
    }
    if (pad) tmp[0] = 0x00;
    memcpy(tmp + pad, p, n);
    return der_put(buf, cap, pos, 0x02, tmp, n + pad);
}

/* GeneralizedTime (YYYYMMDDHHMMSSZ) */
static int der_put_time(uint8_t *buf, size_t cap, size_t *pos, const char *t)
{
    if (strlen(t) != 14) {
        return -1;
    }
    char tmp[16];
    memcpy(tmp, t, 14);
    tmp[14] = 'Z';
    return der_put(buf, cap, pos, 0x18, (const uint8_t *)tmp, 15);
}

/* Build SubjectPublicKeyInfo for the P-256 key into `out` (returns length). */
static int build_spki(mbedtls_ecdsa_context *key, uint8_t *out, size_t cap)
{
    uint8_t point[65];
    size_t plen = 0;
    int ret = mbedtls_ecp_point_write_binary(&key->MBEDTLS_PRIVATE(grp),
                                             &key->MBEDTLS_PRIVATE(Q),
                                             MBEDTLS_ECP_PF_UNCOMPRESSED, &plen,
                                             point, sizeof(point));
    if (ret != 0 || plen != sizeof(point)) {
        return -1;
    }

    uint8_t bits[66];
    bits[0] = 0x00;                 /* no unused bits */
    memcpy(bits + 1, point, plen);

    size_t pos = 0;
    /* Recompute cleanly with a scratch body. */
    uint8_t body[96];
    size_t bpos = 0;
    if (der_put(body, sizeof(body), &bpos, 0x03, bits, sizeof(bits))) {
        return -1;
    }
    /* SEQUENCE { alg, BIT STRING } */
    uint8_t seq[128];
    size_t spos = 0;
    memcpy(seq + spos, k_alg_ec_p256, sizeof(k_alg_ec_p256));
    spos += sizeof(k_alg_ec_p256);
    memcpy(seq + spos, body, bpos);
    spos += bpos;
    pos = 0;
    if (der_put(out, cap, &pos, 0x30, seq, spos)) {
        return -1;
    }
    return (int)pos;
}

/* ---- public API ---- */

int mbedtls4_x509write_selfsigned_cert(mbedtls_ecdsa_context *key,
                                       const uint8_t *serial, size_t serial_len,
                                       const char *not_before, const char *not_after,
                                       uint8_t *out, size_t cap,
                                       int (*f_rng)(void *, unsigned char *, size_t),
                                       void *p_rng)
{
    if (!key || !serial || !not_before || !not_after || !out) {
        return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }

    /* tbsCertificate body */
    static uint8_t tbs_body[512];
    size_t tb = 0;
    /* [0] version INTEGER 2 */
    {
        static const uint8_t ver[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
        if (tb + sizeof(ver) > sizeof(tbs_body)) return -1;
        memcpy(tbs_body + tb, ver, sizeof(ver));
        tb += sizeof(ver);
    }
    if (der_put_uint(tbs_body, sizeof(tbs_body), &tb, serial, serial_len)) return -1;
    if (tb + sizeof(k_alg_ecdsa_sha256) > sizeof(tbs_body)) return -1;
    memcpy(tbs_body + tb, k_alg_ecdsa_sha256, sizeof(k_alg_ecdsa_sha256));
    tb += sizeof(k_alg_ecdsa_sha256);
    if (tb + sizeof(k_name) > sizeof(tbs_body)) return -1;
    memcpy(tbs_body + tb, k_name, sizeof(k_name));
    tb += sizeof(k_name);
    /* validity */
    {
        static uint8_t val[64];
        size_t vp = 0;
        if (der_put_time(val, sizeof(val), &vp, not_before)) return -1;
        if (der_put_time(val, sizeof(val), &vp, not_after)) return -1;
        if (der_put(tbs_body, sizeof(tbs_body), &tb, 0x30, val, vp)) return -1;
    }
    if (tb + sizeof(k_name) > sizeof(tbs_body)) return -1;
    memcpy(tbs_body + tb, k_name, sizeof(k_name));
    tb += sizeof(k_name);
    /* subjectPublicKeyInfo */
    {
        static uint8_t spki[160];
        int sp = build_spki(key, spki, sizeof(spki));
        if (sp < 0) return -1;
        /* build_spki already returns a complete SubjectPublicKeyInfo SEQUENCE. */
        if (tb + (size_t)sp > sizeof(tbs_body)) return -1;
        memcpy(tbs_body + tb, spki, (size_t)sp);
        tb += (size_t)sp;
    }

    /* tbsCertificate SEQUENCE */
    static uint8_t tbs[768];
    size_t tp = 0;
    if (der_put(tbs, sizeof(tbs), &tp, 0x30, tbs_body, tb)) return -1;

    /* signature over tbsCertificate */
    uint8_t hash[32];
    if (mbedtls_sha256(tbs, tp, hash, 0) != 0) return -1;
    uint8_t sig[80];
    size_t sig_len = 0;
    if (mbedtls_ecdsa_write_signature(key, MBEDTLS_MD_SHA256, hash, sizeof(hash),
                                      sig, sizeof(sig), &sig_len, f_rng, p_rng) != 0) {
        return -1;
    }

    /* Certificate body: tbs, sigAlg, BIT STRING(sig) */
    static uint8_t cbody[1024];
    size_t cp = 0;
    if (cp + tp > sizeof(cbody)) return -1;
    memcpy(cbody + cp, tbs, tp);
    cp += tp;
    if (cp + sizeof(k_alg_ecdsa_sha256) > sizeof(cbody)) return -1;
    memcpy(cbody + cp, k_alg_ecdsa_sha256, sizeof(k_alg_ecdsa_sha256));
    cp += sizeof(k_alg_ecdsa_sha256);
    {
        uint8_t bits[96];
        bits[0] = 0x00;
        memcpy(bits + 1, sig, sig_len);
        if (der_put(cbody, sizeof(cbody), &cp, 0x03, bits, sig_len + 1)) return -1;
    }

    size_t pos = 0;
    if (der_put(out, cap, &pos, 0x30, cbody, cp)) return -1;
    return (int)pos;
}

int mbedtls4_x509write_csr(mbedtls_ecdsa_context *key,
                           const uint8_t *aaguid, size_t aaguid_len,
                           uint8_t *out, size_t cap,
                           int (*f_rng)(void *, unsigned char *, size_t),
                           void *p_rng)
{
    if (!key || !out) {
        return MBEDTLS_ERR_X509_BAD_INPUT_DATA;
    }

    static uint8_t info[768];
    size_t ip = 0;
    /* version INTEGER 0 */
    {
        static const uint8_t ver[] = { 0x02, 0x01, 0x00 };
        memcpy(info + ip, ver, sizeof(ver));
        ip += sizeof(ver);
    }
    /* subject Name */
    memcpy(info + ip, k_name, sizeof(k_name));
    ip += sizeof(k_name);
    /* subjectPublicKeyInfo */
    {
        static uint8_t spki[160];
        int sp = build_spki(key, spki, sizeof(spki));
        if (sp < 0) return -1;
        /* build_spki already returns a complete SubjectPublicKeyInfo SEQUENCE. */
        if (ip + (size_t)sp > sizeof(info)) return -1;
        memcpy(info + ip, spki, (size_t)sp);
        ip += (size_t)sp;
    }
    /* [0] attributes with requested extensions { aaguid } */
    if (aaguid && aaguid_len > 0) {
        /* extnValue OCTET STRING(aaguid) */
        uint8_t oct[64];
        size_t op = 0;
        if (der_put(oct, sizeof(oct), &op, 0x04, aaguid, aaguid_len)) return -1;
        /* Extension SEQUENCE { oid, OCTET STRING } */
        uint8_t ext[128];
        size_t ep = 0;
        memcpy(ext + ep, k_oid_aaguid, sizeof(k_oid_aaguid));
        ep += sizeof(k_oid_aaguid);
        memcpy(ext + ep, oct, op);
        ep += op;
        uint8_t ext_tlv[144];
        size_t etp = 0;
        if (der_put(ext_tlv, sizeof(ext_tlv), &etp, 0x30, ext, ep)) return -1;
        /* Extensions SEQUENCE { ext } */
        uint8_t exts[160];
        size_t xp = 0;
        if (der_put(exts, sizeof(exts), &xp, 0x30, ext_tlv, etp)) return -1;
        /* [0] IMPLICIT constructed */
        if (der_put(info, sizeof(info), &ip, 0xA0, exts, xp)) return -1;
    }

    static uint8_t cri[896];
    size_t rp = 0;
    if (der_put(cri, sizeof(cri), &rp, 0x30, info, ip)) return -1;

    uint8_t hash[32];
    if (mbedtls_sha256(cri, rp, hash, 0) != 0) return -1;
    uint8_t sig[80];
    size_t sig_len = 0;
    if (mbedtls_ecdsa_write_signature(key, MBEDTLS_MD_SHA256, hash, sizeof(hash),
                                      sig, sizeof(sig), &sig_len, f_rng, p_rng) != 0) {
        return -1;
    }

    static uint8_t rbody[1024];
    size_t bp = 0;
    memcpy(rbody + bp, cri, rp);
    bp += rp;
    memcpy(rbody + bp, k_alg_ecdsa_sha256, sizeof(k_alg_ecdsa_sha256));
    bp += sizeof(k_alg_ecdsa_sha256);
    {
        uint8_t bits[96];
        bits[0] = 0x00;
        memcpy(bits + 1, sig, sig_len);
        if (der_put(rbody, sizeof(rbody), &bp, 0x03, bits, sig_len + 1)) return -1;
    }

    size_t pos = 0;
    if (der_put(out, cap, &pos, 0x30, rbody, bp)) return -1;
    return (int)pos;
}
