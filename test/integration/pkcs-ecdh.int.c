/* SPDX-License-Identifier: BSD-2-Clause */

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <assert.h>

#include "test.h"

#define ATTR(a, v, t) { a, &(t){v}, sizeof(t) }
#define ATTR_VAR(a, v, len) { a, v, len }

struct test_info {
    CK_SESSION_HANDLE handle;
    CK_SLOT_ID slot_id;
};

static test_info *test_info_new(void) {

    test_info *ti = calloc(1, sizeof(*ti));
    assert_non_null(ti);

    /* Get the slots */
    CK_SLOT_ID slots[6];
    CK_ULONG count = ARRAY_LEN(slots);
    CK_RV rv = C_GetSlotList(true, slots, &count);
    assert_int_equal(rv, CKR_OK);

    ti->slot_id = slots[0];

    return ti;
}

static int test_setup(void **state) {

    test_info *ti = test_info_new();

    CK_RV rv = C_OpenSession(ti->slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION,
            NULL, NULL, &ti->handle);
    assert_int_equal(rv, CKR_OK);

    *state = ti;

    return 0;
}

static int test_teardown(void **state) {

    test_info *ti = test_info_from_state(state);

    CK_RV rv = C_CloseAllSessions(ti->slot_id);
    assert_int_equal(rv, CKR_OK);

    free(ti);

    return 0;
}

static void gen_ecc_keypair(CK_SESSION_HANDLE session, CK_BYTE id,
                            CK_BYTE *curve, size_t curve_size,
                            uint8_t *pubkey, size_t *pubkey_len) {

    CK_MECHANISM mechanism = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_ATTRIBUTE pub_template[] = {
        ATTR(CKA_CLASS, CKO_PUBLIC_KEY, CK_OBJECT_CLASS),
        ATTR(CKA_KEY_TYPE, CKK_EC, CK_KEY_TYPE),
        ATTR(CKA_DERIVE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_TOKEN, CK_TRUE, CK_BBOOL),
        /* */
        ATTR_VAR(CKA_EC_PARAMS, curve, curve_size),
    };
    CK_ATTRIBUTE priv_template[] = {
        ATTR(CKA_CLASS, CKO_PRIVATE_KEY, CK_OBJECT_CLASS),
        ATTR(CKA_KEY_TYPE, CKK_EC, CK_KEY_TYPE),
        ATTR(CKA_PRIVATE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_SENSITIVE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_DERIVE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_DECRYPT, CK_TRUE, CK_BBOOL),
        ATTR(CKA_TOKEN, CK_TRUE, CK_BBOOL),
        /* */
        ATTR(CKA_ID, id, CK_BYTE),
    };
    CK_ATTRIBUTE ec_point = { CKA_EC_POINT, NULL, 0 };
    CK_OBJECT_HANDLE private = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE public = CK_INVALID_HANDLE;
    CK_RV rv = CKR_GENERAL_ERROR;

    rv = C_GenerateKeyPair(session, & mechanism,
                           pub_template, ARRAY_LEN(pub_template),
                           priv_template, ARRAY_LEN(priv_template),
                           &public, &private);
    assert_int_equal(rv, CKR_OK);

    rv = C_GetAttributeValue(session, public, &ec_point, 1);
    assert_int_equal(rv, CKR_OK);

    assert(*pubkey_len >= ec_point.ulValueLen);
    ec_point.pValue = pubkey;

    rv = C_GetAttributeValue(session, public, &ec_point, 1);
    assert_int_equal(rv, CKR_OK);

    *pubkey_len = ec_point.ulValueLen;
}

static void gen_nistp256(CK_SESSION_HANDLE session, CK_BYTE id,
                         uint8_t* pubkey, size_t *pubkey_len) {
    CK_BYTE curve[] = {
        0x06, 0x08, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x03, 0x01, 0x07
    };

    gen_ecc_keypair(session, id, curve, sizeof(curve), pubkey, pubkey_len);
}

static void ecdh1_derive(CK_SESSION_HANDLE session, CK_BYTE id,
                         uint8_t *pubkey, size_t pubkey_len,
                         uint8_t *secret, size_t secret_len,
                         ck_ec_kdf_t kdf) {

    CK_MECHANISM mechanism = { CKM_ECDH1_DERIVE, NULL, 0 };
    CK_ATTRIBUTE secret_template[] = {
        ATTR(CKA_KEY_TYPE, CKK_GENERIC_SECRET, CK_KEY_TYPE),
        ATTR(CKA_CLASS, CKO_SECRET_KEY, CK_OBJECT_CLASS),
        ATTR(CKA_EXTRACTABLE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_TOKEN, CK_FALSE, CK_BBOOL),
        ATTR(CKA_SENSITIVE, CK_FALSE, CK_BBOOL),
        /* */
        ATTR(CKA_VALUE_LEN, secret_len, CK_ULONG),
    };
    CK_ATTRIBUTE priv_template[] = {
        ATTR(CKA_CLASS, CKO_PRIVATE_KEY, CK_OBJECT_CLASS),
        ATTR(CKA_KEY_TYPE, CKK_EC, CK_KEY_TYPE),
        ATTR(CKA_PRIVATE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_SENSITIVE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_DERIVE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_DECRYPT, CK_TRUE, CK_BBOOL),
        ATTR(CKA_TOKEN, CK_TRUE, CK_BBOOL),
        /* */
        ATTR(CKA_ID, id, CK_BYTE),
    };
    CK_ATTRIBUTE derived_template[] = {
        ATTR_VAR(CKA_VALUE, secret, secret_len),
    };
    CK_ECDH1_DERIVE_PARAMS params = {
        .kdf = kdf,
        .ulSharedDataLen = 0,
        .pSharedData = secret,
        .ulPublicDataLen = 0,
        .pPublicData = NULL,
    };
    CK_OBJECT_HANDLE private = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    CK_RV rv = CKR_GENERAL_ERROR;
    CK_ULONG count = 0;

    /* Populate the mechanism, skip the DER header */
    mechanism.ulParameterLen = sizeof(params);
    mechanism.mechanism = CKM_ECDH1_DERIVE;
    mechanism.pParameter = &params;
    params.ulPublicDataLen = pubkey_len - 2;
    pubkey++;
    pubkey++;
    params.pPublicData = pubkey;

    /* Retrieve the private key */
    rv = C_FindObjectsInit(session, priv_template, ARRAY_LEN(priv_template));
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjects(session, &private, 2, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* Derive */
    rv = C_DeriveKey(session, &mechanism, private, secret_template,
                     ARRAY_LEN(secret_template), &derived);
    assert_int_equal(rv, CKR_OK);

    /* Get the secret */
    rv = C_GetAttributeValue(session, derived, derived_template,
                             ARRAY_LEN(derived_template));
    assert_int_equal(rv, CKR_OK);
}

static void test_ecc_derive_nist_p256_templ(void **state, CK_BYTE id_base, ck_ec_kdf_t kdf, size_t shr_len) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    /* NIST P-256: 32 bytes */
    struct {
        CK_BYTE *shr;       /* Shared secret */
        CK_BYTE pub[70];    /* Allocate extra space for encoding      */
        size_t plen;
        CK_BYTE id;
    } key[] = {
        [0] = { .id = id_base, .shr = NULL, .pub = { 0 }, .plen = 70 },
        [1] = { .id = id_base + 1, .shr = NULL, .pub = { 1 }, .plen = 70 },
    };

    user_login(session);

    for (size_t i=0; i <= 1; i++) {
        key[i].shr = malloc(shr_len);
        assert_non_null(key[i].shr);
        memset(key[i].shr, i, shr_len);

        gen_nistp256(session, key[i].id, key[i].pub, &key[i].plen);
    }

    ecdh1_derive(session, key[0].id, key[1].pub, key[1].plen, key[0].shr, shr_len, kdf);
    ecdh1_derive(session, key[1].id, key[0].pub, key[0].plen, key[1].shr, shr_len, kdf);

    assert(memcmp(key[0].shr, key[1].shr, shr_len) == 0);

    free(key[0].shr);
    free(key[1].shr);
}

static void test_ecc_derive_nist_p256_templ_none(void **state) {
    /* The CKD_NONE generates a shared secrets of 32 bytes when using
     * a P-256 curve. */
    test_ecc_derive_nist_p256_templ(state, 0, CKD_NULL, 32);
}

#if (OPENSSL_VERSION_NUMBER >= 0x30000000)
static void test_ecc_derive_nist_p256_templ_sha1(void **state) {
    /* The KDF can generate shared secrets of arbitrary length.
     * Demonstrate that by generating 50 bytes, which is not divisble
     * by the 32 bytes a P-256 point provides or the 20 byte output
     * of SHA1 */
    test_ecc_derive_nist_p256_templ(state, 2, CKD_SHA1_KDF, 50);
}
#endif

/*
 * PKCS#11 3.2 5.18.5: the derived key is a key like any other. A sensitive generic secret derived with
 * CKA_SIGN signs with HMAC, its value isn't revealed, and the MAC is the one of the secret the other
 * side derives.
 */
static void test_ecdh_derived_sensitive_secret_signs(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_BYTE pub[2][70];
    size_t plen[2] = { sizeof(pub[0]), sizeof(pub[1]) };
    CK_BYTE id[2] = { 4, 5 };

    user_login(session);

    gen_nistp256(session, id[0], pub[0], &plen[0]);
    gen_nistp256(session, id[1], pub[1], &plen[1]);

    /* the other side's, readable: Z of P-256 is 32 bytes */
    CK_BYTE z[32];
    ecdh1_derive(session, id[1], pub[0], plen[0], z, sizeof(z), CKD_NULL);

    CK_ATTRIBUTE priv_template[] = {
        ATTR(CKA_CLASS, CKO_PRIVATE_KEY, CK_OBJECT_CLASS),
        ATTR(CKA_ID, id[0], CK_BYTE),
    };
    CK_OBJECT_HANDLE private = CK_INVALID_HANDLE;
    CK_ULONG count = 0;
    CK_RV rv = C_FindObjectsInit(session, priv_template, ARRAY_LEN(priv_template));
    assert_int_equal(rv, CKR_OK);
    rv = C_FindObjects(session, &private, 1, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);
    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_ECDH1_DERIVE_PARAMS params = {
        .kdf = CKD_NULL,
        .ulSharedDataLen = 0,
        .pSharedData = NULL,
        /* skip the DER header */
        .ulPublicDataLen = plen[1] - 2,
        .pPublicData = &pub[1][2],
    };
    CK_MECHANISM mechanism = { CKM_ECDH1_DERIVE, &params, sizeof(params) };
    CK_ATTRIBUTE secret_template[] = {
        ATTR(CKA_CLASS, CKO_SECRET_KEY, CK_OBJECT_CLASS),
        ATTR(CKA_KEY_TYPE, CKK_GENERIC_SECRET, CK_KEY_TYPE),
        ATTR(CKA_TOKEN, CK_FALSE, CK_BBOOL),
        ATTR(CKA_SENSITIVE, CK_TRUE, CK_BBOOL),
        ATTR(CKA_EXTRACTABLE, CK_FALSE, CK_BBOOL),
        ATTR(CKA_SIGN, CK_TRUE, CK_BBOOL),
        ATTR(CKA_VERIFY, CK_TRUE, CK_BBOOL),
        ATTR(CKA_VALUE_LEN, sizeof(z), CK_ULONG),
    };
    CK_OBJECT_HANDLE derived = CK_INVALID_HANDLE;
    rv = C_DeriveKey(session, &mechanism, private, secret_template, ARRAY_LEN(secret_template),
            &derived);
    assert_int_equal(rv, CKR_OK);

    /* its value stays hidden */
    CK_BYTE value[64];
    CK_ATTRIBUTE a = { CKA_VALUE, value, sizeof(value) };
    rv = C_GetAttributeValue(session, derived, &a, 1);
    assert_int_equal(rv, CKR_ATTRIBUTE_SENSITIVE);

    CK_ULONG value_len = 0;
    CK_ATTRIBUTE b = ATTR_VAR(CKA_VALUE_LEN, &value_len, sizeof(value_len));
    rv = C_GetAttributeValue(session, derived, &b, 1);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(value_len, sizeof(z));

    /* and it signs */
    static const CK_BYTE msg[] = "derived key message";
    CK_MECHANISM hmac = { CKM_SHA256_HMAC, NULL, 0 };
    rv = C_SignInit(session, &hmac, derived);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE mac[32];
    CK_ULONG mac_len = sizeof(mac);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, sizeof(msg) - 1, mac, &mac_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(mac_len, sizeof(mac));

    CK_BYTE expected[EVP_MAX_MD_SIZE];
    unsigned int expected_len = 0;
    assert_non_null(HMAC(EVP_sha256(), z, sizeof(z), msg, sizeof(msg) - 1, expected, &expected_len));
    assert_int_equal(expected_len, sizeof(mac));
    assert_memory_equal(mac, expected, sizeof(mac));

    rv = C_VerifyInit(session, &hmac, derived);
    assert_int_equal(rv, CKR_OK);
    rv = C_Verify(session, (CK_BYTE_PTR)msg, sizeof(msg) - 1, mac, mac_len);
    assert_int_equal(rv, CKR_OK);

    rv = C_DestroyObject(session, derived);
    assert_int_equal(rv, CKR_OK);
}

int main() {

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_ecc_derive_nist_p256_templ_none,
                                        test_setup, test_teardown),
#if (OPENSSL_VERSION_NUMBER >= 0x30000000)
        cmocka_unit_test_setup_teardown(test_ecc_derive_nist_p256_templ_sha1,
                                        test_setup, test_teardown),
#endif
        cmocka_unit_test_setup_teardown(test_ecdh_derived_sensitive_secret_signs,
                                        test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
