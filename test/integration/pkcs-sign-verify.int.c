/* SPDX-License-Identifier: BSD-2-Clause */

#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>

#include "largebin.h"
#include "test.h"
/*
* This HMAC key is static in the fixtures folder.
*/
static const unsigned char hmac_key[] = {
   0x30, 0x33, 0x33, 0x36, 0x61, 0x61, 0x37, 0x39,
   0x34, 0x35, 0x61, 0x33, 0x63, 0x61, 0x64, 0x65,
   0x63, 0x33, 0x63, 0x62, 0x64, 0x63, 0x36, 0x65,
   0x37, 0x39, 0x30, 0x34, 0x33, 0x62, 0x35, 0x62
};

struct test_info {
    CK_SESSION_HANDLE handle;
    CK_SLOT_ID slot_id;
};

static test_info *test_info_new(void) {

    test_info *ti = calloc(1, sizeof(*ti));
    assert_non_null(ti);

    /* get the slots */
    CK_SLOT_ID slots[6];
    CK_ULONG count = ARRAY_LEN(slots);
    CK_RV rv = C_GetSlotList(true, slots, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, TOKEN_COUNT);

    ti->slot_id = slots[0];

    return ti;
}

static int test_setup(void **state) {

    test_info *ti = test_info_new();

    CK_RV rv = C_OpenSession(ti->slot_id, CKF_SERIAL_SESSION, NULL,
            NULL, &ti->handle);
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

/*
 * Test that we can do a CKM_RSA_PKCS mechanism signature.
 *
 * This signature type will require an ASN1 digestinfo structure
 * to be populated, and then passed to the C_Sign().
 *
 * More information on the Digest Info structure can be found:
 *   - https://tools.ietf.org/html/rfc3447
 *
 * In short, its;
 *   DigestInfo ::= SEQUENCE {
 *     digestAlgorithm AlgorithmIdentifier,
 *     digest OCTET STRING
 *   }
 *
 * The nice part is the note specification has the ASN1 header you can just
 * append the hash too, so we do this:
 *
 * SHA-256: (0x)30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00
 *              04 20 || H.
 *
 * We'll use SHA256 since the simulator supports it, we can then use
 * the CKM_SHA256_RSA_PKCS mechanism (which should go to tpm_sign
 * and the results should match.
 */

/*
 * The message to sign.
 */
static const CK_BYTE _data[] = { 'F', 'O', 'O', ' ', 'B', 'A', 'R' };

/*
 * The hash of the message to sign computed externally.
 */
static const CK_BYTE _data_hash_sha256[] = {
    0x8d, 0x35, 0xc9, 0x7b, 0xcd,
    0x90, 0x2b, 0x96, 0xd1, 0xb5, 0x51, 0x74, 0x1b, 0xbe, 0x8a, 0x7f, 0x50,
    0xbb, 0x5a, 0x69, 0x0b, 0x4d, 0x02, 0x25, 0x48, 0x2e, 0xaa, 0x63, 0xdb,
    0xfb, 0x9d, 0xed
};

static const CK_BYTE _data_hash_sha512[] = {
  0xcf, 0x4a, 0xca, 0x20, 0x77, 0xda, 0x02, 0xe6, 0x56, 0xc5, 0xe5, 0xed,
  0x26, 0xd7, 0x81, 0x6b, 0xfc, 0x20, 0x2f, 0x7d, 0x40, 0xfe, 0x01, 0x27,
  0x5f, 0x62, 0xd4, 0x91, 0x18, 0xa3, 0xbc, 0x5b, 0x20, 0xef, 0x94, 0x27,
  0x24, 0xfc, 0x35, 0xb6, 0x67, 0x37, 0xbd, 0xec, 0x26, 0x28, 0x33, 0xc7,
  0x49, 0xfd, 0xa9, 0x95, 0x54, 0x63, 0xc7, 0x55, 0xe9, 0x1a, 0x27, 0xc3,
  0x8d, 0xda, 0x9e, 0xfb
};

static void test_sign_verify_CKM_RSA_PKCS_sha256(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &key_class, sizeof(key_class) }, {
            CKA_KEY_TYPE, &key_type, sizeof(key_type) }, };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /*
     * Now that we have a key for sign, build up what we need to sign,
     * which is the ASN1 digest info for CKM_RSA_PKCS
     */
    CK_MECHANISM mech = { .mechanism =  CKM_RSA_PKCS };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    /* 19 byte ASN1 header + sha256 32 byte size */
    CK_BYTE digest_info[19 + sizeof(_data_hash_sha256)] = {
        /* 19 byte ASN1 structure from the IETF rfc3447 for SHA256*/
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,

        /* the hash bytes, 0 them out */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, };

    memcpy(&digest_info[19], _data_hash_sha256, sizeof(_data_hash_sha256));

    CK_BYTE ckm_rsa_pkcs_sig[4096];
    CK_ULONG ckm_rsa_pkcs_siglen = sizeof(ckm_rsa_pkcs_sig);

    rv = C_Sign(session, digest_info, sizeof(digest_info), ckm_rsa_pkcs_sig,
            &ckm_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);

    /*
     * OK now internally hash/sign the data via CKM_SHA256_RSA_PKCS
     */
    mech.mechanism = CKM_SHA256_RSA_PKCS;
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE ckm_sha256_rsa_pkcs_sig[4096];
    CK_ULONG ckm_sha256_rsa_pkcs_siglen = sizeof(ckm_rsa_pkcs_sig);

    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, &ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);

    assert_int_equal(ckm_sha256_rsa_pkcs_siglen, ckm_rsa_pkcs_siglen);


    assert_memory_equal(ckm_sha256_rsa_pkcs_sig, ckm_rsa_pkcs_sig,
            ckm_sha256_rsa_pkcs_siglen);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_RSA_PKCS_5_2_returns(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &key_class, sizeof(key_class) }, {
            CKA_KEY_TYPE, &key_type, sizeof(key_type) }, };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key */
    unsigned long count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /*
     * Now that we have a key for sign, build up what we need to sign,
     * which is the ASN1 digest info for CKM_RSA_PKCS
     */
    CK_MECHANISM mech = { .mechanism =  CKM_RSA_PKCS };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    /* 19 byte ASN1 header + sha256 32 byte size */
    unsigned char digest_info[19 + sizeof(_data_hash_sha256)] = {
        /* 19 byte ASN1 structure from the IETF rfc3447 for SHA256*/
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,

        /* the hash bytes, 0 them out */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, };

    memcpy(&digest_info[19], _data_hash_sha256, sizeof(_data_hash_sha256));

    unsigned char ckm_rsa_pkcs_sig[4096];
    unsigned long ckm_rsa_pkcs_siglen = sizeof(ckm_rsa_pkcs_sig);

    /* NULL size */
    CK_ULONG tmp = 42;
    rv = C_Sign(session, digest_info, sizeof(digest_info), NULL,
            &tmp);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(tmp, 256);

    /* CKR_BUFFER_TOO_SMALL */
    tmp = 42;
    rv = C_Sign(session, digest_info, sizeof(digest_info), ckm_rsa_pkcs_sig,
            &tmp);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);
    assert_int_equal(tmp, 256);

    /* OK */
    rv = C_Sign(session, digest_info, sizeof(digest_info), ckm_rsa_pkcs_sig,
            &ckm_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);

    /*
     * OK now internally hash/sign the data via CKM_SHA256_RSA_PKCS
     */
    mech.mechanism = CKM_SHA256_RSA_PKCS;
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    unsigned char ckm_sha256_rsa_pkcs_sig[4096];
    unsigned long ckm_sha256_rsa_pkcs_siglen = sizeof(ckm_rsa_pkcs_sig);

    rv = C_Sign(session, (unsigned char *) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, &ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);

    assert_int_equal(ckm_sha256_rsa_pkcs_siglen, ckm_rsa_pkcs_siglen);

    assert_memory_equal(ckm_sha256_rsa_pkcs_sig, ckm_rsa_pkcs_sig,
            ckm_sha256_rsa_pkcs_siglen);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (unsigned char *) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);
}

/*
 * Verify that using a non-tpm supported SHA algorithm works. The Simulator
 * by default only goes to SHA384, so use SHA512.
 *
 * It uses CKM_RSA_PKCS and CKM_SHA512_RSA_PKCS to verify that
 * they match.
 *
 * This uses CKM_RSA_PKCS which means that the host application
 * builds out the RSA_PKCS v1.5 signing structure as defined in
 * https://www.ietf.org/rfc/rfc3447.txt
 */
static void test_sign_verify_CKM_RSA_PKCS_sha512(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /*
     * Now that we have a key for sign, build up what we need to sign,
     * which is the ASN1 digest info for CKM_RSA_PKCS
     */
    CK_MECHANISM mech = { .mechanism = CKM_RSA_PKCS };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    /* 19 byte ASN1 header + sha512 64 byte size */
    CK_BYTE digest_info[19 + sizeof(_data_hash_sha512)] = {
        /* https://www.ietf.org/rfc/rfc3447.txt
         * Page 42
         * 19 byte ASN1 structure from the IETF rfc3447 for SHA512
         */
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,

        /* the hash bytes (64 of them), 0 them out */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 16 */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 32 */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 48 */
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, /* 64 */
    };

    memcpy(&digest_info[19], _data_hash_sha512, sizeof(_data_hash_sha512));

    CK_BYTE ckm_rsa_pkcs_sig[4096];
    CK_ULONG ckm_rsa_pkcs_siglen = sizeof(ckm_rsa_pkcs_sig);

    rv = C_Sign(session, digest_info, sizeof(digest_info), ckm_rsa_pkcs_sig,
            &ckm_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);

    /*
     * OK now internally hash/sign the data via CKM_SHA512_RSA_PKCS
     */
    mech.mechanism = CKM_SHA512_RSA_PKCS;
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE ckm_sha512_rsa_pkcs_sig[4096];
    CK_ULONG ckm_sha512_rsa_pkcs_siglen = sizeof(ckm_rsa_pkcs_sig);

    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha512_rsa_pkcs_sig, &ckm_sha512_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);

    assert_int_equal(ckm_sha512_rsa_pkcs_siglen, ckm_rsa_pkcs_siglen);

    assert_memory_equal(ckm_sha512_rsa_pkcs_sig, ckm_rsa_pkcs_sig,
            ckm_sha512_rsa_pkcs_siglen);
}

static void test_sign_verify_CKM_ECDSA(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_HANDLE pubkey;
    CK_OBJECT_HANDLE privkey;

    user_login(session);

    get_keypair(session, CKK_EC, &pubkey, &privkey);

    /* verify that we can use it via a sign operation */
    CK_MECHANISM mech = { .mechanism = CKM_ECDSA };
    CK_RV rv = C_SignInit(session, &mech, privkey);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[1024];

    /*
     * echo -n 'my foo msg' | openssl sha256 | cut -d' ' -f 2-2 | xxd -r -p | xxd -i
     */
    CK_BYTE sha256_msg_hash[] = {
        0xcd, 0xd8, 0x92, 0x1d, 0xf0, 0xcd, 0x29, 0xba, 0x4b, 0x8b, 0x87, 0x12,
        0x15, 0x07, 0x46, 0xdf, 0xb1, 0x91, 0x50, 0x81, 0xf7, 0xd4, 0x9b, 0xd5,
        0x67, 0x58, 0xae, 0x5a, 0xa3, 0x2e, 0x47, 0x0d
    };

    CK_ULONG siglen = 0;

    /* Call C_Sign for size */
    rv = C_Sign(session, sha256_msg_hash, sizeof(sha256_msg_hash), NULL,
            &siglen);
    assert_int_equal(rv, CKR_OK);
    /* The signature comes back as R + S parts of the signature.
     * R + S is 2 times the curve size in bytes (so 64 for P256)
     */
    assert_int_equal(siglen, 64);
    CK_ULONG tmp_len = siglen;

    rv = C_Sign(session, sha256_msg_hash, sizeof(sha256_msg_hash), sig,
            &siglen);
    assert_int_equal(rv, CKR_OK);
    /* the actual siglength may be smaller than the previously reported siglen */
    assert_true(siglen >= 1);
    assert_true(siglen <= tmp_len);

    /* try the public key verification */
    rv = C_VerifyInit(session, &mech, pubkey);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, sha256_msg_hash, sizeof(sha256_msg_hash),
            sig, siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_ECDSA_SHA1(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_EC;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an EC key */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_ECDSA_SHA1 };

    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE ckm_ecdsa_sha1_sig[4096];
    CK_ULONG ckm_ecdsa_sha1_siglen = 0;

    /* Call C_Sign for Size */
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            NULL, &ckm_ecdsa_sha1_siglen);
    assert_int_equal(rv, CKR_OK);
    assert_int_not_equal(ckm_ecdsa_sha1_siglen, 0);

    CK_ULONG tmp_len = ckm_ecdsa_sha1_siglen;
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha1_sig, &ckm_ecdsa_sha1_siglen);
    assert_int_equal(rv, CKR_OK);
    /* actual size must not be larger than previously indicated */
    assert_true(ckm_ecdsa_sha1_siglen >= 1);
    assert_true(ckm_ecdsa_sha1_siglen <= tmp_len);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha1_sig, ckm_ecdsa_sha1_siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_ECDSA_SHA256(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_EC;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an EC key */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_ECDSA_SHA256 };

    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE ckm_ecdsa_sha256_sig[4096];
    CK_ULONG ckm_ecdsa_sha256_siglen = 0;

    /* Call C_Sign for Size */
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            NULL, &ckm_ecdsa_sha256_siglen);
    assert_int_equal(rv, CKR_OK);
    assert_int_not_equal(ckm_ecdsa_sha256_siglen, 0);

    CK_ULONG tmp_len = ckm_ecdsa_sha256_siglen;
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha256_sig, &ckm_ecdsa_sha256_siglen);
    assert_int_equal(rv, CKR_OK);
    /* actual size must not be larger than previously indicated */
    assert_true(ckm_ecdsa_sha256_siglen >= 1);
    assert_true(ckm_ecdsa_sha256_siglen <= tmp_len);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha256_sig, ckm_ecdsa_sha256_siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_ECDSA_SHA384(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_EC;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an EC key */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_ECDSA_SHA256 };

    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE ckm_ecdsa_sha384_sig[4096];
    CK_ULONG ckm_ecdsa_sha384_siglen = 0;

    /* Call C_Sign for Size */
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            NULL, &ckm_ecdsa_sha384_siglen);
    assert_int_equal(rv, CKR_OK);
    assert_int_not_equal(ckm_ecdsa_sha384_siglen, 0);

    CK_ULONG tmp_len = ckm_ecdsa_sha384_siglen;
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha384_sig, &ckm_ecdsa_sha384_siglen);
    assert_int_equal(rv, CKR_OK);
    /* actual size must not be larger than previously indicated */
    assert_true(ckm_ecdsa_sha384_siglen >= 1);
    assert_true(ckm_ecdsa_sha384_siglen <= tmp_len);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha384_sig, ckm_ecdsa_sha384_siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_ECDSA_SHA512(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_EC;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an EC key */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_ECDSA_SHA256 };

    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE ckm_ecdsa_sha512_sig[4096];
    CK_ULONG ckm_ecdsa_sha512_siglen = 0;

    /* Call C_Sign for Size */
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            NULL, &ckm_ecdsa_sha512_siglen);
    assert_int_equal(rv, CKR_OK);
    assert_int_not_equal(ckm_ecdsa_sha512_siglen, 0);

    CK_ULONG tmp_len = ckm_ecdsa_sha512_siglen;
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha512_sig, &ckm_ecdsa_sha512_siglen);
    assert_int_equal(rv, CKR_OK);
    /* actual size must not be larger than previously indicated */
    assert_true(ckm_ecdsa_sha512_siglen >= 1);
    assert_true(ckm_ecdsa_sha512_siglen <= tmp_len);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_ecdsa_sha512_sig, ckm_ecdsa_sha512_siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_pss(CK_SESSION_HANDLE session,
        CK_OBJECT_HANDLE key[2], CK_MECHANISM_TYPE halg) {

    CK_RSA_PKCS_PSS_PARAMS params = {
        .hashAlg = halg,
    };

    switch (halg) {
    case CKM_SHA_1:
        params.mgf = CKG_MGF1_SHA1;
        params.sLen = 20;
        break;
    case CKM_SHA256:
        params.mgf = CKG_MGF1_SHA256;
        params.sLen = 32;
        break;
    case CKM_SHA384:
        params.mgf = CKG_MGF1_SHA384;
        params.sLen = 48;
        break;
    case CKM_SHA512:
        params.mgf = CKG_MGF1_SHA512;
        params.sLen = 64;
        break;
    default:
        assert_true(0);
    }

    CK_MECHANISM mech = {
        .mechanism = CKM_RSA_PKCS_PSS,
        .pParameter = &params,
        .ulParameterLen = sizeof(params)
    };

    CK_BYTE msg_digest[64];
    memset(msg_digest, 0xAA, params.sLen);

    CK_RV rv = C_SignInit(session, &mech, key[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[4096];
    CK_ULONG siglen = 0;

    /* Call C_Sign for Size */
    rv = C_Sign(session, msg_digest, params.sLen,
            NULL, &siglen);
    assert_int_equal(rv, CKR_OK);
    assert_int_not_equal(siglen, 0);

    CK_ULONG tmp_len = siglen;
    rv = C_Sign(session, msg_digest, params.sLen,
            sig, &siglen);
    assert_int_equal(rv, CKR_OK);
    /* actual size must not be larger than previously indicated */
    assert_true(siglen >= 1);
    assert_true(siglen <= tmp_len);

    rv = C_VerifyInit(session, &mech, key[1]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, msg_digest, params.sLen,
            sig, siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_pss2(CK_SESSION_HANDLE session,
        CK_OBJECT_HANDLE key[2], CK_MECHANISM_TYPE halg) {

    CK_MECHANISM mech = {
        .pParameter = NULL,
        .ulParameterLen = 0
    };

    switch (halg) {
    case CKM_SHA_1:
        mech.mechanism = CKM_SHA1_RSA_PKCS_PSS;
        break;
    case CKM_SHA256:
        mech.mechanism = CKM_SHA256_RSA_PKCS_PSS;
        break;
    case CKM_SHA384:
        mech.mechanism = CKM_SHA384_RSA_PKCS_PSS;
        break;
    case CKM_SHA512:
        mech.mechanism = CKM_SHA512_RSA_PKCS_PSS;
        break;
    default:
        assert_true(0);
    }

    CK_BYTE msg[] = "my message";

    CK_RV rv = C_SignInit(session, &mech, key[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[4096];
    CK_ULONG siglen = 0;

    /* Call C_Sign for Size */
    rv = C_Sign(session, msg, sizeof(msg) - 1,
            NULL, &siglen);
    assert_int_equal(rv, CKR_OK);
    assert_int_not_equal(siglen, 0);

    CK_ULONG tmp_len = siglen;
    rv = C_Sign(session, msg, sizeof(msg) - 1,
            sig, &siglen);
    assert_int_equal(rv, CKR_OK);
    /* actual size must not be larger than previously indicated */
    assert_true(siglen >= 1);
    assert_true(siglen <= tmp_len);

    rv = C_VerifyInit(session, &mech, key[1]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, msg, sizeof(msg) - 1,
            sig, siglen);
    assert_int_equal(rv, CKR_OK);
}


static void test_sign_verify_CKM_RSA_PKCS_PSS(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_BYTE _label[] = "rsa1";

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS,    &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type,  sizeof(key_type)   },
        { CKA_LABEL,    _label,     sizeof(_label) - 1 },
    };

    user_login(session);

    /* Find an RSA Private key */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[2];
    rv = C_FindObjects(session, &objhandles[0], 1, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* Find matching RSA Public key */
    key_class = CKO_PUBLIC_KEY;
    rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjects(session, &objhandles[1], 1, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    test_pss(session, objhandles, CKM_SHA256);
    test_pss2(session, objhandles, CKM_SHA256);

    test_pss(session, objhandles, CKM_SHA384);
    test_pss2(session, objhandles, CKM_SHA384);

    test_pss(session, objhandles, CKM_SHA512);
    test_pss2(session, objhandles, CKM_SHA512);
}

static void test_double_sign_call_for_size_SHA256(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &key_class, sizeof(key_class) }, {
            CKA_KEY_TYPE, &key_type, sizeof(key_type) }, };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key */
    unsigned long count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* initialize a signing operation */
    CK_MECHANISM mech = { .mechanism = CKM_SHA256_RSA_PKCS };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[4096];
    CK_ULONG siglen = 0;

    CK_BYTE_PTR msg=(unsigned char *)"my very cool message";

    /* get the size of the buffer for a sign */
    rv = C_Sign(session, msg, sizeof(msg), NULL,
            &siglen);
    assert_int_equal(rv, CKR_OK);
    assert_true(siglen > 0);

    /* Fail again on a size too small buffer CKR_BUFFER_TOO_SMALL case */
    CK_ULONG toosmallsiglen = siglen - 1;
    rv = C_Sign(session, msg, sizeof(msg), sig,
            &toosmallsiglen);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);

    rv = C_Sign(session, msg, sizeof(msg), sig,
            &siglen);
    assert_int_equal(rv, CKR_OK);

}

static void test_double_sign_call_for_size_SHA512(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &key_class, sizeof(key_class) }, {
            CKA_KEY_TYPE, &key_type, sizeof(key_type) }, };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key */
    unsigned long count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* initialize a signing operation */
    CK_MECHANISM mech = { .mechanism = CKM_SHA512_RSA_PKCS };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[4096];
    CK_ULONG siglen = 0;

    CK_BYTE_PTR msg=(unsigned char *)"my very cool message";

    /* get the size of the buffer for a sign */
    rv = C_Sign(session, msg, sizeof(msg), NULL,
            &siglen);
    assert_int_equal(rv, CKR_OK);
    assert_true(siglen > 0);

    /* Fail again on a size too small buffer CKR_BUFFER_TOO_SMALL case */
    CK_ULONG toosmallsiglen = siglen - 1;
    rv = C_Sign(session, msg, sizeof(msg), sig,
            &toosmallsiglen);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);

    rv = C_Sign(session, msg, sizeof(msg), sig,
            &siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_double_sign_final_call_for_size_SHA256(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &key_class, sizeof(key_class) }, {
            CKA_KEY_TYPE, &key_type, sizeof(key_type) }, };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key */
    unsigned long count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* initialize a signing operation */
    CK_MECHANISM mech = { .mechanism = CKM_SHA256_RSA_PKCS };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[4096];
    CK_BYTE_PTR msg=(unsigned char *)"my very cool message";

    rv = C_SignUpdate(session, msg, sizeof(msg));
    assert_int_equal(rv, CKR_OK);

    /* get the size of the buffer for a sign */
    CK_ULONG siglen = 0;
    rv = C_SignFinal(session, NULL, &siglen);
    assert_int_equal(rv, CKR_OK);

    /* Fail again on a size too small buffer CKR_BUFFER_TOO_SMALL case */
    CK_ULONG toosmallsiglen = siglen - 1;
    rv = C_SignFinal(session, sig,
            &toosmallsiglen);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);

    rv = C_SignFinal(session, sig, &siglen);
    assert_int_equal(rv, CKR_OK);
}

/*
 * C_SignUpdate, then C_SignFinal for its length (a NULL buffer, or too small a one), then
 * C_SignFinal: S32 5.2 has the query leave the operation as it was, so the signature is over what
 * C_SignUpdate fed, which C_Verify checks.
 */
static void sign_final_query_verified(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE type,
        CK_KEY_TYPE key_type, CK_BYTE_PTR msg, CK_ULONG msg_len, bool too_small) {

    CK_OBJECT_HANDLE pub = CK_INVALID_HANDLE;
    CK_OBJECT_HANDLE priv = CK_INVALID_HANDLE;
    get_keypair(session, key_type, &pub, &priv);

    CK_MECHANISM mech = { type, NULL, 0 };
    assert_true(msg_len > 10);

    CK_RV rv = C_SignInit(session, &mech, priv);
    assert_int_equal(rv, CKR_OK);

    /* in two parts, a multi-part signature */
    rv = C_SignUpdate(session, msg, 10);
    assert_int_equal(rv, CKR_OK);
    rv = C_SignUpdate(session, msg + 10, msg_len - 10);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[1024];
    CK_ULONG sig_len = 0;
    rv = C_SignFinal(session, NULL, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_true(sig_len > 1 && sig_len <= sizeof(sig));

    if (too_small) {
        CK_ULONG small_len = sig_len - 1;
        rv = C_SignFinal(session, sig, &small_len);
        assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);
        assert_int_equal(small_len, sig_len);
    }

    rv = C_SignFinal(session, sig, &sig_len);
    assert_int_equal(rv, CKR_OK);

    rv = C_VerifyInit(session, &mech, pub);
    assert_int_equal(rv, CKR_OK);
    rv = C_Verify(session, msg, msg_len, sig, sig_len);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_final_length_query_after_update(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_BYTE msg[] = "the data C_SignUpdate fed, and only it";

    sign_final_query_verified(session, CKM_ECDSA_SHA256, CKK_EC, msg, sizeof(msg), false);
    sign_final_query_verified(session, CKM_ECDSA_SHA256, CKK_EC, msg, sizeof(msg), true);
    sign_final_query_verified(session, CKM_SHA256_RSA_PKCS, CKK_RSA, msg, sizeof(msg), false);
    sign_final_query_verified(session, CKM_SHA256_RSA_PKCS, CKK_RSA, msg, sizeof(msg), true);

    /* a mechanism that collects the data, here a SHA-256 sized value, which the query kept already */
    CK_BYTE hash[32];
    memset(hash, 0x5a, sizeof(hash));
    sign_final_query_verified(session, CKM_ECDSA, CKK_EC, hash, sizeof(hash), true);
}

static void test_double_sign_final_call_for_size_SHA512(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = { { CKA_CLASS, &key_class, sizeof(key_class) }, {
            CKA_KEY_TYPE, &key_type, sizeof(key_type) }, };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key */
    unsigned long count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* initialize a signing operation */
    CK_MECHANISM mech = { .mechanism = CKM_SHA512_RSA_PKCS };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE sig[4096];
    CK_BYTE_PTR msg=(unsigned char *)"my very cool message";

    rv = C_SignUpdate(session, msg, sizeof(msg));
    assert_int_equal(rv, CKR_OK);

    /* get the size of the buffer for a sign */
    CK_ULONG siglen = 0;
    rv = C_SignFinal(session, NULL, &siglen);
    assert_int_equal(rv, CKR_OK);

    /* Fail again on a size too small buffer CKR_BUFFER_TOO_SMALL case */
    CK_ULONG toosmallsiglen = siglen - 1;
    rv = C_SignFinal(session, sig,
            &toosmallsiglen);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);

    rv = C_SignFinal(session, sig, &siglen);
    assert_int_equal(rv, CKR_OK);
}

static void verify(EVP_PKEY *pkey, CK_BYTE_PTR msg, CK_ULONG msg_len, CK_BYTE_PTR sig, CK_ULONG sig_len) {

    EVP_MD_CTX *ctx = EVP_MD_CTX_create();
    const EVP_MD* md = EVP_get_digestbyname("SHA256");
    assert_non_null(md);

    int rc = EVP_DigestInit_ex(ctx, md, NULL);
    assert_int_equal(rc, 1);

    rc = EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey);
    assert_int_equal(rc, 1);

    rc = EVP_DigestVerifyUpdate(ctx, msg, msg_len);
    assert_int_equal(rc, 1);

    rc = EVP_DigestVerifyFinal(ctx, sig, sig_len);
    assert_int_equal(rc, 1);

    EVP_MD_CTX_destroy(ctx);
}

static void test_sign_verify_public(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_HANDLE priv_handle;
    CK_OBJECT_HANDLE pub_handle;

    user_login(session);

    get_keypair(session, CKK_RSA, &pub_handle, &priv_handle);

    /*
     * Now that we have a key for sign, build up what we need to sign,
     * which is the ASN1 digest info for CKM_RSA_PKCS
     */
    CK_MECHANISM mech = { .mechanism =  CKM_SHA256_RSA_PKCS };
    CK_RV rv = C_SignInit(session, &mech, priv_handle);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE msg[] = "my foo msg";
    CK_BYTE sig[1024];
    CK_ULONG siglen = sizeof(sig);

    rv = C_Sign(session, msg, sizeof(msg) - 1, sig,
            &siglen);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(siglen, 256);

    /* build an OSSL RSA key from parts */
    CK_BYTE _tmp_bufs[3][1024];
    CK_ATTRIBUTE attrs[] = {
        { .type = CKA_KEY_TYPE,        .ulValueLen = sizeof(_tmp_bufs[0]), .pValue = &_tmp_bufs[0] },
        { .type = CKA_PUBLIC_EXPONENT, .ulValueLen = sizeof(_tmp_bufs[0]), .pValue = &_tmp_bufs[1] },
        { .type = CKA_MODULUS,         .ulValueLen = sizeof(_tmp_bufs[1]), .pValue = &_tmp_bufs[2] },
    };

    rv = C_GetAttributeValue(session, pub_handle, attrs, ARRAY_LEN(attrs));
    assert_int_equal(rv, CKR_OK);

    CK_KEY_TYPE key_type = CKA_KEY_TYPE_BAD;
    rv = attr_CK_KEY_TYPE(&attrs[0], &key_type);
    assert_int_equal(rv, CKR_OK);

    EVP_PKEY *pkey = NULL;
    attr_list *l = attr_list_new();

    bool res = attr_list_add_int(l, CKA_KEY_TYPE, key_type);
    assert_true(res);

    res = attr_list_add_buf(l, attrs[1].type, attrs[1].pValue, attrs[1].ulValueLen);
    assert_true(res);

    res = attr_list_add_buf(l, attrs[2].type, attrs[2].pValue, attrs[2].ulValueLen);
    assert_true(res);

    rv = ssl_util_attrs_to_evp(l, &pkey);
    assert_int_equal(rv, CKR_OK);
    attr_list_free(l);

    verify(pkey, msg, sizeof(msg) - 1, sig, siglen);
    EVP_PKEY_free(pkey);
}

static void test_sign_verify_context_specific_good(void **state) {

    static CK_BBOOL _true = CK_TRUE;

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_ALWAYS_AUTHENTICATE, &_true, sizeof(_true) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    /* Find an RSA key w/CKA_ALWAYS_AUTHENTICATE set */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* context specific require C_Login(USER) before */
    context_login_expects(session, CKR_USER_NOT_LOGGED_IN);

    user_login(session);

    CK_MECHANISM mech = { .mechanism =  CKM_SHA256_RSA_PKCS };
    /*
     * OK now internally hash/sign the data via CKM_SHA256_RSA_PKCS
     */
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE ckm_sha256_rsa_pkcs_sig[4096];
    CK_ULONG ckm_sha256_rsa_pkcs_siglen = sizeof(ckm_sha256_rsa_pkcs_sig);

    /* this should fail with CKR_USER_NOT_LOGGED_IN */
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, &ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    /*
     * and, as any error but CKR_BUFFER_TOO_SMALL, it ended the operation (PKCS#11 3.2 5.13.2): there is
     * nothing left to sign with, nor an operation for a context-specific login
     */
    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, &ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);
    context_login_expects(session, CKR_OPERATION_NOT_INITIALIZED);

    /* the context-specific login comes after the init, before the call that uses the key */
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    /* bad pin should fail */
    context_login_bad_pin(session);

    /* finally logged in, should work */
    context_login(session);

    rv = C_Sign(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, &ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    /* this should fail, and end the operation */
    rv = C_Verify(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    context_login(session);
    rv = C_Verify(session, (CK_BYTE_PTR ) _data, sizeof(_data),
            ckm_sha256_rsa_pkcs_sig, ckm_sha256_rsa_pkcs_siglen);
    assert_int_equal(rv, CKR_OK);
}

static void test_cert_no_good(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    CK_OBJECT_CLASS obj_class = CKO_CERTIFICATE;
    CK_KEY_TYPE cert_type = CKC_X_509;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &obj_class, sizeof(obj_class)  },
        { CKA_CERTIFICATE_TYPE, &cert_type, sizeof(cert_type) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    /* Find a cert */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    /* you cant do a sign without logging in */
    user_login(session);

    CK_MECHANISM mech = { .mechanism =  CKM_SHA256_RSA_PKCS };

    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_KEY_HANDLE_INVALID);

    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_SHA256_HMAC(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_BYTE label[] = "hmac0";

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_SHA256_HMAC;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_LABEL, &label, sizeof(label) - 1 },
    };

       /* FIND A generic key for HMAC */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_SHA256_HMAC };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    const CK_BYTE_PTR msg = (typeof(msg))"Hello World This is my message to HMAC";
    CK_ULONG msg_len = strlen((const char *)msg);
    CK_BYTE sig[32] = { 0 };
    CK_ULONG sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, msg_len, sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR)msg, msg_len, sig, sig_len);
    assert_int_equal(rv, CKR_OK);
    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);
}

static void ossl_verify_hmac_sig(const unsigned char *hmac_key, size_t hmac_key_len,
        const EVP_MD *md,
        const CK_BYTE_PTR msg, CK_ULONG msg_len,
        CK_BYTE_PTR sig, CK_ULONG sig_len) {
    EVP_PKEY *ekey = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, hmac_key,
                                   hmac_key_len);
    assert_non_null(ekey);

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    assert_non_null(mdctx);

    int rc = EVP_DigestSignInit(mdctx, NULL, md, NULL, ekey);
    assert_int_equal(rc, 1);

    rc = EVP_DigestSignUpdate(mdctx, msg, msg_len);
    assert_int_equal(rc, 1);

    unsigned char sig2[32] = { 0 };
    size_t sig2_len = sizeof(sig2);
    rc = EVP_DigestSignFinal(mdctx, sig2, &sig2_len);
    assert_int_equal(rc, 1);

    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(ekey);

    assert_int_equal(sig2_len, sig_len);
    assert_memory_equal(sig2, sig, sig2_len);
}

static void test_sign_verify_CKM_SHA256_HMAC_imported(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_BYTE label[] = "imported_hmac_key";

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_LABEL, &label, sizeof(label) - 1 },
    };

       /* FIND A generic key for HMAC */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_SHA256_HMAC };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    const CK_BYTE_PTR msg = (typeof(msg))"Hello World This is my message to HMAC";
    CK_ULONG msg_len = strlen((const char *)msg);
    CK_BYTE sig[32] = { 0 };
    CK_ULONG sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, msg_len, sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);

    /*
     * verify with OpenSSL. We do this here instead of in a script because sign via command line tools
     * like pkcs11-tool is not supported at the moment. However support was added here:
     *   - https://github.com/OpenSC/OpenSC/pull/2385
     */

    ossl_verify_hmac_sig(hmac_key, sizeof(hmac_key),
        EVP_sha256(),
        msg, msg_len,
        sig, sig_len);
}

static void test_sign_verify_CKM_SHA256_HMAC_large(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_BYTE label[] = "hmac0";

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_SHA256_HMAC;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_LABEL, &label, sizeof(label) - 1 },
    };

       /* FIND A generic key for HMAC */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_SHA256_HMAC };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    const CK_BYTE_PTR msg = _large_rand_bin;
    CK_ULONG msg_len = sizeof(_large_rand_bin);
    CK_BYTE sig[32] = { 0 };
    CK_ULONG sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, msg_len, sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR)msg, msg_len, sig, sig_len);
    assert_int_equal(rv, CKR_OK);

    /* Try 5.2 style returns */
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_SignUpdate(session, (CK_BYTE_PTR)msg, msg_len);
    assert_int_equal(rv, CKR_OK);

    sig_len = 0;
    rv = C_SignFinal(session, NULL, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_SignFinal(session, sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    sig_len = 0;
    rv = C_Sign(session, (CK_BYTE_PTR)msg, msg_len, NULL, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_Sign(session, (CK_BYTE_PTR)msg, msg_len, sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR)msg, msg_len, sig, sig_len);
    assert_int_equal(rv, CKR_OK);

    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_SHA256_HMAC_imported_large(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_BYTE label[] = "imported_hmac_key";

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_LABEL, &label, sizeof(label) - 1 },
    };

       /* FIND A generic key for HMAC */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_SHA256_HMAC };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    const CK_BYTE_PTR msg = _large_rand_bin;
    CK_ULONG msg_len = sizeof(_large_rand_bin);
    CK_BYTE sig[32] = { 0 };
    CK_ULONG sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, msg_len, sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 32);

    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);

    ossl_verify_hmac_sig(hmac_key, sizeof(hmac_key),
        EVP_sha256(),
        msg, msg_len,
        sig, sig_len);
}

static void test_sign_verify_CKM_SHA_1_HMAC(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

       /* FIND A generic key for HMAC */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_SHA_1_HMAC };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    const char *msg = "Hello World This is my message to HMAC";
    CK_BYTE sig[20] = { 0 };
    CK_ULONG sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, (CK_ULONG)strlen(msg), sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 20);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR)msg, (CK_ULONG)strlen(msg), sig, sig_len);
    assert_int_equal(rv, CKR_OK);
    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_SHA384_HMAC(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

       /* FIND A generic key for HMAC */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_SHA384_HMAC };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    const char *msg = "Hello World This is my message to HMAC";
    CK_BYTE sig[48] = { 0 };
    CK_ULONG sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, (CK_ULONG)strlen(msg), sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 48);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR)msg, (CK_ULONG)strlen(msg), sig, sig_len);
    assert_int_equal(rv, CKR_OK);
    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_verify_CKM_SHA512_HMAC(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };

       /* FIND A generic key for HMAC */
    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { .mechanism = CKM_SHA512_HMAC };
    rv = C_SignInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    const char *msg = "Hello World This is my message to HMAC";
    CK_BYTE sig[64] = { 0 };
    CK_ULONG sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)msg, (CK_ULONG)strlen(msg), sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 64);

    rv = C_VerifyInit(session, &mech, objhandles[0]);
    assert_int_equal(rv, CKR_OK);

    rv = C_Verify(session, (CK_BYTE_PTR)msg, (CK_ULONG)strlen(msg), sig, sig_len);
    assert_int_equal(rv, CKR_OK);
    rv = C_Logout(session);
    assert_int_equal(rv, CKR_OK);
}

/*
 * A token RSA key pair, made in a read-write session, whose private key has CKA_SIGN_RECOVER and
 * CKA_ALWAYS_AUTHENTICATE as asked. The public key has CKA_VERIFY_RECOVER as CKA_SIGN_RECOVER, as
 * NSS asks of a mechanism with CKF_VERIFY_RECOVER.
 */
static void sign_recover_keypair_ex(CK_SESSION_HANDLE session, CK_BBOOL sign_recover,
        CK_BBOOL always_auth, CK_OBJECT_HANDLE *pubkey, CK_OBJECT_HANDLE *privkey) {

    CK_BBOOL ck_true = CK_TRUE;
    CK_UTF8CHAR label[] = "sign-recover";

    CK_ATTRIBUTE pub[] = {
        ADD_ATTR_BASE(CKA_TOKEN,   ck_true),
        ADD_ATTR_BASE(CKA_PRIVATE, ck_true),
        ADD_ATTR_BASE(CKA_VERIFY,  ck_true),
        ADD_ATTR_BASE(CKA_ENCRYPT, ck_true),
        ADD_ATTR_STR(CKA_LABEL, label),
        ADD_ATTR_BASE(CKA_VERIFY_RECOVER, sign_recover),
    };

    CK_ATTRIBUTE priv[] = {
        ADD_ATTR_BASE(CKA_SIGN,    ck_true),
        ADD_ATTR_BASE(CKA_DECRYPT, ck_true),
        ADD_ATTR_BASE(CKA_PRIVATE, ck_true),
        ADD_ATTR_BASE(CKA_TOKEN,   ck_true),
        ADD_ATTR_STR(CKA_LABEL, label),
        ADD_ATTR_BASE(CKA_SIGN_RECOVER, sign_recover),
        ADD_ATTR_BASE(CKA_ALWAYS_AUTHENTICATE, always_auth),
    };

    CK_MECHANISM mech = { CKM_RSA_PKCS_KEY_PAIR_GEN, NULL, 0 };

    CK_RV rv = C_GenerateKeyPair(session, &mech, pub, ARRAY_LEN(pub),
            priv, ARRAY_LEN(priv), pubkey, privkey);
    assert_int_equal(rv, CKR_OK);

    CK_BBOOL got = !sign_recover;
    CK_ATTRIBUTE a = ADD_ATTR_BASE(CKA_SIGN_RECOVER, got);
    rv = C_GetAttributeValue(session, *privkey, &a, 1);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(got, sign_recover);

    got = !sign_recover;
    CK_ATTRIBUTE b = ADD_ATTR_BASE(CKA_VERIFY_RECOVER, got);
    rv = C_GetAttributeValue(session, *pubkey, &b, 1);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(got, sign_recover);
}

static void sign_recover_keypair(CK_SESSION_HANDLE session, CK_BBOOL sign_recover,
        CK_OBJECT_HANDLE *pubkey, CK_OBJECT_HANDLE *privkey) {
    sign_recover_keypair_ex(session, sign_recover, CK_FALSE, pubkey, privkey);
}

static CK_SESSION_HANDLE rw_session(test_info *ti) {

    CK_SESSION_HANDLE session = CK_INVALID_HANDLE;
    CK_RV rv = C_OpenSession(ti->slot_id, CKF_SERIAL_SESSION | CKF_RW_SESSION,
            NULL, NULL, &session);
    assert_int_equal(rv, CKR_OK);

    user_login(session);

    return session;
}

/* C_SignRecover with mech over data, into sig; returns its CK_RV. */
static CK_RV sign_recover_once(CK_SESSION_HANDLE session, CK_MECHANISM_TYPE type, CK_OBJECT_HANDLE key,
        CK_BYTE_PTR data, CK_ULONG data_len, CK_BYTE_PTR sig, CK_ULONG_PTR sig_len) {

    CK_MECHANISM mech = { type, NULL, 0 };
    CK_RV rv = C_SignRecoverInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);

    return C_SignRecover(session, data, data_len, sig, sig_len);
}

/*
 * Whether the TPM does unpadded RSA (TPM2_RSA_Decrypt with the NULL scheme): one restricted to what
 * a FIPS host allows refuses it, and so CKM_RSA_X_509 and CKM_RSA_PKCS over what isn't a DigestInfo.
 */
static bool tpm_does_unpadded_rsa(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE pubkey,
        CK_OBJECT_HANDLE privkey) {

    CK_MECHANISM mech = { CKM_RSA_X_509, NULL, 0 };
    CK_BYTE plain[256] = { 0 };
    plain[255] = 42;
    CK_BYTE cipher[256];
    CK_ULONG cipher_len = sizeof(cipher);

    CK_RV rv = C_EncryptInit(session, &mech, pubkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_Encrypt(session, plain, sizeof(plain), cipher, &cipher_len);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE out[256];
    CK_ULONG out_len = sizeof(out);
    rv = C_DecryptInit(session, &mech, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_Decrypt(session, cipher, cipher_len, out, &out_len);
    if (rv == CKR_FUNCTION_FAILED) {
        return false;
    }
    assert_int_equal(rv, CKR_OK);
    return true;
}

static void test_sign_recover_rsa_pkcs_roundtrip(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = rw_session(ti);

    CK_OBJECT_HANDLE pubkey, privkey;
    sign_recover_keypair(session, CK_TRUE, &pubkey, &privkey);

    /* a DigestInfo is signed with the TPM's RSASSA: the signature C_Sign makes, and any TPM does it */
    CK_BYTE digest_info[19 + sizeof(_data_hash_sha256)] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    };
    memcpy(&digest_info[19], _data_hash_sha256, sizeof(_data_hash_sha256));

    CK_BYTE sig[256];
    CK_ULONG sig_len = sizeof(sig);
    CK_RV rv = sign_recover_once(session, CKM_RSA_PKCS, privkey, digest_info, sizeof(digest_info),
            sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 256);

    CK_BYTE expected[256];
    CK_ULONG expected_len = sizeof(expected);
    CK_MECHANISM sha256 = { CKM_SHA256_RSA_PKCS, NULL, 0 };
    rv = C_SignInit(session, &sha256, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_Sign(session, (CK_BYTE_PTR)_data, sizeof(_data), expected, &expected_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(expected_len, sig_len);
    assert_memory_equal(expected, sig, sig_len);

    CK_MECHANISM mech = { CKM_RSA_PKCS, NULL, 0 };
    CK_BYTE recovered[256];
    CK_ULONG recovered_len = sizeof(recovered);
    rv = C_VerifyRecoverInit(session, &mech, pubkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_VerifyRecover(session, sig, sig_len, recovered, &recovered_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(recovered_len, sizeof(digest_info));
    assert_memory_equal(recovered, digest_info, sizeof(digest_info));

    /* 20 bytes of anything is padded on the host and signed with unpadded RSA */
    CK_BYTE data[20];
    size_t i;
    for (i = 0; i < sizeof(data); i++) {
        data[i] = (CK_BYTE)(0xA0 + i);
    }

    /* the size, then too small a buffer: neither ends the operation */
    rv = C_SignRecoverInit(session, &mech, privkey);
    assert_int_equal(rv, CKR_OK);
    sig_len = 0;
    rv = C_SignRecover(session, data, sizeof(data), NULL, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 256);
    sig_len = 10;
    rv = C_SignRecover(session, data, sizeof(data), sig, &sig_len);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);
    assert_int_equal(sig_len, 256);

    sig_len = sizeof(sig);
    rv = C_SignRecover(session, data, sizeof(data), sig, &sig_len);
    if (rv == CKR_FUNCTION_FAILED && !tpm_does_unpadded_rsa(session, pubkey, privkey)) {
        /* refused as C_Sign refuses it, and the operation is over */
        rv = C_SignRecover(session, data, sizeof(data), sig, &sig_len);
        assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);
        rv = C_DestroyObject(session, privkey);
        assert_int_equal(rv, CKR_OK);
        rv = C_DestroyObject(session, pubkey);
        assert_int_equal(rv, CKR_OK);
        skip();
    }
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 256);

    /* the operation ended */
    rv = C_SignRecover(session, data, sizeof(data), sig, &sig_len);
    assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);

    recovered_len = sizeof(recovered);
    rv = C_VerifyRecoverInit(session, &mech, pubkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_VerifyRecover(session, sig, sig_len, recovered, &recovered_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(recovered_len, sizeof(data));
    assert_memory_equal(recovered, data, sizeof(data));

    /* raw RSA: the data is a number, so it comes back as k bytes, zeros first */
    CK_MECHANISM raw = { CKM_RSA_X_509, NULL, 0 };
    sig_len = sizeof(sig);
    rv = sign_recover_once(session, CKM_RSA_X_509, privkey, data, sizeof(data), sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 256);

    recovered_len = sizeof(recovered);
    rv = C_VerifyRecoverInit(session, &raw, pubkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_VerifyRecover(session, sig, sig_len, recovered, &recovered_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(recovered_len, 256);
    CK_BYTE zeros[256 - sizeof(data)] = { 0 };
    assert_memory_equal(recovered, zeros, sizeof(zeros));
    assert_memory_equal(&recovered[sizeof(zeros)], data, sizeof(data));

    /* more than k-11 bytes for PKCS#1 v1.5, more than k for raw RSA */
    CK_BYTE big[257] = { 0 };
    sig_len = sizeof(sig);
    rv = sign_recover_once(session, CKM_RSA_PKCS, privkey, big, 256 - 10, sig, &sig_len);
    assert_int_equal(rv, CKR_DATA_LEN_RANGE);
    rv = C_SignRecover(session, big, 1, sig, &sig_len);
    assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);
    rv = sign_recover_once(session, CKM_RSA_X_509, privkey, big, sizeof(big), sig, &sig_len);
    assert_int_equal(rv, CKR_DATA_LEN_RANGE);

    /* a NULL mechanism ends it */
    rv = C_SignRecoverInit(session, &mech, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_SignRecoverInit(session, &mech, privkey);
    assert_int_equal(rv, CKR_OPERATION_ACTIVE);
    rv = C_SignRecoverInit(session, NULL, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_SignRecover(session, data, sizeof(data), sig, &sig_len);
    assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);

    rv = C_DestroyObject(session, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_DestroyObject(session, pubkey);
    assert_int_equal(rv, CKR_OK);
}

/*
 * C_VerifyRecover for its length (a NULL buffer, or too small a one), then with a buffer to fit:
 * S32 5.2 has the query leave the operation as it was, so the data comes back from the third call.
 */
static void test_verify_recover_length_query_keeps_operation(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = rw_session(ti);

    CK_OBJECT_HANDLE pubkey, privkey;
    sign_recover_keypair(session, CK_TRUE, &pubkey, &privkey);

    /* a DigestInfo is signed with the TPM's RSASSA, which any TPM does */
    CK_BYTE digest_info[19 + sizeof(_data_hash_sha256)] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    };
    memcpy(&digest_info[19], _data_hash_sha256, sizeof(_data_hash_sha256));

    CK_BYTE sig[256];
    CK_ULONG sig_len = sizeof(sig);
    CK_RV rv = sign_recover_once(session, CKM_RSA_PKCS, privkey, digest_info, sizeof(digest_info),
            sig, &sig_len);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { CKM_RSA_PKCS, NULL, 0 };
    rv = C_VerifyRecoverInit(session, &mech, pubkey);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE recovered[256];
    CK_ULONG recovered_len = 0;
    rv = C_VerifyRecover(session, sig, sig_len, NULL, &recovered_len);
    assert_int_equal(rv, CKR_OK);
    assert_true(recovered_len >= sizeof(digest_info) && recovered_len <= sizeof(recovered));

    recovered_len = sizeof(digest_info) - 1;
    rv = C_VerifyRecover(session, sig, sig_len, recovered, &recovered_len);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);
    assert_int_equal(recovered_len, sizeof(digest_info));

    recovered_len = sizeof(recovered);
    rv = C_VerifyRecover(session, sig, sig_len, recovered, &recovered_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(recovered_len, sizeof(digest_info));
    assert_memory_equal(recovered, digest_info, sizeof(digest_info));

    /* that ended it */
    recovered_len = sizeof(recovered);
    rv = C_VerifyRecover(session, sig, sig_len, recovered, &recovered_len);
    assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);

    /* the key was released: it can be destroyed */
    rv = C_DestroyObject(session, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_DestroyObject(session, pubkey);
    assert_int_equal(rv, CKR_OK);
}

/*
 * A CKA_ALWAYS_AUTHENTICATE key wants its context-specific login, as for C_Sign: the refusal ends the
 * operation, and the login comes after a new init.
 */
static void test_sign_recover_context_specific(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = rw_session(ti);

    CK_OBJECT_HANDLE pubkey, privkey;
    sign_recover_keypair_ex(session, CK_TRUE, CK_TRUE, &pubkey, &privkey);

    CK_BYTE digest_info[19 + sizeof(_data_hash_sha256)] = {
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
        0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
    };
    memcpy(&digest_info[19], _data_hash_sha256, sizeof(_data_hash_sha256));

    CK_BYTE sig[256];
    CK_ULONG sig_len = sizeof(sig);
    CK_RV rv = sign_recover_once(session, CKM_RSA_PKCS, privkey, digest_info, sizeof(digest_info),
            sig, &sig_len);
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    rv = C_SignRecover(session, digest_info, sizeof(digest_info), sig, &sig_len);
    assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);

    CK_MECHANISM rsa_pkcs = { CKM_RSA_PKCS, NULL, 0 };
    rv = C_SignRecoverInit(session, &rsa_pkcs, privkey);
    assert_int_equal(rv, CKR_OK);

    context_login(session);

    rv = C_SignRecover(session, digest_info, sizeof(digest_info), sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(sig_len, 256);

    CK_MECHANISM mech = { CKM_RSA_PKCS, NULL, 0 };
    CK_BYTE recovered[256];
    CK_ULONG recovered_len = sizeof(recovered);
    rv = C_VerifyRecoverInit(session, &mech, pubkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_VerifyRecover(session, sig, sig_len, recovered, &recovered_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(recovered_len, sizeof(digest_info));
    assert_memory_equal(recovered, digest_info, sizeof(digest_info));

    rv = C_DestroyObject(session, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_DestroyObject(session, pubkey);
    assert_int_equal(rv, CKR_OK);
}

/*
 * A call refused for want of the context-specific login of a CKA_ALWAYS_AUTHENTICATE key ends its
 * operation, as any error but CKR_BUFFER_TOO_SMALL does (PKCS#11 3.2 5.13, 5.15): the next C_*Init
 * succeeds, rather than finding the operation still active, in each step of a multi-part operation.
 */
static void test_context_specific_refusal_ends_operation(void **state) {

    static CK_BBOOL _true = CK_TRUE;

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->handle;

    user_login(session);

    CK_OBJECT_CLASS key_class = CKO_PRIVATE_KEY;
    CK_KEY_TYPE key_type = CKK_RSA;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &key_class, sizeof(key_class)  },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_ALWAYS_AUTHENTICATE, &_true, sizeof(_true) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_ULONG count = 0;
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    rv = C_FindObjects(session, &key, 1, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 1);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    CK_MECHANISM mech = { CKM_SHA256_RSA_PKCS, NULL, 0 };
    CK_BYTE sig[4096] = { 0 };
    CK_ULONG sig_len = sizeof(sig);

    /* C_Sign, a length query included */
    rv = C_SignInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);
    rv = C_Sign(session, (CK_BYTE_PTR)_data, sizeof(_data), NULL, &sig_len);
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    /* C_SignUpdate */
    rv = C_SignInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);
    rv = C_SignUpdate(session, (CK_BYTE_PTR)_data, sizeof(_data));
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    /* C_SignFinal */
    rv = C_SignInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);
    sig_len = sizeof(sig);
    rv = C_SignFinal(session, sig, &sig_len);
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    /* C_Verify and C_VerifyFinal */
    rv = C_VerifyInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);
    rv = C_Verify(session, (CK_BYTE_PTR)_data, sizeof(_data), sig, 256);
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    rv = C_VerifyInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);
    rv = C_VerifyFinal(session, sig, 256);
    assert_int_equal(rv, CKR_USER_NOT_LOGGED_IN);

    /* each refusal ended its operation: none is left for a context-specific login */
    context_login_expects(session, CKR_OPERATION_NOT_INITIALIZED);

    /* and the key can be used again the way PKCS#11 has it: init, login, sign */
    rv = C_SignInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);
    context_login(session);
    sig_len = sizeof(sig);
    rv = C_Sign(session, (CK_BYTE_PTR)_data, sizeof(_data), sig, &sig_len);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_recover_needs_attr(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = rw_session(ti);

    CK_OBJECT_HANDLE pubkey, privkey;
    sign_recover_keypair(session, CK_FALSE, &pubkey, &privkey);

    CK_MECHANISM mech = { CKM_RSA_PKCS, NULL, 0 };
    CK_RV rv = C_SignRecoverInit(session, &mech, privkey);
    assert_int_equal(rv, CKR_KEY_FUNCTION_NOT_PERMITTED);

    /* nothing was started */
    CK_BYTE sig[256];
    CK_ULONG sig_len = sizeof(sig);
    rv = C_SignRecover(session, sig, 20, sig, &sig_len);
    assert_int_equal(rv, CKR_OPERATION_NOT_INITIALIZED);

    /* CKA_SIGN is for C_Sign alone */
    rv = C_SignInit(session, &mech, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_SignInit(session, NULL, privkey);
    assert_int_equal(rv, CKR_OK);

    rv = C_DestroyObject(session, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_DestroyObject(session, pubkey);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_recover_pss_invalid(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = rw_session(ti);

    CK_OBJECT_HANDLE pubkey, privkey;
    sign_recover_keypair(session, CK_TRUE, &pubkey, &privkey);

    CK_RSA_PKCS_PSS_PARAMS params = { CKM_SHA256, CKG_MGF1_SHA256, 32 };
    CK_MECHANISM pss = { CKM_RSA_PKCS_PSS, &params, sizeof(params) };
    CK_RV rv = C_SignRecoverInit(session, &pss, privkey);
    assert_int_equal(rv, CKR_MECHANISM_INVALID);

    CK_MECHANISM sha256 = { CKM_SHA256_RSA_PKCS, NULL, 0 };
    rv = C_SignRecoverInit(session, &sha256, privkey);
    assert_int_equal(rv, CKR_MECHANISM_INVALID);

    rv = C_DestroyObject(session, privkey);
    assert_int_equal(rv, CKR_OK);
    rv = C_DestroyObject(session, pubkey);
    assert_int_equal(rv, CKR_OK);
}

static void test_sign_recover_ec_keygen_refused(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = rw_session(ti);

    CK_BBOOL ck_true = CK_TRUE;
    CK_BYTE ec_params[] = {
        0x06, 0x08, 0x2a, 0x86, 0x48,
        0xce, 0x3d, 0x03, 0x01, 0x07
    };

    CK_ATTRIBUTE pub[] = {
        ADD_ATTR_BASE(CKA_TOKEN,   ck_true),
        ADD_ATTR_BASE(CKA_VERIFY,  ck_true),
        ADD_ATTR_ARRAY(CKA_EC_PARAMS, ec_params),
    };

    CK_ATTRIBUTE priv[] = {
        ADD_ATTR_BASE(CKA_SIGN,    ck_true),
        ADD_ATTR_BASE(CKA_TOKEN,   ck_true),
        ADD_ATTR_BASE(CKA_SIGN_RECOVER, ck_true),
    };

    CK_MECHANISM mech = { CKM_EC_KEY_PAIR_GEN, NULL, 0 };
    CK_OBJECT_HANDLE pubkey, privkey;
    CK_RV rv = C_GenerateKeyPair(session, &mech, pub, ARRAY_LEN(pub),
            priv, ARRAY_LEN(priv), &pubkey, &privkey);
    assert_int_equal(rv, CKR_ATTRIBUTE_VALUE_INVALID);

    /* nor does its public key verify with recovery */
    CK_ATTRIBUTE pub_vr[] = {
        ADD_ATTR_BASE(CKA_TOKEN,   ck_true),
        ADD_ATTR_BASE(CKA_VERIFY,  ck_true),
        ADD_ATTR_ARRAY(CKA_EC_PARAMS, ec_params),
        ADD_ATTR_BASE(CKA_VERIFY_RECOVER, ck_true),
    };
    rv = C_GenerateKeyPair(session, &mech, pub_vr, ARRAY_LEN(pub_vr),
            priv, ARRAY_LEN(priv) - 1, &pubkey, &privkey);
    assert_int_equal(rv, CKR_ATTRIBUTE_VALUE_INVALID);
}

static void test_mechinfo_sign_recover_flags(void **state) {

    test_info *ti = test_info_from_state(state);

    CK_MECHANISM_INFO info;
    CK_RV rv = C_GetMechanismInfo(ti->slot_id, CKM_RSA_PKCS, &info);
    assert_int_equal(rv, CKR_OK);
    assert_true(info.flags & CKF_SIGN_RECOVER);
    assert_true(info.flags & CKF_VERIFY_RECOVER);

    rv = C_GetMechanismInfo(ti->slot_id, CKM_RSA_X_509, &info);
    assert_int_equal(rv, CKR_OK);
    assert_true(info.flags & CKF_SIGN_RECOVER);
    assert_true(info.flags & CKF_VERIFY_RECOVER);

    rv = C_GetMechanismInfo(ti->slot_id, CKM_SHA256_RSA_PKCS, &info);
    assert_int_equal(rv, CKR_OK);
    assert_false(info.flags & (CKF_SIGN_RECOVER | CKF_VERIFY_RECOVER));

    rv = C_GetMechanismInfo(ti->slot_id, CKM_RSA_PKCS_PSS, &info);
    assert_int_equal(rv, CKR_OK);
    assert_false(info.flags & (CKF_SIGN_RECOVER | CKF_VERIFY_RECOVER));
}

int main() {

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_RSA_PKCS_PSS,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_context_specific_good,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_public,
                test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_RSA_PKCS_5_2_returns,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_double_sign_call_for_size_SHA512,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_double_sign_final_call_for_size_SHA512,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_double_sign_call_for_size_SHA256,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_final_length_query_after_update,
                test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_double_sign_final_call_for_size_SHA256,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_RSA_PKCS_sha256,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_RSA_PKCS_sha512,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_ECDSA_SHA1,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_ECDSA_SHA256,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_ECDSA_SHA384,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_ECDSA_SHA512,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_ECDSA,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_cert_no_good,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_SHA_1_HMAC,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_SHA384_HMAC,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_SHA256_HMAC,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_SHA256_HMAC_imported,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_SHA256_HMAC_large,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_SHA256_HMAC_imported_large,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_verify_CKM_SHA512_HMAC,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_recover_rsa_pkcs_roundtrip,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_verify_recover_length_query_keeps_operation,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_recover_context_specific,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_context_specific_refusal_ends_operation,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_recover_needs_attr,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_recover_pss_invalid,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_sign_recover_ec_keygen_refused,
            test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_mechinfo_sign_recover_flags,
            test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
