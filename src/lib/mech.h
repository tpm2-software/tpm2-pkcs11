/* SPDX-License-Identifier: BSD-2-Clause */
#include <stdbool.h>

#include <openssl/evp.h>

#include "attrs.h"
#include "object.h"
#include "pkcs11.h"
#include "token.h"
#include "tpm.h"

#ifndef SRC_LIB_MECH_H_
#define SRC_LIB_MECH_H_

typedef struct mdetail mdetail;

CK_RV mdetail_new(tpm_ctx *ctx, mdetail **mout, pss_config_state pss_sig_state);

void mdetail_free(mdetail **mdtl);

CK_RV mech_validate(mdetail *mdtl, CK_MECHANISM_PTR mech, attr_list *attrs);

CK_RV mech_synthesize(mdetail *mdtl,
        CK_MECHANISM_PTR mech, attr_list *attrs,
        CK_BYTE_PTR inbuf, CK_ULONG inlen,
        CK_BYTE_PTR outbuf, CK_ULONG_PTR outlen);

CK_RV mech_unsynthesize(
        mdetail *mdtl,
        CK_MECHANISM_PTR mech, attr_list *attrs,
        CK_BYTE_PTR inbuf, CK_ULONG inlen,
        CK_BYTE_PTR outbuf, CK_ULONG_PTR outlen);

CK_RV mech_is_synthetic(mdetail *mdtl,
        CK_MECHANISM_PTR mech,
        bool *is_synthetic);

CK_RV mech_get_supported(mdetail *mdtl,
        CK_MECHANISM_TYPE_PTR mechlist, CK_ULONG_PTR count);

CK_RV mech_is_hashing_needed(
        mdetail *mdtl,
        CK_MECHANISM_PTR mech,
        bool *is_hashing_needed);

CK_RV mech_is_hashing_knowledge_needed(mdetail *m,
    CK_MECHANISM_PTR mech,
    bool *is_hashing_knowledge_needed);

CK_RV mech_get_digest_alg(mdetail *mdtl,
        CK_MECHANISM_PTR mech,
        CK_MECHANISM_TYPE *mech_type);

CK_RV mech_get_digester(mdetail *mdtl,
        CK_MECHANISM_PTR mech,
        const EVP_MD **md);

CK_RV mech_get_tpm_opdata(mdetail *mdtl, tpm_ctx *tctx,
        CK_MECHANISM_PTR mech, tobject *tobj, tpm_op_data **opdata);

CK_RV mech_rsa_pkcs_native_sign(mdetail *mdtl, CK_BYTE_PTR in, CK_ULONG inlen,
        CK_MECHANISM_TYPE *hash_mech, CK_ULONG *hdr_len);

CK_RV mech_get_info(mdetail *mdtl, tpm_ctx *tctx,
        CK_MECHANISM_TYPE mech_type, CK_MECHANISM_INFO_PTR info);

CK_RV mech_get_padding(mdetail *mdtl,
        CK_MECHANISM_PTR mech, int *padding);

CK_RV mech_get_label(CK_MECHANISM_PTR mech, twist *label);

void mdetail_set_pss_status(mdetail *m, bool pss_sigs_good);

CK_RV mech_is_HMAC(mdetail *m, CK_MECHANISM_PTR mech, bool *is_hmac);

CK_RV mech_is_ecc(mdetail *m, CK_MECHANISM_TYPE mech_type, bool *is_ecc);

/*
 * Whether the mechanism signs with recovery (C_SignRecoverInit) and verifies with it: CKM_RSA_PKCS
 * and CKM_RSA_X_509. CKR_MECHANISM_INVALID if it isn't one the token knows.
 */
CK_RV mech_is_sign_recover(mdetail *m, CK_MECHANISM_TYPE mech_type, bool *is_sign_recover);

/*
 * CKR_KEY_TYPE_INCONSISTENT if the mechanism is one of a key family (RSA, EC, AES, HMAC) and the key
 * type isn't of it (PKCS#11 3.2 5.1.6), else CKR_OK, an unknown mechanism included.
 */
CK_RV mech_check_key_type(mdetail *m, CK_MECHANISM_TYPE mech_type, CK_KEY_TYPE key_type);

/*
 * Whether the mechanism signs or MACs (C_SignInit), or with verify set verifies (C_VerifyInit,
 * C_VerifySignatureInit). CKR_MECHANISM_INVALID if it isn't one the token knows.
 */
CK_RV mech_is_sign(mdetail *m, CK_MECHANISM_TYPE mech_type, bool verify, bool *is_sign);

/*
 * Whether the mechanism wraps keys (C_WrapKey), or with unwrap set unwraps them (C_UnwrapKey):
 * CKM_RSA_PKCS_OAEP and CKM_AES_CBC_PAD. CKR_MECHANISM_INVALID if it isn't one the token knows.
 */
CK_RV mech_is_wrap(mdetail *m, CK_MECHANISM_TYPE mech_type, bool unwrap, bool *is_wrap);

/*
 * Whether the mechanism encapsulates keys (C_EncapsulateKey), or with decapsulate set decapsulates them
 * (C_DecapsulateKey): CKM_RSA_PKCS_OAEP and CKM_ECDH1_DERIVE. CKR_MECHANISM_INVALID if it isn't one
 * the token knows.
 */
CK_RV mech_is_kem(mdetail *m, CK_MECHANISM_TYPE mech_type, bool decapsulate, bool *is_kem);

#endif /* SRC_LIB_MECH_H_ */
