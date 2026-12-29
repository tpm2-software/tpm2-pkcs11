/* SPDX-License-Identifier: BSD-2-Clause */

#include "config.h"
#include <assert.h>
#include <stdlib.h>

#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>

#if (OPENSSL_VERSION_NUMBER >= 0x30000000)
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#endif

#include "attrs.h"
#include "backend.h"
#include "checks.h"
#include "derive.h"
#include "digest.h"
#include "encrypt.h"
#include "log.h"
#include "mech.h"
#include "ssl_util.h"
#include "session.h"
#include "session_ctx.h"
#include "token.h"
#include "tpm.h"
#include "utils.h"
#include "wrap.h"

typedef struct sanity_check_data sanity_check_data;
struct sanity_check_data {
    size_t len;
};

CK_RV handle_token(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_BBOOL value;
    UNUSED(userdat);
    CK_RV rv = attr_CK_BBOOL(attr, &value);

    LOGV("attr: name %s,\t\t val = %d", attr_get_name(attr->type), value);
    return rv;
}

CK_RV handle_class(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_OBJECT_CLASS value = 0;
    UNUSED(userdat);
    CK_RV rv = attr_CK_OBJECT_CLASS(attr, &value);
    if (rv != CKR_OK) {
        return rv;
    }

    LOGV("attr: name %s, \t\t val = 0x%lx", attr_get_name(attr->type), value);

    if (value != CKO_SECRET_KEY) {
        LOGE("The derived key can only be a CKO_SECRET_KEY, got CKA_CLASS 0x%lx", value);
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }

    return CKR_OK;
}

/*
 * The derived secret is kept as the object's CKA_VALUE, not as a TPM key, so it is a generic secret:
 * an AES key, say, couldn't be used.
 */
CK_RV handle_key_type(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_KEY_TYPE value;
    UNUSED(userdat);
    CK_RV rv = attr_CK_KEY_TYPE(attr, &value);
    if (rv != CKR_OK) {
        return rv;
    }

    LOGV("attr: name %s,\t val = 0x%lx", attr_get_name(attr->type), value);

    if (value != CKK_GENERIC_SECRET) {
        LOGE("The derived key can only be a CKK_GENERIC_SECRET, got CKA_KEY_TYPE 0x%lx", value);
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }

    return CKR_OK;
}

CK_RV handle_sensitive(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    UNUSED(userdat);

    LOGV("attr: name %s", attr_get_name(attr->type));
    return CKR_OK;
}

CK_RV handle_extractable(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    UNUSED(userdat);

    LOGV("attr: name %s", attr_get_name(attr->type));
    return CKR_OK;
}

CK_RV handle_encrypt(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_BBOOL value;
    UNUSED(userdat);
    CK_RV rv = attr_CK_BBOOL(attr, &value);

    LOGV("attr: name %s,\t\t val = %d", attr_get_name(attr->type), value);
    return rv;
}

CK_RV handle_decrypt(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_BBOOL value;
    UNUSED(userdat);
    CK_RV rv = attr_CK_BBOOL(attr, &value);

    LOGV("attr: name %s,\t\t val = %d", attr_get_name(attr->type), value);
    return rv;
}

CK_RV handle_wrap(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_BBOOL value;
    UNUSED(userdat);
    CK_RV rv = attr_CK_BBOOL(attr, &value);

    LOGV("attr: name %s,\t\t val = %d", attr_get_name(attr->type), value);
    return rv;
}

CK_RV handle_unwrap(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_BBOOL value;
    UNUSED(userdat);
    CK_RV rv = attr_CK_BBOOL(attr, &value);

    LOGV("attr: name %s,\t\t val = %d", attr_get_name(attr->type), value);
    return rv;
}

CK_RV handle_value_len(const CK_ATTRIBUTE_PTR attr, void* userdat) {
    CK_ULONG value;
    CK_RV rv = attr_CK_ULONG(attr, &value);

    if (rv == CKR_OK) {
        ((sanity_check_data*)userdat)->len = value;
    }

    LOGV("attr: name %s,\t val = 0x%lx", attr_get_name(attr->type), value);
    return rv;
}

/*
 * Makes the derived secret a key in the TPM, as C_CreateObject makes a generic secret that isn't
 * readable, so it can be used to sign: the template, with its CKA_VALUE_LEN said by the value, and
 * the value.
 */
static CK_RV derive_tpm_secret(session_ctx *ctx, CK_ATTRIBUTE_PTR templ, CK_ULONG count,
        CK_ATTRIBUTE_PTR value, CK_OBJECT_HANDLE_PTR secret) {

    CK_ATTRIBUTE *full = calloc(count + 3, sizeof(*full));
    if (!full) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    CK_ULONG n = 0;
    CK_ULONG i;
    for (i = 0; i < count; i++) {
        if (templ[i].type != CKA_VALUE_LEN) {
            full[n++] = templ[i];
        }
    }

    CK_OBJECT_CLASS clazz = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_GENERIC_SECRET;
    if (!attr_get_attribute_by_type_raw(templ, count, CKA_CLASS)) {
        full[n++] = (CK_ATTRIBUTE) { CKA_CLASS, &clazz, sizeof(clazz) };
    }
    if (!attr_get_attribute_by_type_raw(templ, count, CKA_KEY_TYPE)) {
        full[n++] = (CK_ATTRIBUTE) { CKA_KEY_TYPE, &key_type, sizeof(key_type) };
    }
    full[n++] = *value;
    assert(n <= count + 3);

    CK_RV rv = object_create(ctx, full, n, secret);
    free(full);

    return rv;
}

CK_RV ecdh1_params_get(CK_MECHANISM_PTR mechanism, CK_ECDH1_DERIVE_PARAMS_PTR *params) {

    if (!mechanism->pParameter || mechanism->ulParameterLen != sizeof(CK_ECDH1_DERIVE_PARAMS)) {
        LOGE("Expected a CK_ECDH1_DERIVE_PARAMS");
        return CKR_MECHANISM_PARAM_INVALID;
    }

    CK_ECDH1_DERIVE_PARAMS_PTR p = (CK_ECDH1_DERIVE_PARAMS_PTR)mechanism->pParameter;
    *params = p;
    return CKR_OK;
}

CK_RV derive(session_ctx* ctx,  CK_MECHANISM_PTR mechanism, /* public EC point */
             CK_OBJECT_HANDLE tpm_key,   /* private key */
             CK_ATTRIBUTE_PTR secret_template, CK_ULONG secret_template_count,
             CK_OBJECT_HANDLE_PTR secret) { /* secret buffer in CKA_VALUE */
    CK_RV rv = CKR_GENERAL_ERROR;

    check_pointer(mechanism);

    LOGV("mechanism: 0x%lx\n\thas_params: %s\n\tlen: %lu",
         mechanism->mechanism,
         mechanism->pParameter ? "yes" : "no", mechanism->ulParameterLen);

    if (mechanism->mechanism != CKM_ECDH1_DERIVE)
        return CKR_MECHANISM_INVALID;

    if (session_ctx_opdata_is_active(ctx))
        return CKR_OPERATION_ACTIVE;

    /* before the TPM derives anything: the secret's CKA_UNIQUE_ID is the token's to give */
    rv = attr_refuse_unique_id(secret_template, secret_template_count);
    if (rv != CKR_OK) {
        return rv;
    }

    token* tok = session_ctx_get_token(ctx);
    assert(tok);

    /* From here on, every return goes through out, which releases the key. */
    tobject* tobj = NULL;
    rv = token_load_object(tok, tpm_key, &tobj);
    if (rv != CKR_OK) {
        return rv;
    }

    CK_BYTE *z_point = NULL;
    size_t z_point_len = 0;
    CK_BYTE *kdf_output = NULL;
    size_t kdf_output_len = 0;

    rv = object_mech_is_supported(tobj, mechanism);
    if (rv != CKR_OK) {
        goto out;
    }

    /*
     * CKA_DERIVE=false is enforced on a key made by this token, which stores CKA_DECAPSULATE on every
     * key pair it makes (attrs.c) and a CKA_DERIVE that says whether the template asked for ECDH
     * (tpm.c). Such a key with the TPM's decrypt attribute for decapsulating alone doesn't derive, nor
     * does its copy, or the key itself, once CKA_DECAPSULATE is turned off: Z would give the value of
     * every key it ever decapsulated, the unextractable ones too. A key without CKA_DECAPSULATE was
     * stored before it was known, by an older version of this token or by tpm2_ptool, with
     * CKA_DERIVE=false whatever it was made for (objects.py, and the old keygen default): it derives
     * through the TPM's decrypt attribute alone, as it always did.
     */
    if (!attr_list_get_CKA_DERIVE(tobj->attrs, CK_TRUE)
            && attr_get_attribute_by_type(tobj->attrs, CKA_DECAPSULATE)) {
        LOGE("The key doesn't allow derivation (CKA_DERIVE=false)");
        rv = CKR_KEY_FUNCTION_NOT_PERMITTED;
        goto out;
    }

    /*  Validate the keysize against the one provided by the mechanism */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(tobj->attrs, CKA_EC_PARAMS);
    if (!a) {
        LOGE("Expected tobject to have attribute CKA_EC_PARAMS");
        rv = CKR_GENERAL_ERROR;
        goto out;
    }

    CK_ULONG keysize = 0;
    rv = ssl_util_ec_field_size(a, &keysize);
    if (rv != CKR_OK) {
        goto out;
    }

    /* 1. Get the public EC point to use in the derivation from the mechanism */
    CK_ECDH1_DERIVE_PARAMS_PTR mecha_params = NULL;
    rv = ecdh1_params_get(mechanism, &mecha_params);
    if (rv != CKR_OK) {
        goto out;
    }

    /* 2. Uncompressed EC_POINT 04||x||y, raw or DER-encoded */
    if (!mecha_params->pPublicData) {
        rv = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    CK_BYTE_PTR point = NULL;
    CK_ULONG point_len = 0;
    if (!utils_ec_point_unwrap(mecha_params->pPublicData, mecha_params->ulPublicDataLen, keysize,
            &point, &point_len)) {
        LOGE("Expected the peer's uncompressed point for a %lu-byte field, raw or DER-encoded, "
                "got %lu bytes", keysize, mecha_params->ulPublicDataLen);
        rv = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    /* Validate the shared secret attributes */
    static const attr_handler secret_check_handlers[] = {
        { CKA_TOKEN, handle_token },
        { CKA_CLASS, handle_class },
        { CKA_KEY_TYPE, handle_key_type },
        { CKA_SENSITIVE, handle_sensitive },
        { CKA_EXTRACTABLE, handle_extractable },
        { CKA_ENCRYPT, handle_encrypt },
        { CKA_DECRYPT, handle_decrypt },
        { CKA_WRAP, handle_wrap },
        { CKA_UNWRAP, handle_unwrap },
        { CKA_VALUE_LEN, handle_value_len },
    };
    sanity_check_data udata = { 0 };

    rv = attr_list_raw_invoke_handlers(secret_template, secret_template_count,
                                       secret_check_handlers,
                                       ARRAY_LEN(secret_check_handlers),
                                       &udata);
    if (rv != CKR_OK) {
        goto out;
    }

    /* Perform an Elliptic Curve Diffie-Hellman key exchange using the TPM-resident
     * private key and a supplied public key. The resulting Z value can be used
     * directly or as input to a key derivation function. */
    rv = tpm_ec_ecdh_zgen(tok->tctx, tobj, /* EC private */
                           point, point_len,
                           &z_point, &z_point_len);
    if (rv == CKR_DATA_INVALID) {
        /* the TPM says the point isn't on the curve */
        rv = CKR_MECHANISM_PARAM_INVALID;
    }
    if (rv != CKR_OK) {
        goto out;
    }

    CK_ATTRIBUTE shared_secret_attr = {
        .ulValueLen = 0,
        .pValue = NULL,
        .type = CKA_VALUE,
    };

    if (mecha_params->kdf == CKD_NULL) {
        /* Use the shared z_point as is.
         * Without a KDF the output length depends on the ECC algorithm used
         * and the value in the supplied template is ignored. */
        shared_secret_attr.ulValueLen = z_point_len;
        shared_secret_attr.pValue = z_point;
    }
#if (OPENSSL_VERSION_NUMBER >= 0x30000000)
    else if (mecha_params->kdf == CKD_SHA1_KDF) {
        /* Use a KDF to generate a shared secret of arbitrary length.
         * The length is taken from the supplied template. */

        kdf_output_len = udata.len;
        kdf_output = calloc(kdf_output_len, sizeof(CK_BYTE));
        if (!kdf_output) {
            rv = CKR_HOST_MEMORY;
            goto out;
        }

        EVP_KDF *kdf = EVP_KDF_fetch(NULL, OSSL_KDF_NAME_X963KDF, NULL);

        if (!kdf) {
            rv = CKR_GENERAL_ERROR;
            goto out;
        }

        EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);

        if (!kctx) {
            EVP_KDF_free(kdf);
            rv = CKR_HOST_MEMORY;
            goto out;
        }

        OSSL_PARAM params[4];

        params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST,
            "SHA1", 0);
        params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY,
            (void *)z_point, z_point_len);

        if (mecha_params->pSharedData && mecha_params->ulSharedDataLen) {
            params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                mecha_params->pSharedData, mecha_params->ulSharedDataLen);
            params[3] = OSSL_PARAM_construct_end();
        }
        else {
            params[2] = OSSL_PARAM_construct_end();
        }

        if (EVP_KDF_derive(kctx, kdf_output, kdf_output_len, params) != 1) {
            rv = CKR_GENERAL_ERROR;
        }

        EVP_KDF_CTX_free(kctx);
        EVP_KDF_free(kdf);

        if (rv != CKR_OK) {
            goto out;
        }

        shared_secret_attr.ulValueLen = kdf_output_len;
        shared_secret_attr.pValue = kdf_output;
    }
#endif
    else {
        rv = CKR_MECHANISM_PARAM_INVALID;
        goto out;
    }

    /*
     * One that isn't readable (CKA_SENSITIVE or not CKA_EXTRACTABLE) goes into the TPM, as an HMAC key,
     * or it couldn't be used: a key held on the host doesn't sign or verify.
     */
    if (object_secret_in_tpm(CKK_GENERIC_SECRET, secret_template, secret_template_count)) {
        rv = derive_tpm_secret(ctx, secret_template, secret_template_count, &shared_secret_attr, secret);
        goto out;
    }

    /* Return the shared secret in a CKO_SECRET_KEY class object */
    rv = object_create_valueless_secret(ctx, secret_template, secret_template_count, secret);
    if (rv != CKR_OK) {
        goto out;
    }

    rv = object_set_derived_value(ctx, *secret, &shared_secret_attr);
    if (rv != CKR_OK) {
        goto out;
    }

out:
    if (z_point) {
        OPENSSL_cleanse(z_point, z_point_len);
    }
    free(z_point);

    if (kdf_output) {
        OPENSSL_cleanse(kdf_output, kdf_output_len);
    }
    free(kdf_output);

    /* The base key is released whatever happened, or it stays busy and can't be destroyed. */
    CK_RV tmp_rv = tobject_user_decrement(tobj);
    if (tmp_rv != CKR_OK && rv == CKR_OK) {
        rv = tmp_rv;
    }
    return rv;
}
