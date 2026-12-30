/* SPDX-License-Identifier: BSD-2-Clause */
#include "config.h"
#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>

#include "attrs.h"
#include "log.h"
#include "pkcs11.h"
#include "typed_memory.h"
#include "utils.h"

struct attr_list {
    CK_ULONG max;
    CK_ULONG count;
    CK_ATTRIBUTE_PTR attrs;
};

#define ADD_ATTR_HANDLER(t, m) { .type = t, .name = #t, .memtype = m }

typedef struct attr_handler2 attr_handler2;
struct attr_handler2 {
    CK_ATTRIBUTE_TYPE type;
    CK_BYTE memtype;
    const char *name;
};

#define ALLOC_LEN 16

static bool _attr_list_add(attr_list *l,
        CK_ATTRIBUTE_TYPE type, CK_ULONG len, CK_BYTE_PTR buf,
        int memtype) {

    /* do we need space in the attribute list? if so realloc */
    if (l->count == l->max) {
        bool res = __builtin_add_overflow(l->max, ALLOC_LEN, &l->max);
        if (res) {
            LOGE("add overflow\n");
            return false;
        }

        size_t bytes = 0;
        safe_mul(bytes, l->max, sizeof(*l->attrs));

        void *tmp = realloc(l->attrs, bytes);
        if (!tmp) {
            LOGE("oom");
            return false;
        }

        l->attrs = (CK_ATTRIBUTE_PTR)tmp;

        /*
         * clear the newly allocated region
         * If the mul operation didn't overflow above, then
         * mul cannot overflow here, so use regular mul
         */
        safe_mul(bytes, ALLOC_LEN, sizeof(*l->attrs));
        memset(&l->attrs[l->count], 0, bytes);
    }

    /* only hex strings and sequences can be empty */
    if (!len && (memtype != TYPE_BYTE_HEX_STR) && (memtype != TYPE_BYTE_INT_SEQ)) {
        LOGE("type cannot be empty, got: %d", memtype);
        return false;
    }

    if (!len) {
        l->attrs[l->count].type = type;
        assert(!l->attrs[l->count].pValue);
        assert(!l->attrs[l->count].ulValueLen);
        l->count++;
        return true;
    }

    void *newnode = type_calloc(1, len, memtype);
    if (!newnode) {
        LOGE("oom");
        return false;
    }
    memcpy(newnode, buf, len);

    l->attrs[l->count].type = type;
    l->attrs[l->count].ulValueLen = len;
    l->attrs[l->count++].pValue = newnode;

    return true;
}

/*
 * An attribute whose value is an array of attributes (CKA_WRAP_TEMPLATE and the like) is kept as a single
 * buffer that owns its members' values: TEMPLATE_MAGIC, then for each member its type and its length, as
 * 64-bit little-endian integers, and that many bytes of value. The buffer is flat, so it is copied, freed
 * and stored like any other value, it holds no pointer of the caller's, and it reads the same on any word
 * size. Its length is the buffer's, not the n * sizeof(CK_ATTRIBUTE) C_GetAttributeValue reports
 * (attr_template_get()). An empty template is an empty value.
 */
static const CK_BYTE TEMPLATE_MAGIC[8] = { 'p', '1', '1', 't', 'm', 'p', 'l', '1' };
#define TEMPLATE_FIELD 8
#define TEMPLATE_MEMBER_HDR (2 * TEMPLATE_FIELD)

static void put_u64le(CK_BYTE_PTR p, uint64_t v) {
    size_t i;
    for (i = 0; i < TEMPLATE_FIELD; i++) {
        p[i] = (CK_BYTE)(v >> (8 * i));
    }
}

static uint64_t get_u64le(const CK_BYTE *p) {
    uint64_t v = 0;
    size_t i;
    for (i = 0; i < TEMPLATE_FIELD; i++) {
        v |= (uint64_t)p[i] << (8 * i);
    }
    return v;
}

bool attr_is_template(CK_ATTRIBUTE_TYPE type) {

    switch (type) {
    case CKA_WRAP_TEMPLATE:
    case CKA_UNWRAP_TEMPLATE:
    case CKA_DERIVE_TEMPLATE:
    case CKA_ENCAPSULATE_TEMPLATE:
    case CKA_DECAPSULATE_TEMPLATE:
        return true;
    default:
        return false;
    }
}

/*
 * Reads the member at *off of a kept template, and moves *off past it. False at the end or on a bad buffer.
 * *off starts past TEMPLATE_MAGIC (see template_count()).
 */
static bool template_next(CK_ATTRIBUTE_PTR kept, CK_ULONG *off, CK_ATTRIBUTE_PTR member) {

    CK_ULONG len = kept->ulValueLen;
    if (*off >= len || len - *off < TEMPLATE_MEMBER_HDR) {
        return false;
    }

    CK_BYTE_PTR p = (CK_BYTE_PTR)kept->pValue + *off;
    uint64_t type = get_u64le(p);
    uint64_t vlen = get_u64le(p + TEMPLATE_FIELD);

    CK_ULONG left = len - *off - TEMPLATE_MEMBER_HDR;
    if (vlen > left || (CK_ATTRIBUTE_TYPE)type != type) {
        return false;
    }

    member->type = (CK_ATTRIBUTE_TYPE)type;
    member->ulValueLen = (CK_ULONG)vlen;
    member->pValue = vlen ? p + TEMPLATE_MEMBER_HDR : NULL;
    *off += TEMPLATE_MEMBER_HDR + (CK_ULONG)vlen;
    return true;
}

/*
 * The number of members of a kept template. A value that isn't one, such as a CKA_DERIVE_TEMPLATE stored
 * before templates were kept this way (the bytes of the caller's CK_ATTRIBUTE array), is read as an empty
 * template, with a warning. *start is where the first member is.
 */
static CK_ULONG template_count(CK_ATTRIBUTE_PTR kept, CK_ULONG *start) {

    *start = 0;
    if (!kept->ulValueLen) {
        return 0;
    }

    if (!kept->pValue || kept->ulValueLen < sizeof(TEMPLATE_MAGIC)
            || memcmp(kept->pValue, TEMPLATE_MAGIC, sizeof(TEMPLATE_MAGIC))) {
        LOGW("The kept %s isn't in the template format, perhaps from an older version: read as empty",
                attr_get_name(kept->type));
        *start = kept->ulValueLen;
        return 0;
    }

    CK_ULONG n = 0;
    CK_ULONG off = sizeof(TEMPLATE_MAGIC);
    CK_ATTRIBUTE m = { 0 };
    while (off < kept->ulValueLen) {
        if (!template_next(kept, &off, &m)) {
            LOGW("The kept %s is malformed: read as empty", attr_get_name(kept->type));
            *start = kept->ulValueLen;
            return 0;
        }
        n++;
    }

    *start = sizeof(TEMPLATE_MAGIC);
    return n;
}

CK_RV attr_template_check(CK_ATTRIBUTE_PTR a) {

    if (!a->ulValueLen) {
        return CKR_OK;
    }

    if (!a->pValue || a->ulValueLen % sizeof(CK_ATTRIBUTE)) {
        LOGE("%s isn't an array of CK_ATTRIBUTE: ulValueLen(%lu)", attr_get_name(a->type), a->ulValueLen);
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }

    CK_ATTRIBUTE_PTR members = (CK_ATTRIBUTE_PTR)a->pValue;
    CK_ULONG n = a->ulValueLen / sizeof(CK_ATTRIBUTE);
    CK_ULONG i;
    for (i = 0; i < n; i++) {
        CK_ATTRIBUTE_PTR m = &members[i];
        if ((!m->pValue && m->ulValueLen) || m->ulValueLen == CK_UNAVAILABLE_INFORMATION
                || attr_is_template(m->type) || m->type == CKA_ALLOWED_MECHANISMS) {
            LOGE("Member %lu (%s) of %s isn't a value", i, attr_get_name(m->type), attr_get_name(a->type));
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
    }

    return CKR_OK;
}

/* Keeps a template the caller gave, members and values, checked by attr_template_check() */
static CK_RV add_template_copy(CK_ATTRIBUTE_PTR a, attr_list *l) {

    CK_ATTRIBUTE_PTR members = (CK_ATTRIBUTE_PTR)a->pValue;
    CK_ULONG n = a->ulValueLen / sizeof(CK_ATTRIBUTE);

    size_t bytes = sizeof(TEMPLATE_MAGIC);
    CK_ULONG i;
    for (i = 0; i < n; i++) {
        if (__builtin_add_overflow(bytes, TEMPLATE_MEMBER_HDR, &bytes)
                || __builtin_add_overflow(bytes, members[i].ulValueLen, &bytes)) {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
    }

    CK_BYTE_PTR buf = calloc(1, bytes);
    if (!buf) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    memcpy(buf, TEMPLATE_MAGIC, sizeof(TEMPLATE_MAGIC));
    CK_BYTE_PTR p = buf + sizeof(TEMPLATE_MAGIC);
    for (i = 0; i < n; i++) {
        CK_ATTRIBUTE_PTR m = &members[i];
        put_u64le(p, m->type);
        put_u64le(p + TEMPLATE_FIELD, m->ulValueLen);
        p += TEMPLATE_MEMBER_HDR;
        if (m->ulValueLen) {
            memcpy(p, m->pValue, m->ulValueLen);
            p += m->ulValueLen;
        }
    }

    bool r = _attr_list_add(l, a->type, bytes, buf, TYPE_BYTE_TEMP_SEQ);
    OPENSSL_cleanse(buf, bytes);
    free(buf);
    return r ? CKR_OK : CKR_HOST_MEMORY;
}

CK_RV attr_template_get(CK_ATTRIBUTE_PTR kept, CK_ATTRIBUTE_PTR t) {

    CK_ULONG off = 0;
    CK_ULONG n = template_count(kept, &off);

    CK_ULONG needed = 0;
    if (__builtin_mul_overflow(n, sizeof(CK_ATTRIBUTE), &needed)) {
        t->ulValueLen = CK_UNAVAILABLE_INFORMATION;
        return CKR_GENERAL_ERROR;
    }

    if (!t->pValue) {
        t->ulValueLen = needed;
        return CKR_OK;
    }

    /* only the n members the array needs are touched, never past the caller's ulValueLen */
    if (t->ulValueLen < needed) {
        t->ulValueLen = CK_UNAVAILABLE_INFORMATION;
        return CKR_BUFFER_TOO_SMALL;
    }

    CK_RV rv = CKR_OK;
    CK_ATTRIBUTE_PTR out = (CK_ATTRIBUTE_PTR)t->pValue;
    CK_ULONG i;
    for (i = 0; i < n; i++) {
        CK_ATTRIBUTE m = { 0 };
        bool ok = template_next(kept, &off, &m);
        assert(ok);
        UNUSED(ok);

        /* 5.7.5: a member's type is set on output, and its pValue is the caller's own buffer */
        CK_ATTRIBUTE_PTR o = &out[i];
        o->type = m.type;
        if (!o->pValue) {
            o->ulValueLen = m.ulValueLen;
        } else if (o->ulValueLen < m.ulValueLen) {
            o->ulValueLen = CK_UNAVAILABLE_INFORMATION;
            rv = CKR_BUFFER_TOO_SMALL;
        } else {
            if (m.ulValueLen) {
                memcpy(o->pValue, m.pValue, m.ulValueLen);
            }
            o->ulValueLen = m.ulValueLen;
        }
    }

    t->ulValueLen = needed;
    return rv;
}

static bool member_equal(CK_ATTRIBUTE_PTR a, CK_ATTRIBUTE_PTR b) {
    return a->type == b->type && a->ulValueLen == b->ulValueLen
            && (!a->ulValueLen || !memcmp(a->pValue, b->pValue, a->ulValueLen));
}

bool attr_template_matches(CK_ATTRIBUTE_PTR kept, CK_ATTRIBUTE_PTR search) {

    if (attr_template_check(search) != CKR_OK) {
        return false;
    }

    CK_ULONG start = 0;
    CK_ULONG n = template_count(kept, &start);
    if (n != search->ulValueLen / sizeof(CK_ATTRIBUTE)) {
        return false;
    }

    /* the same members, in any order: each one searched for is kept, and each one kept is searched for */
    CK_ATTRIBUTE_PTR members = (CK_ATTRIBUTE_PTR)search->pValue;
    CK_ULONG i;
    for (i = 0; i < n; i++) {
        CK_ULONG off = start;
        CK_ATTRIBUTE k = { 0 };
        bool found = false;
        while (!found && template_next(kept, &off, &k)) {
            found = member_equal(&k, &members[i]);
        }
        if (!found) {
            return false;
        }
    }

    CK_ULONG off = start;
    CK_ATTRIBUTE k = { 0 };
    while (template_next(kept, &off, &k)) {
        bool found = false;
        for (i = 0; i < n && !found; i++) {
            found = member_equal(&k, &members[i]);
        }
        if (!found) {
            return false;
        }
    }

    return true;
}

static CK_RV add_type_copy(CK_ATTRIBUTE_PTR a, CK_BYTE memtype, attr_list *l) {

    if (!a->pValue || !a->ulValueLen) {
        if (attr_is_template(a->type) && a->ulValueLen) {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        return attr_list_add_buf(l, a->type, NULL, 0) ? CKR_OK : CKR_HOST_MEMORY;
    }

    if (attr_is_template(a->type)) {
        CK_RV rv = attr_template_check(a);
        if (rv != CKR_OK) {
            return rv;
        }
        return add_template_copy(a, l);
    }

    if (!memtype) {
        LOGW("Guessing type for attribute, consider adding type info: 0x%lx", a->type);

        /* guess based on length */
        switch(a->ulValueLen) {
        case sizeof(CK_BBOOL):
            memtype = TYPE_BYTE_BOOL;
            break;
        case sizeof(CK_ULONG):
            memtype = TYPE_BYTE_INT;
            break;
        default:
            memtype = TYPE_BYTE_HEX_STR;
        }
    }

    return _attr_list_add(l, a->type, a->ulValueLen, a->pValue, memtype) ? CKR_OK : CKR_HOST_MEMORY;
}

static attr_handler2 attr_handlers[] = {
    ADD_ATTR_HANDLER(CKA_CLASS, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_TOKEN, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_PRIVATE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_UNIQUE_ID, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_LABEL, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_APPLICATION, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_VALUE, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_OBJECT_ID, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_CERTIFICATE_TYPE, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_ISSUER, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_SERIAL_NUMBER, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_TRUSTED, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_CERTIFICATE_CATEGORY, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_JAVA_MIDP_SECURITY_DOMAIN, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_URL, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_CHECK_VALUE, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_HASH_OF_SUBJECT_PUBLIC_KEY, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_HASH_OF_ISSUER_PUBLIC_KEY, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_NAME_HASH_ALGORITHM, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_KEY_TYPE, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_SUBJECT, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_ID, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_SENSITIVE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_ENCRYPT, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_DECRYPT, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_WRAP, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_UNWRAP, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_SIGN, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_SIGN_RECOVER, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_VERIFY, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_VERIFY_RECOVER, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_DERIVE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_START_DATE, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_END_DATE, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_MODULUS, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_MODULUS_BITS, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_PUBLIC_EXPONENT, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_PUBLIC_KEY_INFO, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_VALUE_LEN, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_EXTRACTABLE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_LOCAL, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_NEVER_EXTRACTABLE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_ALWAYS_SENSITIVE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_KEY_GEN_MECHANISM, TYPE_BYTE_INT),
    ADD_ATTR_HANDLER(CKA_MODIFIABLE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_COPYABLE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_DESTROYABLE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_EC_PARAMS, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_EC_POINT, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_ALWAYS_AUTHENTICATE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_WRAP_WITH_TRUSTED, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_WRAP_TEMPLATE, TYPE_BYTE_TEMP_SEQ),
    ADD_ATTR_HANDLER(CKA_UNWRAP_TEMPLATE, TYPE_BYTE_TEMP_SEQ),
    ADD_ATTR_HANDLER(CKA_DERIVE_TEMPLATE, TYPE_BYTE_TEMP_SEQ),
    ADD_ATTR_HANDLER(CKA_ENCAPSULATE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_DECAPSULATE, TYPE_BYTE_BOOL),
    ADD_ATTR_HANDLER(CKA_ENCAPSULATE_TEMPLATE, TYPE_BYTE_TEMP_SEQ),
    ADD_ATTR_HANDLER(CKA_DECAPSULATE_TEMPLATE, TYPE_BYTE_TEMP_SEQ),
    ADD_ATTR_HANDLER(CKA_ALLOWED_MECHANISMS, TYPE_BYTE_INT_SEQ),
    ADD_ATTR_HANDLER(CKA_TPM2_OBJAUTH_ENC, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_TPM2_PUB_BLOB, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_TPM2_PRIV_BLOB, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_TPM2_ENC_BLOB, TYPE_BYTE_HEX_STR),
    ADD_ATTR_HANDLER(CKA_TPM2_SERIALIZED_TR, TYPE_BYTE_HEX_STR),
};

static attr_handler2 default_handler = { .memtype = 0, .name="UNKNOWN" };

static attr_handler2 *attr_lookup(CK_ATTRIBUTE_TYPE t) {

    size_t i;
    for (i=0; i < ARRAY_LEN(attr_handlers); i++) {
        attr_handler2 *h = &attr_handlers[i];
        if (h->type == t) {
            return h;
        }
    }

    LOGW("Using default attribute handler for %lu,"
            " consider registering a handler", t);

    /* attempt using the default */
    return &default_handler;
}

attr_list *attr_list_new(void) {
    return calloc(1, sizeof(attr_list));
}

bool attr_list_add_int(attr_list *l, CK_ATTRIBUTE_TYPE type, CK_ULONG value) {

    return _attr_list_add(l, type, sizeof(value), (CK_BYTE_PTR)&value, TYPE_BYTE_INT);
}

bool attr_list_add_int_seq(attr_list *l, CK_ATTRIBUTE_TYPE type, CK_BYTE_PTR value, CK_ULONG len) {

    return _attr_list_add(l, type, len, value, TYPE_BYTE_INT_SEQ);
}

bool attr_list_add_bool(attr_list *l, CK_ATTRIBUTE_TYPE type, CK_BBOOL value) {

    return _attr_list_add(l, type, sizeof(value), &value, TYPE_BYTE_BOOL);
}

bool attr_list_add_buf(attr_list *l, CK_ATTRIBUTE_TYPE type, CK_BYTE_PTR value, CK_ULONG len) {

    return _attr_list_add(l, type, len, value, TYPE_BYTE_HEX_STR);
}

CK_ULONG attr_list_get_count(attr_list *l) {
    assert(l);
    return l->count;
}

CK_ATTRIBUTE_PTR attr_list_get_ptr(attr_list *l) {
    assert(l);
    return l->attrs;
}

void attr_pfree_cleanse(CK_ATTRIBUTE_PTR attr) {
    if (attr && attr->pValue) {
        /* Don't use clear_free because OSSL is not used for alloc */
        OPENSSL_cleanse(attr->pValue, attr->ulValueLen);
        free(attr->pValue);
        attr->pValue = NULL;
        attr->ulValueLen = 0;
    }
}

void attr_list_free(attr_list *attrs) {

    if (!attrs) {
        return;
    }

    CK_ULONG i;
    for (i=0; i < attrs->count; i++) {
        const CK_ATTRIBUTE_PTR a = &attrs->attrs[i];
        attr_pfree_cleanse(a);
    }

    free(attrs->attrs);
    free(attrs);
}

CK_RV attr_list_raw_invoke_handlers(const CK_ATTRIBUTE_PTR attrs, CK_ULONG count,
        const attr_handler *handlers, size_t len, void *udata) {

    size_t i;

    if (!attrs || !count) {
        return CKR_OK;
    }

    for(i=0; i < count; i++) {
        const CK_ATTRIBUTE_PTR a = &attrs[i];
        size_t j;
        for(j=0; j < len; j++) {
            const attr_handler *h = &handlers[j];
            if (h->type == a->type) {
                CK_RV rv = h->handler(a, udata);
                if (rv != CKR_OK) {
                    return rv;
                }
            }
        }
        LOGV("ignoring attribute: 0x%lx", a->type);
    }

    return CKR_OK;
}

CK_RV attr_list_invoke_handlers(attr_list *l, const attr_handler *handlers, size_t len, void *udata) {

    if (!l) {
        return CKR_OK;
    }

    return attr_list_raw_invoke_handlers(attr_list_get_ptr(l), attr_list_get_count(l),
            handlers, len, udata);
}

CK_RV attr_typify(CK_ATTRIBUTE_PTR attrs, CK_ULONG cnt, attr_list **copy) {

    attr_list *c = attr_list_new();
    if (!c) {
        return CKR_HOST_MEMORY;
    }

    CK_ULONG i;
    for (i=0; i < cnt; i++) {
        CK_ATTRIBUTE_PTR a = &attrs[i];
        attr_handler2 *h = attr_lookup(a->type);
        CK_RV rv = add_type_copy(a, h->memtype, c);
        if (rv != CKR_OK) {
            attr_list_free(c);
            return rv;
        }
    }

    *copy = c;

    return CKR_OK;
}

CK_RV attr_list_dup(attr_list *old, attr_list **new) {
    assert(old);
    assert(new);

    CK_RV rv = CKR_GENERAL_ERROR;

    /* create the container */
    attr_list *tmp = calloc(1, sizeof(attr_list));
    if (!tmp) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    /* create the attribute list */
    tmp->attrs = calloc(old->max, sizeof(CK_ATTRIBUTE));
    if (!tmp->attrs) {
        LOGE("oom");
        free(tmp);
        return CKR_HOST_MEMORY;
    }
    tmp->max = old->max;

    /* deep copy the attrs */
    size_t i;
    for (i=0; i < old->count; i++) {
        CK_ATTRIBUTE_PTR o = &old->attrs[i];
        CK_ATTRIBUTE_PTR n = &tmp->attrs[i];

        n->type = o->type;
        if (o->pValue && o->ulValueLen) {
            rv = type_mem_dup(o->pValue, o->ulValueLen, &n->pValue);
            if (rv != CKR_OK) {
                goto error;
            }
            n->ulValueLen = o->ulValueLen;
        }

        tmp->count++;
    }

    *new = tmp;

    return CKR_OK;

error:
    attr_list_free(tmp);
    return rv;
}

CK_ATTRIBUTE_PTR attr_get_attribute_by_type_raw(CK_ATTRIBUTE_PTR haystack, CK_ULONG haystack_count,
        CK_ATTRIBUTE_TYPE needle) {

    assert(haystack);

    CK_ULONG i;
    for (i=0; i < haystack_count; i++) {

        CK_ATTRIBUTE_PTR a = &haystack[i];
        if (a->type == needle) {
            return a;
        }
    }

    return NULL;
}

CK_ATTRIBUTE_PTR attr_get_attribute_by_type(attr_list *haystack, CK_ATTRIBUTE_TYPE needle) {

    assert(haystack);

    return attr_get_attribute_by_type_raw(haystack->attrs, haystack->count, needle);
}

attr_list *attr_list_append_attrs(
        attr_list *old_attrs,
        attr_list **new_attrs) {

    if (!(*new_attrs)) {
        return old_attrs;
    }

    if (!old_attrs) {
        return *new_attrs;
    }

    /* todo safe addition */
    CK_ULONG old_len = attr_list_get_count(old_attrs);
    CK_ULONG new_len = attr_list_get_count(*new_attrs);

    CK_ULONG total_len = 0;
    safe_add(total_len, new_len, old_len);

    if (!new_len) {
        attr_list_free(*new_attrs);
        *new_attrs = NULL;
        return old_attrs;
    }

    // need to fit 500 have space for 16
    if (total_len > old_attrs->max) {

        size_t blocks = total_len / ALLOC_LEN;
        safe_adde(blocks, total_len % ALLOC_LEN ? 1 : 0);

        CK_ULONG alloc_items = 0;
        safe_mul(alloc_items, blocks, ALLOC_LEN);

        size_t bytes = 0;
        safe_mul(bytes, alloc_items, sizeof(CK_ATTRIBUTE));
        void *tmp = realloc(old_attrs->attrs, bytes);
        if (!tmp) {
            return NULL;
        }
        old_attrs->attrs = tmp;
        CK_ATTRIBUTE_PTR clear_point = &old_attrs->attrs[old_attrs->max];

        /* clear the delta */
        size_t delta = alloc_items - old_attrs->max;
        safe_mul(bytes, delta, sizeof(CK_ATTRIBUTE));
        memset(clear_point, 0, bytes);
        old_attrs->max = alloc_items;
    }

    CK_ATTRIBUTE_PTR cpy_point = &old_attrs->attrs[old_len];

    size_t bytes = 0;
    safe_mul(bytes, new_len,  sizeof(CK_ATTRIBUTE));

    memcpy(cpy_point, (*new_attrs)->attrs, bytes);

    old_attrs->count = total_len;

    free((*new_attrs)->attrs);
    free(*new_attrs);
    *new_attrs = NULL;

    return old_attrs;
}

CK_RV attr_common_add_storage(attr_list **storage_attrs) {

    CK_RV rv = CKR_GENERAL_ERROR;

    CK_OBJECT_CLASS cka_class = attr_list_get_CKA_CLASS(*storage_attrs, CK_OBJECT_CLASS_BAD);
    if (cka_class == CK_OBJECT_CLASS_BAD) {
        LOGE("Expected object to have CKA_CLASS");
        return CKR_GENERAL_ERROR;
    }

    attr_list *new_attrs = attr_list_new();
    if (!new_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    /* currently immutable */
    bool r = attr_list_add_bool(new_attrs, CKA_TOKEN, CK_TRUE);
    goto_error_false(r);
    r = attr_list_add_bool(new_attrs, CKA_MODIFIABLE, CK_TRUE);
    goto_error_false(r);
    r = attr_list_add_bool(new_attrs, CKA_COPYABLE, CK_TRUE);
    goto_error_false(r);
    r = attr_list_add_bool(new_attrs, CKA_DESTROYABLE, CK_TRUE);
    goto_error_false(r);

    /* defaults */
    CK_BBOOL defpriv = ((cka_class == CKO_PRIVATE_KEY) ||
            (cka_class == CKO_SECRET_KEY)              ||
            (cka_class == CKO_DATA)) ?
                CK_TRUE : CK_FALSE;

    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*storage_attrs, CKA_PRIVATE);
    if (!a) {
        r = attr_list_add_bool(new_attrs, CKA_PRIVATE, defpriv);
        goto_error_false(r);
    }

    a = attr_get_attribute_by_type(*storage_attrs, CKA_LABEL);
    if (!a) {
        r = attr_list_add_buf(new_attrs, CKA_LABEL, NULL, 0);
        goto_error_false(r);
    }

    *storage_attrs = attr_list_append_attrs(*storage_attrs,
            &new_attrs);
    goto_error_false(*storage_attrs);
    return CKR_OK;

error:
    attr_list_free(new_attrs);

    return rv;
}

CK_RV attr_common_add_data(attr_list **data_attrs) {

    CK_RV rv = CKR_HOST_MEMORY;

    /* expected */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*data_attrs, CKA_VALUE);
    if (!a) {
        LOGE("Expected object to have CKA_VALUE");
        return CKR_TEMPLATE_INCOMPLETE;
    } else  if (!a->ulValueLen || !a->pValue) {
        LOGE("CKA_VALUE bad, got len: %lu, pValue: %s", a->ulValueLen,
                a->pValue ? "(set)" : "(null)");
        return CKR_ATTRIBUTE_VALUE_INVALID;
    }

    attr_list *new_attrs = attr_list_new();
    if (!new_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    a = attr_get_attribute_by_type(*data_attrs, CKA_OBJECT_ID);
    if (!a) {
        bool r = attr_list_add_buf(new_attrs, CKA_APPLICATION, NULL, 0);
        goto_error_false(r);
    }

    a = attr_get_attribute_by_type(*data_attrs, CKA_APPLICATION);
    if (!a) {
        bool r = attr_list_add_buf(new_attrs, CKA_APPLICATION, NULL, 0);
        goto_error_false(r);
    }

    *data_attrs = attr_list_append_attrs(*data_attrs,
            &new_attrs);
    goto_error_false(*data_attrs);

    return attr_common_add_storage(data_attrs);

error:
    attr_list_free(new_attrs);

    return rv;
}

static CK_RV attr_common_add_key(attr_list **key_attrs) {

    CK_RV rv = CKR_HOST_MEMORY;

    /* expected */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*key_attrs, CKA_KEY_TYPE);
    if (!a) {
        LOGE("Expected object to have CKA_KEY_TYPE");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*key_attrs, CKA_LOCAL);
    if (!a) {
        LOGE("Expected object to have CKA_LOCAL");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*key_attrs, CKA_ALLOWED_MECHANISMS);
    if (!a) {
        LOGE("Expected object to have CKA_ALLOWED_MECHANISMS");
        return CKR_GENERAL_ERROR;
    }

    attr_list *new_attrs = attr_list_new();
    if (!new_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    /* defaults */
    a = attr_get_attribute_by_type(*key_attrs, CKA_ID);
    if (!a) {
        bool r = attr_list_add_buf(new_attrs, CKA_ID, NULL, 0);
        goto_error_false(r);
    }

    a = attr_get_attribute_by_type(*key_attrs, CKA_START_DATE);
    if (!a) {
        bool r = attr_list_add_buf(new_attrs, CKA_START_DATE, NULL, 0);
        goto_error_false(r);
    }

    a = attr_get_attribute_by_type(*key_attrs, CKA_END_DATE);
    if (!a) {
        bool r = attr_list_add_buf(new_attrs, CKA_END_DATE, NULL, 0);
        goto_error_false(r);
    }

    a = attr_get_attribute_by_type(*key_attrs, CKA_DERIVE);
    if (!a) {
        bool r = attr_list_add_bool(new_attrs, CKA_DERIVE, CK_FALSE);
        goto_error_false(r);
    }


    *key_attrs = attr_list_append_attrs(*key_attrs, &new_attrs);
    goto_error_false(*key_attrs);

    return attr_common_add_storage(key_attrs);

error:
    attr_list_free(new_attrs);

    return rv;
}

static CK_RV attr_common_add_publickey(attr_list **public_attrs) {

    CK_RV rv = CKR_HOST_MEMORY;

    /* expected */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*public_attrs, CKA_ENCRYPT);
    if (!a) {
        LOGE("Expected object to have CKA_ENCRYPT");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*public_attrs, CKA_VERIFY);
    if (!a) {
        LOGE("Expected object to have CKA_VERIFY");
        return CKR_GENERAL_ERROR;
    }

    attr_list *new_attrs = attr_list_new();
    if (!new_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    /* defaults */
    a = attr_get_attribute_by_type(*public_attrs, CKA_SUBJECT);
    if (!a) {
        bool r = attr_list_add_buf(new_attrs, CKA_SUBJECT, NULL, 0);
        goto_error_false(r);
    }

    bool r = attr_list_add_bool(new_attrs, CKA_SUBJECT, CK_FALSE);
    goto_error_false(r);

    r = attr_list_add_bool(new_attrs, CKA_TRUSTED, CK_FALSE);
    goto_error_false(r);

    r = attr_list_add_buf(new_attrs, CKA_WRAP_TEMPLATE, NULL, 0);
    goto_error_false(r);

    r = attr_list_add_buf(new_attrs, CKA_PUBLIC_KEY_INFO, NULL, 0);
    goto_error_false(r);

    r = attr_list_add_int(new_attrs, CKA_CLASS, CKO_PUBLIC_KEY);
    goto_error_false(r);

    /* the template may ask for it: C_WrapKey with an RSA key is done in software */
    a = attr_get_attribute_by_type(*public_attrs, CKA_WRAP);
    if (!a) {
        r = attr_list_add_bool(new_attrs, CKA_WRAP, CK_FALSE);
        goto_error_false(r);
    }

    /* the template may ask for it: C_EncapsulateKey needs only the public key */
    a = attr_get_attribute_by_type(*public_attrs, CKA_ENCAPSULATE);
    if (!a) {
        r = attr_list_add_bool(new_attrs, CKA_ENCAPSULATE, CK_FALSE);
        goto_error_false(r);
    }

    /* empty, as CKA_WRAP_TEMPLATE: a key with one isn't used to encapsulate (see wrap.h) */
    a = attr_get_attribute_by_type(*public_attrs, CKA_ENCAPSULATE_TEMPLATE);
    if (!a) {
        r = attr_list_add_buf(new_attrs, CKA_ENCAPSULATE_TEMPLATE, NULL, 0);
        goto_error_false(r);
    }

    /* an RSA key pair's template may ask for it, see tpm.c's apply_usage() */
    a = attr_get_attribute_by_type(*public_attrs, CKA_VERIFY_RECOVER);
    if (!a) {
        r = attr_list_add_bool(new_attrs, CKA_VERIFY_RECOVER, CK_FALSE);
        goto_error_false(r);
    }

    *public_attrs = attr_list_append_attrs(*public_attrs, &new_attrs);
    goto_error_false(*public_attrs);

    return attr_common_add_key(public_attrs);

error:
    attr_list_free(new_attrs);

    return rv;
}

static CK_RV rsa_gen_mechs(attr_list *new_pub_attrs, attr_list *new_priv_attrs) {

    /* XXX These are hardcoded for now */
    CK_MECHANISM_TYPE t[] = {
        CKM_RSA_X_509,
        CKM_RSA_PKCS_OAEP,
        CKM_RSA_PKCS,
        CKM_SHA1_RSA_PKCS,
        CKM_SHA256_RSA_PKCS,
        CKM_SHA384_RSA_PKCS,
        CKM_SHA512_RSA_PKCS,
        CKM_RSA_PKCS_PSS,
        CKM_SHA1_RSA_PKCS_PSS,
        CKM_SHA256_RSA_PKCS_PSS,
        CKM_SHA384_RSA_PKCS_PSS,
        CKM_SHA512_RSA_PKCS_PSS,
    };

    if (new_pub_attrs) {
        bool r = attr_list_add_int_seq(new_pub_attrs, CKA_ALLOWED_MECHANISMS,
                (CK_BYTE_PTR)&t, sizeof(t));
        goto_error_false(r);
    }

    if (new_priv_attrs) {
        bool r = attr_list_add_int_seq(new_priv_attrs, CKA_ALLOWED_MECHANISMS,
            (CK_BYTE_PTR)&t, sizeof(t));
        goto_error_false(r);
    }

    return CKR_OK;

error:
    return CKR_GENERAL_ERROR;
}

CK_RV attr_common_add_RSA_publickey(attr_list **public_attrs) {

    CK_RV rv = CKR_GENERAL_ERROR;

    attr_list *new_attrs = attr_list_new();
    if (!new_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    /* default if not set */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*public_attrs, CKA_MODULUS_BITS);
    if (!a) {
        a = attr_get_attribute_by_type(*public_attrs, CKA_MODULUS);
        if (!a) {
            LOGE("Expected object to have CKA_MODULUS");
            goto error;
        }

        CK_ULONG modulus_bits = 0;
        safe_mul(modulus_bits, a->ulValueLen, 8);
        bool r = attr_list_add_int(new_attrs, CKA_MODULUS_BITS, modulus_bits);
        goto_error_false(r);
    }

    /* populate CKA_ALLOWED_MECHANISMS */
    rv = rsa_gen_mechs(*public_attrs, NULL);
    if (rv != CKR_OK) {
        LOGE("Could not add RSA public mechanisms");
        goto error;
    }

    *public_attrs = attr_list_append_attrs(*public_attrs, &new_attrs);
    goto_error_false(*public_attrs);

    return attr_common_add_publickey(public_attrs);
error:
    attr_list_free(new_attrs);

    return rv;
}

static CK_RV attr_common_add_EC_publickey(attr_list **public_attrs) {

    /* expected */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*public_attrs, CKA_EC_POINT);
    if (!a) {
        LOGE("Expected object to have CKA_EC_POINT");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*public_attrs, CKA_EC_PARAMS);
    if (!a) {
        LOGE("Expected object to have CKA_EC_PARAMS");
        return CKR_GENERAL_ERROR;
    }

    return attr_common_add_publickey(public_attrs);
}

static CK_RV attr_common_add_privatekey(attr_list **private_attrs) {

    CK_RV rv = CKR_HOST_MEMORY;

    /* expected */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*private_attrs, CKA_DECRYPT);
    if (!a) {
        LOGE("Expected object to have CKA_DECRYPT");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*private_attrs, CKA_SIGN);
    if (!a) {
        LOGE("Expected object to have CKA_SIGN");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*private_attrs, CKA_EXTRACTABLE);
    if (!a) {
        LOGE("Expected object to have CKA_EXTRACTABLE");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*private_attrs, CKA_ALWAYS_SENSITIVE);
    if (!a) {
        LOGE("Expected object to have CKA_ALWAYS_SENSITIVE");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*private_attrs, CKA_NEVER_EXTRACTABLE);
    if (!a) {
        LOGE("Expected object to have CKA_NEVER_EXTRACTABLE");
        return CKR_GENERAL_ERROR;
    }

    attr_list *new_attrs = attr_list_new();
    if (!new_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    /* defaults */
    a = attr_get_attribute_by_type(*private_attrs, CKA_SUBJECT);
    if (!a) {
        bool r = attr_list_add_buf(new_attrs, CKA_SUBJECT, NULL, 0);
        goto_error_false(r);
    }

    a = attr_get_attribute_by_type(*private_attrs, CKA_ALWAYS_AUTHENTICATE);
    if (!a) {
        bool r = attr_list_add_bool(new_attrs, CKA_ALWAYS_AUTHENTICATE, CK_FALSE);
        goto_error_false(r);
    }

    /* the key generator sets it from the template, see tpm.c's apply_usage() */
    bool r = true;
    a = attr_get_attribute_by_type(*private_attrs, CKA_SIGN_RECOVER);
    if (!a) {
        r = attr_list_add_bool(new_attrs, CKA_SIGN_RECOVER, CK_FALSE);
        goto_error_false(r);
    }

    r = attr_list_add_bool(new_attrs, CKA_SENSITIVE, CK_FALSE);
    goto_error_false(r);


    /* the key generator sets it from the template, see tpm.c's apply_usage() */
    a = attr_get_attribute_by_type(*private_attrs, CKA_UNWRAP);
    if (!a) {
        r = attr_list_add_bool(new_attrs, CKA_UNWRAP, CK_FALSE);
        goto_error_false(r);
    }

    /* the key generator sets it from the template, see tpm.c's apply_usage() */
    a = attr_get_attribute_by_type(*private_attrs, CKA_DECAPSULATE);
    if (!a) {
        r = attr_list_add_bool(new_attrs, CKA_DECAPSULATE, CK_FALSE);
        goto_error_false(r);
    }

    /* empty, as CKA_UNWRAP_TEMPLATE: a key with one isn't used to decapsulate (see wrap.h) */
    a = attr_get_attribute_by_type(*private_attrs, CKA_DECAPSULATE_TEMPLATE);
    if (!a) {
        r = attr_list_add_buf(new_attrs, CKA_DECAPSULATE_TEMPLATE, NULL, 0);
        goto_error_false(r);
    }

    r = attr_list_add_bool(new_attrs, CKA_WRAP_WITH_TRUSTED, CK_FALSE);
    goto_error_false(r);

    r = attr_list_add_buf(new_attrs, CKA_UNWRAP_TEMPLATE, NULL, 0);
    goto_error_false(r);

    r = attr_list_add_buf(new_attrs, CKA_PUBLIC_KEY_INFO, NULL, 0);
    goto_error_false(r);

    r = attr_list_add_int(new_attrs, CKA_CLASS, CKO_PRIVATE_KEY);
    goto_error_false(r);

    *private_attrs = attr_list_append_attrs(*private_attrs, &new_attrs);
    goto_error_false(*private_attrs);

    return attr_common_add_key(private_attrs);

error:
    attr_list_free(new_attrs);

    return rv;
}

static CK_RV attr_common_add_RSA_privatekey(attr_list **private_attrs) {

    CK_RV rv = CKR_HOST_MEMORY;

    /* expected */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*private_attrs, CKA_MODULUS);
    if (!a) {
        LOGE("Expected object to have CKA_MODULUS");
        return CKR_GENERAL_ERROR;
    }

    a = attr_get_attribute_by_type(*private_attrs, CKA_PUBLIC_EXPONENT);
    if (!a) {
        LOGE("Expected object to have CKA_PUBLIC_EXPONENT");
        return CKR_GENERAL_ERROR;
    }

    attr_list *new_attrs = NULL;

    a = attr_get_attribute_by_type(*private_attrs, CKA_MODULUS_BITS);
    if (!a) {

        new_attrs = attr_list_new();
        if (!new_attrs) {
            LOGE("oom");
            return CKR_HOST_MEMORY;
        }

        a = attr_get_attribute_by_type(*private_attrs, CKA_MODULUS);
        /* we checked above this cant fail */
        assert(a);
        CK_ULONG modulus_bits = 0;
        safe_mul(modulus_bits, a->ulValueLen, 8);
        bool r = attr_list_add_int(new_attrs, CKA_MODULUS_BITS, modulus_bits);
        goto_error_false(r);
    }

    *private_attrs = attr_list_append_attrs(*private_attrs, &new_attrs);
    goto_error_false(*private_attrs);

    return attr_common_add_privatekey(private_attrs);

error:
    attr_list_free(new_attrs);

    return rv;
}

static CK_RV attr_common_add_EC_privatekey(attr_list **private_attrs) {

    /* expected */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*private_attrs, CKA_EC_POINT);
    if (!a) {
        LOGE("Expected object to have CKA_EC_POINT");
        return CKR_GENERAL_ERROR;
    }

    return attr_common_add_privatekey(private_attrs);
}

/*
 * Add required attributes to the RSA objects based on:
 *   - http://docs.oasis-open.org/pkcs11/pkcs11-curr/v2.40/errata01/os/pkcs11-curr-v2.40-errata01-os-complete.html#_Toc441850406
 *     - 2.1.2 and 2.1.3
 */
static CK_RV rsa_add_missing_attrs(attr_list **public_attrs, attr_list **private_attrs) {

    CK_RV rv = CKR_HOST_MEMORY;

    attr_list *new_pub_attrs = attr_list_new();
    if (!new_pub_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    attr_list *new_priv_attrs = attr_list_new();
    if (!new_priv_attrs) {
        attr_list_free(new_pub_attrs);
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    rv = rsa_gen_mechs(new_pub_attrs, new_priv_attrs);
    if (rv != CKR_OK) {
        goto error;
    }

    bool r = attr_list_add_int(new_pub_attrs, CKA_KEY_TYPE, CKK_RSA);
    goto_error_false(r);

    r = attr_list_add_int(new_priv_attrs, CKA_KEY_TYPE, CKK_RSA);
    goto_error_false(r);

    *public_attrs = attr_list_append_attrs(*public_attrs, &new_pub_attrs);
    goto_error_false(*public_attrs);


    *private_attrs = attr_list_append_attrs(*private_attrs, &new_priv_attrs);
    goto_error_false(*private_attrs);

    rv = attr_common_add_RSA_privatekey(private_attrs);
    if (rv != CKR_OK) {
        goto error;
    }

    rv = attr_common_add_RSA_publickey(public_attrs);
    if (rv != CKR_OK) {
        goto error;
    }
    return CKR_OK;

error:
    attr_list_free(new_priv_attrs);
    attr_list_free(new_pub_attrs);

    return rv;
}

static CK_RV ecc_gen_mechs(attr_list *new_pub_attrs, attr_list *new_priv_attrs) {

    /* XXX These are hardcoded for now */
    CK_MECHANISM_TYPE t[] = {
        CKM_ECDSA,
        CKM_ECDSA_SHA1,
        CKM_ECDSA_SHA256,
        CKM_ECDSA_SHA384,
        CKM_ECDSA_SHA512,
        CKM_ECDH1_DERIVE,
    };

    bool r = attr_list_add_int_seq(new_pub_attrs, CKA_ALLOWED_MECHANISMS,
            (CK_BYTE_PTR)&t, sizeof(t));
    goto_error_false(r);

    r = attr_list_add_int_seq(new_priv_attrs, CKA_ALLOWED_MECHANISMS,
            (CK_BYTE_PTR)&t, sizeof(t));
    goto_error_false(r);

    return CKR_OK;

error:
    return CKR_GENERAL_ERROR;
}

static CK_RV ecc_add_missing_attrs(attr_list **public_attrs, attr_list **private_attrs) {

    CK_RV rv = CKR_HOST_MEMORY;

    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(*public_attrs, CKA_EC_PARAMS);
    if (!a) {
        LOGE("CKA_EC_PARAMS missing");
        return CKR_GENERAL_ERROR;
    }

    attr_list *new_pub_attrs = attr_list_new();
    if (!new_pub_attrs) {
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    attr_list *new_priv_attrs = attr_list_new();
    if (!new_priv_attrs) {
        attr_list_free(new_pub_attrs);
        LOGE("oom");
        return CKR_HOST_MEMORY;
    }

    bool r = attr_list_add_buf(new_pub_attrs, CKA_EC_PARAMS,
            a->pValue, a->ulValueLen);
    goto_error_false(r);

    rv = ecc_gen_mechs(new_pub_attrs, new_priv_attrs);
    if (rv != CKR_OK) {
        goto error;
    }

    /* clients behave better when EC_PRIVATE objects have CKA_EC_PARAMS */
    a = attr_get_attribute_by_type(*public_attrs, CKA_EC_PARAMS);
    if (!a) {
        LOGE("Expected object to have CKA_EC_PARAMS");
        goto error;
    }

    r = attr_list_add_buf(new_priv_attrs, CKA_EC_PARAMS, a->pValue, a->ulValueLen);
    goto_error_false(r);


    r = attr_list_add_int(new_pub_attrs, CKA_KEY_TYPE, CKK_EC);
    goto_error_false(r);

    r = attr_list_add_int(new_priv_attrs, CKA_KEY_TYPE, CKK_EC);
    goto_error_false(r);

    *private_attrs = attr_list_append_attrs(*private_attrs, &new_priv_attrs);
    goto_error_false(*private_attrs);

    *public_attrs = attr_list_append_attrs(*public_attrs, &new_pub_attrs);
    goto_error_false(*public_attrs);

    rv = attr_common_add_EC_privatekey(private_attrs);
    if (rv != CKR_OK) {
        goto error;
    }

    return attr_common_add_EC_publickey(public_attrs);

error:
    attr_list_free(new_priv_attrs);
    attr_list_free(new_pub_attrs);

    return rv;
}

static bool type_in(CK_ATTRIBUTE_TYPE type, const CK_ATTRIBUTE_TYPE types[], size_t len) {

    size_t i;
    for (i = 0; i < len; i++) {
        if (types[i] == type) {
            return true;
        }
    }

    return false;
}

/*
 * Picks, from the attributes the TPM key implies, the ones to add to a template:
 *  - strict: added if the template lacks them; if it has them, their values must match.
 *  - skip: never added: they mean nothing for this object.
 * Any other is added if the template lacks it; if it has it, the template's value stands, and isn't
 * added a second time. (The attributes only the token sets, as CKA_LOCAL, are refused in a template
 * before the key is made: see attr_refuse_token_set().)
 */
static CK_RV attr_conditional_add(
        attr_list *search_attrs,                                    /* look in this list */
        const CK_ATTRIBUTE_TYPE strict[], size_t strict_len,
        const CK_ATTRIBUTE_TYPE skip[], size_t skip_len,
        attr_list *ext_attrs,                                       /* from this list of attributes */
        attr_list **filtered_attrs) {                               /* and return them to me */

    assert(filtered_attrs);

    attr_handler2 *h;

    attr_list *d = attr_list_new();
    if (!d) {
        return CKR_HOST_MEMORY;
    }

    CK_ULONG c;
    for (c = 0; c < ext_attrs->count; c++) {
        /* current extra attribute we're examining */
        CK_ATTRIBUTE_PTR cur = &ext_attrs->attrs[c];

        if (type_in(cur->type, skip, skip_len)) {
            continue;
        }

        CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(search_attrs, cur->type);
        if (a && type_in(cur->type, strict, strict_len)) {
            if (a->ulValueLen != cur->ulValueLen
                    || memcmp(a->pValue, cur->pValue, cur->ulValueLen)) {
                LOGE("User specified and TPM specified attr mismatch: 0x%lx",
                        cur->type);
                attr_list_free(d);
                return CKR_TEMPLATE_INCONSISTENT;
            }
            continue;
        }

        if (a) {
            continue;
        }

        /* add it, shallow copy ok; a kept template is already in its kept form */
        h = attr_lookup(cur->type);
        assert(h);
        CK_RV rv = attr_is_template(cur->type) && cur->ulValueLen ?
                (_attr_list_add(d, cur->type, cur->ulValueLen, cur->pValue, TYPE_BYTE_TEMP_SEQ) ?
                        CKR_OK : CKR_HOST_MEMORY) :
                add_type_copy(cur, h->memtype, d);
        if (rv != CKR_OK) {
            attr_list_free(d);
            return rv;
        }
    }

    if (!d->count) {
        attr_list_free(d);
        *filtered_attrs = NULL;
    } else {
        *filtered_attrs = d;
    }

    return CKR_OK;
}

CK_RV attr_refuse_trusted(CK_ATTRIBUTE_PTR templ, CK_ULONG count) {

    if (count && !templ) {
        return CKR_ARGUMENTS_BAD;
    }

    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type_raw(templ, count, CKA_TRUSTED);
    if (!a) {
        return CKR_OK;
    }

    CK_BBOOL trusted = CK_TRUE;
    CK_RV rv = attr_CK_BBOOL(a, &trusted);
    if (rv != CKR_OK) {
        return rv;
    }

    if (trusted) {
        LOGE("CKA_TRUSTED=true is the SO's to set, not a template's");
        return CKR_ATTRIBUTE_READ_ONLY;
    }

    return CKR_OK;
}

/*
 * The attributes only the token sets, which PKCS#11 says can't be in a key template (CKR_ATTRIBUTE_READ_ONLY):
 * the object's CKA_UNIQUE_ID (4.4.1), whether the key was made on the token, how, and whether it was ever
 * extractable or not sensitive. An imported key's template may say CKA_LOCAL=false, which is true of it.
 * CKA_TRUSTED=true is refused too: see attr_refuse_trusted().
 */
CK_RV attr_refuse_token_set(CK_ATTRIBUTE_PTR templ, CK_ULONG count, bool importing) {

    static const CK_ATTRIBUTE_TYPE token_set[] = {
        CKA_UNIQUE_ID, CKA_LOCAL, CKA_KEY_GEN_MECHANISM, CKA_ALWAYS_SENSITIVE, CKA_NEVER_EXTRACTABLE,
    };

    if (count && !templ) {
        return CKR_ARGUMENTS_BAD;
    }

    CK_RV rv = attr_refuse_trusted(templ, count);
    if (rv != CKR_OK) {
        return rv;
    }

    CK_ULONG i;
    for (i = 0; i < count; i++) {
        if (!type_in(templ[i].type, token_set, ARRAY_LEN(token_set))) {
            continue;
        }

        CK_BBOOL local = CK_TRUE;
        if (importing && templ[i].type == CKA_LOCAL
                && attr_CK_BBOOL(&templ[i], &local) == CKR_OK && local == CK_FALSE) {
            continue;
        }

        LOGE("%s is set by the token, not by a key template", attr_get_name(templ[i].type));
        return CKR_ATTRIBUTE_READ_ONLY;
    }

    return CKR_OK;
}

/*
 * The token gives every object its CKA_UNIQUE_ID: a template for an operation that makes an object can't
 * (4.4.1, CKR_ATTRIBUTE_READ_ONLY).
 */
CK_RV attr_refuse_unique_id(CK_ATTRIBUTE_PTR templ, CK_ULONG count) {

    if (count && !templ) {
        return CKR_ARGUMENTS_BAD;
    }

    if (attr_get_attribute_by_type_raw(templ, count, CKA_UNIQUE_ID)) {
        LOGE("CKA_UNIQUE_ID is set by the token, not by a template");
        return CKR_ATTRIBUTE_READ_ONLY;
    }

    return CKR_OK;
}

CK_RV attr_add_missing_attrs(attr_list **public_attrs, attr_list **private_attrs,
        attr_list *ext_attrs, CK_MECHANISM_TYPE mech) {

    switch (mech) {
    case CKM_RSA_PKCS_KEY_PAIR_GEN:
        break;
    case CKM_EC_KEY_PAIR_GEN:
        break;
    default:
        LOGE("Unsupported keygen mechanism: 0x%lx", mech);
        return CKR_MECHANISM_INVALID;
    }

    CK_RV rv = CKR_GENERAL_ERROR;

    attr_list *filtered_pub_attrs = NULL;
    attr_list *filtered_priv_attrs = NULL;

    bool r = attr_list_add_int(*public_attrs, CKA_KEY_GEN_MECHANISM, mech);
    goto_error_false(r);

    r = attr_list_add_int(*private_attrs, CKA_KEY_GEN_MECHANISM, mech);
    goto_error_false(r);

    /*
     * We can't just blindly add the extra attributes, as we don't want the tpm specifying
     * attributes already in the template.
     *
     * The private key's usage attributes are what the TPM key was made for, so a template must
     * agree with them. The public key's CKA_VERIFY and CKA_ENCRYPT are software operations, so the
     * template's value stands, and they default to what the private key allows.
     */
    static const CK_ATTRIBUTE_TYPE private_strict[] = { CKA_SIGN, CKA_SIGN_RECOVER, CKA_DECRYPT, CKA_DERIVE };
    static const CK_ATTRIBUTE_TYPE private_skip[] = { CKA_VERIFY, CKA_ENCRYPT };
    static const CK_ATTRIBUTE_TYPE public_skip[] = { CKA_SIGN, CKA_SIGN_RECOVER, CKA_DECRYPT, CKA_DERIVE };

    rv = attr_conditional_add(
            *private_attrs,
            private_strict, ARRAY_LEN(private_strict),
            private_skip, ARRAY_LEN(private_skip),
            ext_attrs,
            &filtered_priv_attrs);
    if (rv != CKR_OK) {
        goto error;
    }

    rv = attr_conditional_add(
            *public_attrs,
            NULL, 0,
            public_skip, ARRAY_LEN(public_skip),
            ext_attrs,
            &filtered_pub_attrs);
    if (rv != CKR_OK) {
        goto error;
    }

    *private_attrs = attr_list_append_attrs(*private_attrs,
            &filtered_priv_attrs);
    goto_error_false(*private_attrs);

    *public_attrs = attr_list_append_attrs(*public_attrs,
            &filtered_pub_attrs);
    goto_error_false(*public_attrs);

    /* key type specific stuff */
    switch (mech) {
    case CKM_RSA_PKCS_KEY_PAIR_GEN:
        return rsa_add_missing_attrs(public_attrs, private_attrs);
        break;
    case CKM_EC_KEY_PAIR_GEN:
        return ecc_add_missing_attrs(public_attrs, private_attrs);
    }

    assert(0);
    LOGE("barn fire");
    return CKR_GENERAL_ERROR;

error:
    attr_list_free(filtered_priv_attrs);
    attr_list_free(filtered_pub_attrs);

    return rv;
}

static CK_RV check_attr(CK_ATTRIBUTE_PTR a, CK_BYTE memtype) {

    CK_BBOOL bbool;
    CK_RV rv = CKR_GENERAL_ERROR;

    /* validate sizes */
    CK_ULONG ulValueLen = a->ulValueLen;

    switch (memtype) {
    case TYPE_BYTE_INT:
        if (ulValueLen != sizeof(CK_ULONG)) {
            LOGE("ulValueLen(%lu) != sizeof(CK_ULONG)", ulValueLen);
            return CKR_MECHANISM_PARAM_INVALID;
        }
        break;
    case TYPE_BYTE_BOOL:
        rv = attr_CK_BBOOL(a, &bbool);
        if (rv != CKR_OK) {
            return rv;
        }
        break;
    case TYPE_BYTE_INT_SEQ:
        if (ulValueLen % sizeof(CK_ULONG)) {
            LOGE("ulValueLen(%lu) %% sizeof(CK_ULONG)",
                    ulValueLen % sizeof(CK_ULONG));
            return CKR_MECHANISM_PARAM_INVALID;
        }
        break;
    case TYPE_BYTE_HEX_STR:
        /* nothing to do */
        break;
    case TYPE_BYTE_TEMP_SEQ:
        return attr_template_check(a);
    default:
        LOGE("Unknown data type representation, got: %u",
                memtype);
        return CKR_GENERAL_ERROR;
    }

    return CKR_OK;
}

CK_RV attr_list_update_entry(attr_list *attrs, CK_ATTRIBUTE_PTR untrusted_attr) {
    assert(attrs);
    assert(untrusted_attr);

    CK_ATTRIBUTE_TYPE t = untrusted_attr->type;

    attr_handler2 *handler = attr_lookup(t);
    assert(handler);

    CK_ATTRIBUTE_PTR found = attr_get_attribute_by_type(attrs, t);
    if (!found) {
        LOGE("Attribute entry not found");
        return CKR_GENERAL_ERROR;
    }

    /* validate the size like attr_list_append_entry() does */
    CK_RV rv = check_attr(untrusted_attr, handler->memtype);
    if (rv != CKR_OK) {
        return rv;
    }

    /* a template is kept with its members' values, not as the caller's array */
    if (attr_is_template(t)) {
        attr_list *kept = NULL;
        rv = attr_typify(untrusted_attr, 1, &kept);
        if (rv != CKR_OK) {
            return rv;
        }
        attr_pfree_cleanse(found);
        found->pValue = kept->attrs[0].pValue;
        found->ulValueLen = kept->attrs[0].ulValueLen;
        kept->attrs[0].pValue = NULL;
        kept->attrs[0].ulValueLen = 0;
        attr_list_free(kept);
        return CKR_OK;
    }

    void *pValue = untrusted_attr->pValue;
    CK_ULONG ulValueLen = untrusted_attr->ulValueLen;

    if (ulValueLen != found->ulValueLen) {
        void *new_pValue = type_zrealloc(found->pValue, ulValueLen, handler->memtype);
        if (!new_pValue) {
            LOGE("oom");
            return CKR_HOST_MEMORY;
        }
        /* update the found node with the new resized memory */
        found->ulValueLen = ulValueLen;
        found->pValue = new_pValue;
    }

    /* update the contents of memory with what was provided */
    memcpy(found->pValue, pValue, ulValueLen);

    return CKR_OK;
}

CK_RV attr_list_append_entry(attr_list **attrs, CK_ATTRIBUTE_PTR untrusted_attr) {
    assert(attrs);
    assert(*attrs);
    assert(untrusted_attr);

    CK_ATTRIBUTE_TYPE t = untrusted_attr->type;

    attr_handler2 *handler = attr_lookup(t);
    assert(handler);

    CK_RV rv = check_attr(untrusted_attr, handler->memtype);
    if (rv != CKR_OK) {
        return rv;
    }

    attr_list *new_item = NULL;
    rv = attr_typify(untrusted_attr, 1, &new_item);
    if (rv != CKR_OK) {
        LOGE("Could not typify attr: %lu", untrusted_attr->type);
        return rv;
    }

    attr_list *x = attr_list_append_attrs(
            *attrs,
            &new_item);
    if (!x) {
        attr_list_free(new_item);
        return CKR_GENERAL_ERROR;
    }

    *attrs = x;

    return CKR_OK;
}

const char *attr_get_name(CK_ATTRIBUTE_TYPE t) {

    attr_handler2 *attr = attr_lookup(t);
    assert(attr);
    assert(attr->name);
    return attr->name;
}

#define UTILS_GENERIC_ATTR_TYPE_CONVERT(T) \
    CK_RV attr_##T(CK_ATTRIBUTE_PTR attr, T *x) { \
      assert(attr); \
      assert(x); \
    \
        if (attr->ulValueLen != sizeof(*x)) { \
            return CKR_ATTRIBUTE_VALUE_INVALID; \
        } \
    \
        *x = *(T *)attr->pValue; \
    \
        return CKR_OK; \
    }

UTILS_GENERIC_ATTR_TYPE_CONVERT(CK_ULONG);
UTILS_GENERIC_ATTR_TYPE_CONVERT(CK_BBOOL);
UTILS_GENERIC_ATTR_TYPE_CONVERT(CK_OBJECT_CLASS);
UTILS_GENERIC_ATTR_TYPE_CONVERT(CK_KEY_TYPE);

#define UTILS_GENERIC_EXTRACTOR(type, T) \
    T attr_list_get_##type(attr_list *attrs, T defvalue) { \
	    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(attrs, type); \
	    if (!a) { \
	        return defvalue; \
	    } \
	    T x = defvalue; \
		CK_RV rv = attr_##T(a, &x); \
		return rv != CKR_OK ? defvalue : x; \
    }

UTILS_GENERIC_EXTRACTOR(CKA_PRIVATE, CK_BBOOL);
UTILS_GENERIC_EXTRACTOR(CKA_CLASS,   CK_OBJECT_CLASS);
UTILS_GENERIC_EXTRACTOR(CKA_KEY_TYPE,   CK_KEY_TYPE);
UTILS_GENERIC_EXTRACTOR(CKA_TOKEN, CK_BBOOL);
UTILS_GENERIC_EXTRACTOR(CKA_DECRYPT, CK_BBOOL);
UTILS_GENERIC_EXTRACTOR(CKA_ENCRYPT, CK_BBOOL);
UTILS_GENERIC_EXTRACTOR(CKA_SIGN, CK_BBOOL);
UTILS_GENERIC_EXTRACTOR(CKA_VERIFY, CK_BBOOL);
UTILS_GENERIC_EXTRACTOR(CKA_SIGN_RECOVER, CK_BBOOL);
UTILS_GENERIC_EXTRACTOR(CKA_DERIVE, CK_BBOOL);
