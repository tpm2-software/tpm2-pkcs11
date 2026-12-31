/* SPDX-License-Identifier: BSD-2-Clause */
#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#include <cmocka.h>

#include "attrs.h"

static void test_config_parser_empty_seq(void **state) {
    (void) state;

    attr_list *attrs = attr_list_new();
    assert_non_null(attrs);

    bool r = attr_list_add_int(attrs, CKA_CLASS, CKO_CERTIFICATE);
    assert_true(r);

    r = attr_list_add_buf(attrs, CKA_ID, (CK_BYTE_PTR)"2132333435", 10);
    assert_true(r);

    r = attr_list_add_bool(attrs, CKA_DECRYPT, CK_TRUE);
    assert_true(r);

    /* test class */
    CK_ATTRIBUTE_PTR a = attr_get_attribute_by_type(attrs, CKA_CLASS);
    assert_non_null(a);
    CK_OBJECT_CLASS got_class = CKO_DATA;
    CK_RV rv = attr_CK_OBJECT_CLASS(a, &got_class);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(got_class, CKO_CERTIFICATE);

    /* test id */
    a = attr_get_attribute_by_type(attrs, CKA_ID);
    assert_non_null(a);
    assert_int_equal(a->ulValueLen, 10);
    assert_memory_equal(a->pValue, "2132333435", 10);

    /* test decrypt */
    a = attr_get_attribute_by_type(attrs, CKA_DECRYPT);
    assert_non_null(a);
    CK_BBOOL got_bool = CK_FALSE;
    rv = attr_CK_BBOOL(a, &got_bool);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(got_bool, CK_TRUE);

    /* test shouldn't be there */
    a = attr_get_attribute_by_type(attrs, CKA_SIGN);
    assert_null(a);

    attr_list_free(attrs);
}

/* A template attribute is kept with its members' values, not the caller's pointers */
static void test_template_kept(void **state) {
    (void) state;

    CK_BBOOL sensitive = CK_TRUE;
    CK_KEY_TYPE key_type = CKK_AES;
    CK_ATTRIBUTE members[] = {
        { CKA_SENSITIVE, &sensitive, sizeof(sensitive) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
    };
    CK_ATTRIBUTE templ[] = {
        { CKA_WRAP_TEMPLATE, members, sizeof(members) },
    };

    attr_list *attrs = NULL;
    CK_RV rv = attr_typify(templ, 1, &attrs);
    assert_int_equal(rv, CKR_OK);

    /* the caller's buffers change after the call */
    sensitive = CK_FALSE;
    key_type = CKK_GENERIC_SECRET;

    CK_ATTRIBUTE_PTR kept = attr_get_attribute_by_type(attrs, CKA_WRAP_TEMPLATE);
    assert_non_null(kept);

    /* a NULL pValue gets the array's length */
    CK_ATTRIBUTE t = { CKA_WRAP_TEMPLATE, NULL, 0 };
    rv = attr_template_get(kept, &t);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(t.ulValueLen, 2 * sizeof(CK_ATTRIBUTE));

    /* an array one member short is too small, and nothing is written */
    CK_ATTRIBUTE out[3];
    memset(out, 0xAA, sizeof(out));
    t.pValue = out;
    t.ulValueLen = sizeof(CK_ATTRIBUTE);
    rv = attr_template_get(kept, &t);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);
    assert_int_equal(t.ulValueLen, CK_UNAVAILABLE_INFORMATION);
    CK_BYTE untouched[sizeof(out)];
    memset(untouched, 0xAA, sizeof(untouched));
    assert_memory_equal(out, untouched, sizeof(out));

    /* NULL member buffers get their lengths and types; the third member isn't touched */
    memset(out, 0, sizeof(out));
    out[2].type = CKA_LABEL;
    t.ulValueLen = sizeof(out);
    rv = attr_template_get(kept, &t);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(t.ulValueLen, 2 * sizeof(CK_ATTRIBUTE));
    assert_int_equal(out[0].type, CKA_SENSITIVE);
    assert_int_equal(out[0].ulValueLen, sizeof(CK_BBOOL));
    assert_null(out[0].pValue);
    assert_int_equal(out[1].type, CKA_KEY_TYPE);
    assert_int_equal(out[1].ulValueLen, sizeof(CK_KEY_TYPE));
    assert_int_equal(out[2].type, CKA_LABEL);

    /* a member buffer too small is CK_UNAVAILABLE_INFORMATION, the others are still read */
    CK_BBOOL got_sensitive = CK_FALSE;
    CK_BYTE short_buf[1] = { 0 };
    out[0].pValue = &got_sensitive;
    out[1].pValue = short_buf;
    out[1].ulValueLen = sizeof(short_buf);
    rv = attr_template_get(kept, &t);
    assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);
    assert_int_equal(out[0].ulValueLen, sizeof(CK_BBOOL));
    assert_int_equal(got_sensitive, CK_TRUE);
    assert_int_equal(out[1].ulValueLen, CK_UNAVAILABLE_INFORMATION);
    assert_int_equal(short_buf[0], 0);

    /* with room for both, the values are the ones the template was made with */
    CK_KEY_TYPE got_type = 0;
    out[1].pValue = &got_type;
    out[1].ulValueLen = sizeof(got_type);
    rv = attr_template_get(kept, &t);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(got_type, CKK_AES);
    assert_ptr_equal(out[1].pValue, &got_type);

    /* a search matches the same members in any order, and nothing else */
    CK_BBOOL s_true = CK_TRUE;
    CK_BBOOL s_false = CK_FALSE;
    CK_KEY_TYPE s_aes = CKK_AES;
    CK_ATTRIBUTE same[] = {
        { CKA_KEY_TYPE, &s_aes, sizeof(s_aes) },
        { CKA_SENSITIVE, &s_true, sizeof(s_true) },
    };
    CK_ATTRIBUTE other[] = {
        { CKA_KEY_TYPE, &s_aes, sizeof(s_aes) },
        { CKA_SENSITIVE, &s_false, sizeof(s_false) },
    };
    CK_ATTRIBUTE twice[] = {
        { CKA_KEY_TYPE, &s_aes, sizeof(s_aes) },
        { CKA_KEY_TYPE, &s_aes, sizeof(s_aes) },
    };
    CK_ATTRIBUTE search = { CKA_WRAP_TEMPLATE, same, sizeof(same) };
    assert_true(attr_template_matches(kept, &search));
    search.ulValueLen = sizeof(CK_ATTRIBUTE);
    assert_false(attr_template_matches(kept, &search));
    search.pValue = other;
    search.ulValueLen = sizeof(other);
    assert_false(attr_template_matches(kept, &search));
    search.pValue = twice;
    search.ulValueLen = sizeof(twice);
    assert_false(attr_template_matches(kept, &search));

    /* a copy is the same template */
    attr_list *dup = NULL;
    rv = attr_list_dup(attrs, &dup);
    assert_int_equal(rv, CKR_OK);
    search.pValue = same;
    search.ulValueLen = sizeof(same);
    assert_true(attr_template_matches(attr_get_attribute_by_type(dup, CKA_WRAP_TEMPLATE), &search));

    attr_list_free(dup);
    attr_list_free(attrs);
}

/* A template attribute that isn't an array of attribute values is refused */
static void test_template_refused(void **state) {
    (void) state;

    CK_BBOOL b = CK_TRUE;
    CK_ATTRIBUTE members[] = {
        { CKA_SENSITIVE, &b, sizeof(b) },
    };

    CK_ATTRIBUTE ragged = { CKA_UNWRAP_TEMPLATE, members, sizeof(members) - 1 };
    attr_list *attrs = NULL;
    assert_int_equal(attr_typify(&ragged, 1, &attrs), CKR_ATTRIBUTE_VALUE_INVALID);

    CK_ATTRIBUTE no_array = { CKA_DERIVE_TEMPLATE, NULL, sizeof(members) };
    assert_int_equal(attr_typify(&no_array, 1, &attrs), CKR_ATTRIBUTE_VALUE_INVALID);

    members[0].pValue = NULL;
    CK_ATTRIBUTE no_value = { CKA_DERIVE_TEMPLATE, members, sizeof(members) };
    assert_int_equal(attr_typify(&no_value, 1, &attrs), CKR_ATTRIBUTE_VALUE_INVALID);

    CK_ATTRIBUTE nested[] = {
        { CKA_WRAP_TEMPLATE, NULL, 0 },
    };
    CK_ATTRIBUTE outer = { CKA_DERIVE_TEMPLATE, nested, sizeof(nested) };
    assert_int_equal(attr_typify(&outer, 1, &attrs), CKR_ATTRIBUTE_VALUE_INVALID);

    /* an empty template is kept empty */
    CK_ATTRIBUTE empty = { CKA_WRAP_TEMPLATE, NULL, 0 };
    assert_int_equal(attr_typify(&empty, 1, &attrs), CKR_OK);
    CK_ATTRIBUTE t = { CKA_WRAP_TEMPLATE, NULL, 1 };
    assert_int_equal(attr_template_get(attr_get_attribute_by_type(attrs, CKA_WRAP_TEMPLATE), &t), CKR_OK);
    assert_int_equal(t.ulValueLen, 0);
    attr_list_free(attrs);
}

/* A template is kept in a fixed-width, little-endian form */
static void test_template_kept_form(void **state) {
    (void) state;

    CK_BBOOL b = CK_TRUE;
    CK_ATTRIBUTE members[] = {
        { CKA_SENSITIVE, &b, sizeof(b) },
    };
    CK_ATTRIBUTE templ = { CKA_WRAP_TEMPLATE, members, sizeof(members) };

    attr_list *attrs = NULL;
    assert_int_equal(attr_typify(&templ, 1, &attrs), CKR_OK);

    static const CK_BYTE expected[] = {
        'p', '1', '1', 't', 'm', 'p', 'l', '1',
        0x03, 0x01, 0, 0, 0, 0, 0, 0,       /* CKA_SENSITIVE, 0x103 */
        0x01, 0, 0, 0, 0, 0, 0, 0,          /* its length */
        CK_TRUE,
    };
    CK_ATTRIBUTE_PTR kept = attr_get_attribute_by_type(attrs, CKA_WRAP_TEMPLATE);
    assert_non_null(kept);
    assert_int_equal(kept->ulValueLen, sizeof(expected));
    assert_memory_equal(kept->pValue, expected, sizeof(expected));

    attr_list_free(attrs);
}

/* A value that isn't in the kept form, as a CKA_DERIVE_TEMPLATE stored by an older version, reads as empty */
static void test_template_old_form_is_empty(void **state) {
    (void) state;

    CK_BBOOL b = CK_TRUE;
    CK_ATTRIBUTE old_form[] = {
        { CKA_SENSITIVE, &b, sizeof(b) },
    };

    attr_list *attrs = attr_list_new();
    assert_non_null(attrs);
    assert_true(attr_list_add_buf(attrs, CKA_DERIVE_TEMPLATE, (CK_BYTE_PTR)old_form, sizeof(old_form)));
    CK_ATTRIBUTE_PTR kept = attr_get_attribute_by_type(attrs, CKA_DERIVE_TEMPLATE);

    CK_ATTRIBUTE out[1] = { 0 };
    CK_ATTRIBUTE t = { CKA_DERIVE_TEMPLATE, NULL, 0 };
    assert_int_equal(attr_template_get(kept, &t), CKR_OK);
    assert_int_equal(t.ulValueLen, 0);
    t.pValue = out;
    t.ulValueLen = sizeof(out);
    assert_int_equal(attr_template_get(kept, &t), CKR_OK);
    assert_int_equal(t.ulValueLen, 0);

    CK_ATTRIBUTE empty = { CKA_DERIVE_TEMPLATE, NULL, 0 };
    assert_true(attr_template_matches(kept, &empty));
    CK_ATTRIBUTE search = { CKA_DERIVE_TEMPLATE, old_form, sizeof(old_form) };
    assert_false(attr_template_matches(kept, &search));

    attr_list_free(attrs);
}

int main(int argc, char* argv[]) {
    (void) argc;
    (void) argv;

    const struct CMUnitTest tests[] = {
        cmocka_unit_test(test_config_parser_empty_seq),
        cmocka_unit_test(test_template_kept),
        cmocka_unit_test(test_template_refused),
        cmocka_unit_test(test_template_kept_form),
        cmocka_unit_test(test_template_old_form_is_empty),
    };

    return cmocka_run_group_tests(tests, NULL, NULL);
}
