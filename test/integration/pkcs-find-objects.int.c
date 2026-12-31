/* SPDX-License-Identifier: BSD-2-Clause */

#include "test.h"

struct test_info {
    CK_SESSION_HANDLE session;
};

static int test_setup(void **state) {

    test_info *info = calloc(1, sizeof(*info));
    assert_non_null(info);

    /* get the slots */
    CK_SLOT_ID slots[6];
    CK_ULONG count = ARRAY_LEN(slots);
    CK_RV rv = C_GetSlotList(true, slots, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, TOKEN_COUNT);

    /* open a session on slot 0 */
    CK_SESSION_HANDLE session;
    rv = C_OpenSession(slots[0], CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
            NULL, &session);
    assert_int_equal(rv, CKR_OK);

    /* assign to state */
    info->session = session;

    user_login(session);

    *state = info;

    /* success */
    return 0;
}

static int test_setup_by_label(void **state) {

    test_info *info = calloc(1, sizeof(*info));
    assert_non_null(info);

    /* get the slots */
    CK_SLOT_ID slots[6];
    CK_ULONG count = ARRAY_LEN(slots);
    CK_RV rv = C_GetSlotList(true, slots, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, TOKEN_COUNT);

    unsigned i;
    CK_SLOT_ID slot = ~0;
    for (i=0; i < count; i++) {
        CK_TOKEN_INFO info;
        rv = C_GetTokenInfo(slots[i], &info);
        assert_int_equal(rv, CKR_OK);

        int eq = !memcmp((char *)info.label, "import-keys                     ", sizeof(info.label));
        if (eq) {
            slot = slots[i];
            break;
        }
    }

    assert_true(i <= count - 1);

    /* open a session on found slot */
    CK_SESSION_HANDLE session;
    rv = C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL,
            NULL, &session);
    assert_int_equal(rv, CKR_OK);

    unsigned char upin[] = IMPORT_LABEL_USERPIN;
    rv = C_Login(session, CKU_USER, upin, sizeof(upin)-1);
    assert_int_equal(rv, CKR_OK);

    /* assign to state */
    info->session = session;

    *state = info;

    /* success */
    return 0;
}

static int test_teardown(void **state) {

    test_info *ti = test_info_from_state(state);

    CK_RV rv = C_Logout(ti->session);
    assert_int_equal(rv, CKR_OK);

    rv = C_CloseSession(ti->session);
    assert_int_equal(rv, CKR_OK);

    free(ti);

    return 0;
}

static void test_find_objects_aes_good(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->session;

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_AES;
    CK_ATTRIBUTE tmpl[] = {
      {CKA_CLASS, &key_class, sizeof(key_class)},
      {CKA_KEY_TYPE, &key_type, sizeof(key_type)},
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    /*
     * We know there are 3 secret key objects in the first item, so break up the calls
     * so we test state tracking across C_FindObject(). You can think of
     * C_FindObject like read, where it keeps moving the file pointer ahead,
     * and eventually returns EOF, in our case, count == 0.
     */
    unsigned i = 0;
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1];
    for (i=0; i < 3; i++) {
        rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
        assert_int_equal(rv, CKR_OK);
        assert_int_equal(count, ARRAY_LEN(objhandles));
    }

    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, 0);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);
}

static void do_test_find_objects_by_label(void **state, const char *key_label, unsigned expected) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->session;

    CK_ATTRIBUTE tmpl[] = {
      {CKA_LABEL, (void *)key_label, strlen(key_label)},
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    /*
     * There is only one key in the test db with the label "mykeylabel"
     */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[1024];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, expected);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);
}

static void test_find_objects_by_label(void **state) {

    do_test_find_objects_by_label(state, "mykeylabel", 1);
}

static void test_find_imported_objects_by_label(void **state) {

    /* imported key has a label duplicated on public and private portions */
    do_test_find_objects_by_label(state, "imported_key", 2);
}

static void test_find_objects_via_empty_template(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->session;

    CK_RV rv = C_FindObjectsInit(session, NULL, 0);
    assert_int_equal(rv, CKR_OK);

    /*
     * There are 4 keys in the test db with
     */
    CK_ULONG count;
    CK_OBJECT_HANDLE objhandles[6];
    rv = C_FindObjects(session, objhandles, ARRAY_LEN(objhandles), &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, ARRAY_LEN(objhandles));

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);
}

#define TEMPLATED_LABEL "nested-template-key"

/*
 * Makes an AES key whose wrap, unwrap and derive templates are
 * { CKA_SENSITIVE = true, CKA_KEY_TYPE = CKK_AES }. The templates live in this
 * function's frame, so the module has to keep the values, not the pointers.
 */
static CK_OBJECT_HANDLE gen_templated_aes(CK_SESSION_HANDLE session, CK_BBOOL token) {

    CK_BBOOL sensitive = CK_TRUE;
    CK_KEY_TYPE inner_type = CKK_AES;
    CK_ATTRIBUTE inner[] = {
        { CKA_SENSITIVE, &sensitive, sizeof(sensitive) },
        { CKA_KEY_TYPE, &inner_type, sizeof(inner_type) },
    };

    CK_OBJECT_CLASS key_class = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_AES;
    CK_ULONG value_len = 16;
    CK_BBOOL ck_true = CK_TRUE;
    CK_ATTRIBUTE templ[] = {
        { CKA_CLASS, &key_class, sizeof(key_class) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_VALUE_LEN, &value_len, sizeof(value_len) },
        { CKA_TOKEN, &token, sizeof(token) },
        { CKA_ENCRYPT, &ck_true, sizeof(ck_true) },
        { CKA_LABEL, TEMPLATED_LABEL, sizeof(TEMPLATED_LABEL) - 1 },
        { CKA_WRAP_TEMPLATE, inner, sizeof(inner) },
        { CKA_UNWRAP_TEMPLATE, inner, sizeof(inner) },
        { CKA_DERIVE_TEMPLATE, inner, sizeof(inner) },
    };

    CK_MECHANISM mech = { CKM_AES_KEY_GEN, NULL, 0 };
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    CK_RV rv = C_GenerateKey(session, &mech, templ, ARRAY_LEN(templ), &key);
    assert_int_equal(rv, CKR_OK);

    /* scribble over the templates the module was given */
    memset(inner, 0, sizeof(inner));

    return key;
}

static CK_ULONG count_templated(CK_SESSION_HANDLE session, CK_ATTRIBUTE_TYPE type,
        CK_ATTRIBUTE_PTR members, CK_ULONG members_len) {

    CK_ATTRIBUTE tmpl[] = {
        { CKA_LABEL, TEMPLATED_LABEL, sizeof(TEMPLATED_LABEL) - 1 },
        { type, members, members_len },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    assert_int_equal(rv, CKR_OK);

    CK_OBJECT_HANDLE handles[4];
    CK_ULONG count = 0;
    rv = C_FindObjects(session, handles, ARRAY_LEN(handles), &count);
    assert_int_equal(rv, CKR_OK);

    rv = C_FindObjectsFinal(session);
    assert_int_equal(rv, CKR_OK);

    return count;
}

/*
 * PKCS#11 v3.2 5.7.5 and 5.7.8: a CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE or CKA_DERIVE_TEMPLATE reads back
 * member by member into the caller's buffers, and a search by one finds the key it was set on.
 */
static void test_find_objects_by_nested_template(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->session;

    static const CK_ATTRIBUTE_TYPE types[] = {
        CKA_WRAP_TEMPLATE, CKA_UNWRAP_TEMPLATE, CKA_DERIVE_TEMPLATE,
    };

    CK_BBOOL token;
    for (token = CK_FALSE; token <= CK_TRUE; token++) {

        CK_OBJECT_HANDLE key = gen_templated_aes(session, token);

        size_t i;
        for (i = 0; i < ARRAY_LEN(types); i++) {

            /* the length of the array */
            CK_ATTRIBUTE t = { types[i], NULL, 0 };
            CK_RV rv = C_GetAttributeValue(session, key, &t, 1);
            assert_int_equal(rv, CKR_OK);
            assert_int_equal(t.ulValueLen, 2 * sizeof(CK_ATTRIBUTE));

            /* the members' types and lengths */
            CK_ATTRIBUTE out[2] = { 0 };
            t.pValue = out;
            t.ulValueLen = sizeof(out);
            rv = C_GetAttributeValue(session, key, &t, 1);
            assert_int_equal(rv, CKR_OK);
            assert_int_equal(t.ulValueLen, sizeof(out));
            assert_int_equal(out[0].type, CKA_SENSITIVE);
            assert_int_equal(out[0].ulValueLen, sizeof(CK_BBOOL));
            assert_null(out[0].pValue);
            assert_int_equal(out[1].type, CKA_KEY_TYPE);
            assert_int_equal(out[1].ulValueLen, sizeof(CK_KEY_TYPE));

            /* a member's buffer too small is reported, the other member is still read */
            CK_BBOOL got_sensitive = CK_FALSE;
            CK_BYTE short_buf[2] = { 0, 0x5A };
            out[0].pValue = &got_sensitive;
            out[1].pValue = short_buf;
            out[1].ulValueLen = 1;
            rv = C_GetAttributeValue(session, key, &t, 1);
            assert_int_equal(rv, CKR_BUFFER_TOO_SMALL);
            assert_int_equal(got_sensitive, CK_TRUE);
            assert_int_equal(out[1].ulValueLen, CK_UNAVAILABLE_INFORMATION);
            assert_ptr_equal(out[1].pValue, short_buf);
            assert_int_equal(short_buf[1], 0x5A);

            /* the values, in the caller's own buffers */
            CK_KEY_TYPE got_type = CKK_GENERIC_SECRET;
            out[1].pValue = &got_type;
            out[1].ulValueLen = sizeof(got_type);
            rv = C_GetAttributeValue(session, key, &t, 1);
            assert_int_equal(rv, CKR_OK);
            assert_ptr_equal(out[0].pValue, &got_sensitive);
            assert_ptr_equal(out[1].pValue, &got_type);
            assert_int_equal(got_sensitive, CK_TRUE);
            assert_int_equal(got_type, CKK_AES);

            /* a search by the same members, in another order, finds the key */
            CK_BBOOL s_true = CK_TRUE;
            CK_KEY_TYPE s_type = CKK_AES;
            CK_ATTRIBUTE same[] = {
                { CKA_KEY_TYPE, &s_type, sizeof(s_type) },
                { CKA_SENSITIVE, &s_true, sizeof(s_true) },
            };
            assert_int_equal(count_templated(session, types[i], same, sizeof(same)), 1);

            /* and by other members finds nothing */
            s_type = CKK_GENERIC_SECRET;
            assert_int_equal(count_templated(session, types[i], same, sizeof(same)), 0);
            assert_int_equal(count_templated(session, types[i], same, sizeof(CK_ATTRIBUTE)), 0);
        }

        /* a copy may give the template the key has, and has it too */
        CK_BBOOL s_true = CK_TRUE;
        CK_KEY_TYPE s_type = CKK_AES;
        CK_ATTRIBUTE same[] = {
            { CKA_SENSITIVE, &s_true, sizeof(s_true) },
            { CKA_KEY_TYPE, &s_type, sizeof(s_type) },
        };
        CK_ATTRIBUTE copy_templ[] = {
            { CKA_WRAP_TEMPLATE, same, sizeof(same) },
        };
        CK_OBJECT_HANDLE copy = CK_INVALID_HANDLE;
        CK_RV rv = C_CopyObject(session, key, copy_templ, ARRAY_LEN(copy_templ), &copy);
        assert_int_equal(rv, CKR_OK);
        assert_int_equal(count_templated(session, CKA_WRAP_TEMPLATE, same, sizeof(same)), 2);

        rv = C_DestroyObject(session, copy);
        assert_int_equal(rv, CKR_OK);
        rv = C_DestroyObject(session, key);
        assert_int_equal(rv, CKR_OK);
    }
}

int main() {

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_find_objects_aes_good,
                test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_find_objects_by_label,
                test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_find_objects_via_empty_template,
                test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_find_imported_objects_by_label,
                test_setup_by_label, test_teardown),
        cmocka_unit_test_setup_teardown(test_find_objects_by_nested_template,
                test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}

