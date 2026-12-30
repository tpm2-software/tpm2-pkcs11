/* SPDX-License-Identifier: BSD-2-Clause */

/*
 * PKCS#11 v3.2 4.4: a token object is visible to every application with the token open. These tests run
 * a second process on the same store, the test binary itself with "--child", and check that what it makes
 * or destroys is seen here.
 */

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "test.h"

#define DATA_LABEL  "made-by-another-process"
#define LOCAL_LABEL "made-by-this-process"
#define AES_LABEL   "aes-made-by-another-process"

/* a handle no object has */
#define UNKNOWN_HANDLE ((CK_OBJECT_HANDLE)0xFFFFFF)

struct test_info {
    CK_SLOT_ID slot;
    CK_SESSION_HANDLE session;
};

static CK_SLOT_ID first_slot(void) {

    CK_SLOT_ID slots[6];
    CK_ULONG count = ARRAY_LEN(slots);
    CK_RV rv = C_GetSlotList(true, slots, &count);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(count, TOKEN_COUNT);

    return slots[0];
}

static CK_SESSION_HANDLE open_user_session(CK_SLOT_ID slot) {

    CK_SESSION_HANDLE session;
    CK_RV rv = C_OpenSession(slot, CKF_SERIAL_SESSION | CKF_RW_SESSION, NULL, NULL, &session);
    assert_int_equal(rv, CKR_OK);

    return session;
}

static int test_setup(void **state) {

    test_info *info = calloc(1, sizeof(*info));
    assert_non_null(info);

    info->slot = first_slot();
    info->session = open_user_session(info->slot);
    user_login(info->session);

    *state = info;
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

/* The number of token objects labelled label (up to 8), the first in handle; (CK_ULONG)-1 on an error */
static CK_ULONG find_by_label(CK_SESSION_HANDLE session, const char *label, CK_OBJECT_HANDLE *handle) {

    CK_BBOOL ck_true = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_LABEL, (void *)label, strlen(label) },
        { CKA_TOKEN, &ck_true, sizeof(ck_true) },
    };

    CK_RV rv = C_FindObjectsInit(session, tmpl, ARRAY_LEN(tmpl));
    if (rv != CKR_OK) {
        return (CK_ULONG)-1;
    }

    CK_OBJECT_HANDLE handles[8];
    CK_ULONG count = 0;
    rv = C_FindObjects(session, handles, ARRAY_LEN(handles), &count);
    CK_RV rv2 = C_FindObjectsFinal(session);
    if (rv != CKR_OK || rv2 != CKR_OK) {
        return (CK_ULONG)-1;
    }

    if (handle && count) {
        *handle = handles[0];
    }

    return count;
}

static CK_RV create_data(CK_SESSION_HANDLE session, const char *label, CK_OBJECT_HANDLE *handle) {

    CK_OBJECT_CLASS clazz = CKO_DATA;
    CK_BBOOL ck_true = CK_TRUE;
    CK_BYTE value[] = "shared";
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &clazz, sizeof(clazz) },
        { CKA_TOKEN, &ck_true, sizeof(ck_true) },
        { CKA_LABEL, (void *)label, strlen(label) },
        { CKA_VALUE, value, sizeof(value) - 1 },
    };

    return C_CreateObject(session, tmpl, ARRAY_LEN(tmpl), handle);
}

static CK_RV create_aes(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE *handle) {

    CK_OBJECT_CLASS clazz = CKO_SECRET_KEY;
    CK_KEY_TYPE key_type = CKK_AES;
    CK_ULONG value_len = 16;
    CK_BBOOL ck_true = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        { CKA_CLASS, &clazz, sizeof(clazz) },
        { CKA_KEY_TYPE, &key_type, sizeof(key_type) },
        { CKA_VALUE_LEN, &value_len, sizeof(value_len) },
        { CKA_TOKEN, &ck_true, sizeof(ck_true) },
        { CKA_ENCRYPT, &ck_true, sizeof(ck_true) },
        { CKA_LABEL, AES_LABEL, sizeof(AES_LABEL) - 1 },
    };

    CK_MECHANISM mech = { CKM_AES_KEY_GEN, NULL, 0 };
    return C_GenerateKey(session, &mech, tmpl, ARRAY_LEN(tmpl), handle);
}

/*
 * The second process: "create-data", "create-aes", "destroy <label>" (every object of the label), or
 * "count <label>" (the exit status is the count). Anything else exits 255.
 */
static int child_main(int argc, char *argv[]) {

    if (C_Initialize(NULL) != CKR_OK) {
        return 255;
    }

    CK_SESSION_HANDLE session = open_user_session(first_slot());
    unsigned char upin[] = GOOD_USERPIN;
    if (C_Login(session, CKU_USER, upin, sizeof(upin) - 1) != CKR_OK) {
        return 255;
    }

    int status = 255;
    CK_OBJECT_HANDLE h = CK_INVALID_HANDLE;
    if (argc == 3 && !strcmp(argv[2], "create-data")) {
        status = create_data(session, DATA_LABEL, &h) == CKR_OK ? 0 : 255;
    } else if (argc == 3 && !strcmp(argv[2], "create-aes")) {
        status = create_aes(session, &h) == CKR_OK ? 0 : 255;
    } else if (argc == 4 && !strcmp(argv[2], "destroy")) {
        CK_ULONG n = 0;
        CK_ULONG found;
        while ((found = find_by_label(session, argv[3], &h)) && found != (CK_ULONG)-1
                && C_DestroyObject(session, h) == CKR_OK) {
            n++;
        }
        status = n && !find_by_label(session, argv[3], NULL) ? 0 : 255;
    } else if (argc == 4 && !strcmp(argv[2], "count")) {
        CK_ULONG n = find_by_label(session, argv[3], NULL);
        status = n < 255 ? (int)n : 255;
    }

    C_Logout(session);
    C_CloseSession(session);
    C_Finalize(NULL);

    return status;
}

/* Runs the second process to its end, and returns its exit status */
static int run_child(const char *action, const char *label) {

    pid_t pid = fork();
    assert_true(pid >= 0);

    if (!pid) {
        /* a process of its own, the library loaded afresh: only exec after fork */
        execl("/proc/self/exe", "/proc/self/exe", "--child", action, label, (char *)NULL);
        _exit(254);
    }

    int wstatus = 0;
    pid_t w = waitpid(pid, &wstatus, 0);
    assert_int_equal(w, pid);
    assert_true(WIFEXITED(wstatus));

    return WEXITSTATUS(wstatus);
}

/*
 * An object another process makes is found here, and one it destroys is gone: its handle answers as a
 * handle no object has, and a search doesn't find it. This process's own objects and handles are kept,
 * and its writes don't undo what the other process did.
 */
static void test_objects_of_another_process(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->session;

    assert_int_equal(find_by_label(session, DATA_LABEL, NULL), 0);

    /* this process's object, and its handle, from before */
    CK_OBJECT_HANDLE local = CK_INVALID_HANDLE;
    CK_RV rv = create_data(session, LOCAL_LABEL, &local);
    assert_int_equal(rv, CKR_OK);

    assert_int_equal(run_child("create-data", NULL), 0);

    CK_OBJECT_HANDLE h = CK_INVALID_HANDLE;
    assert_int_equal(find_by_label(session, DATA_LABEL, &h), 1);
    assert_int_not_equal(h, local);

    char label[sizeof(DATA_LABEL)] = { 0 };
    CK_ATTRIBUTE t = { CKA_LABEL, label, sizeof(label) - 1 };
    rv = C_GetAttributeValue(session, h, &t, 1);
    assert_int_equal(rv, CKR_OK);
    assert_string_equal(label, DATA_LABEL);

    /* both processes see both objects */
    assert_int_equal(run_child("count", DATA_LABEL), 1);
    assert_int_equal(run_child("count", LOCAL_LABEL), 1);

    assert_int_equal(run_child("destroy", DATA_LABEL), 0);

    /* the handle answers as one no object has */
    CK_ATTRIBUTE unknown = { CKA_LABEL, NULL, 0 };
    CK_RV invalid_get = C_GetAttributeValue(session, UNKNOWN_HANDLE, &unknown, 1);
    assert_int_not_equal(invalid_get, CKR_OK);
    t.ulValueLen = sizeof(label) - 1;
    rv = C_GetAttributeValue(session, h, &t, 1);
    assert_int_equal(rv, invalid_get);

    CK_RV invalid_destroy = C_DestroyObject(session, UNKNOWN_HANDLE);
    assert_int_not_equal(invalid_destroy, CKR_OK);
    rv = C_DestroyObject(session, h);
    assert_int_equal(rv, invalid_destroy);

    assert_int_equal(find_by_label(session, DATA_LABEL, NULL), 0);

    /* this process's object is still there, by its handle */
    t.type = CKA_LABEL;
    t.pValue = label;
    t.ulValueLen = sizeof(LOCAL_LABEL) - 1;
    rv = C_GetAttributeValue(session, local, &t, 1);
    assert_int_equal(rv, CKR_OK);

    /* a write here doesn't bring the destroyed object back */
    rv = C_DestroyObject(session, local);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(run_child("count", DATA_LABEL), 0);
    assert_int_equal(run_child("count", LOCAL_LABEL), 0);
}

/*
 * A key another process destroys while an operation here uses it: the operation finishes with it, and
 * only then does its handle stop naming it.
 */
static void test_key_in_use_destroyed_by_another_process(void **state) {

    test_info *ti = test_info_from_state(state);
    CK_SESSION_HANDLE session = ti->session;

    assert_int_equal(run_child("create-aes", NULL), 0);

    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    assert_int_equal(find_by_label(session, AES_LABEL, &key), 1);

    CK_BYTE iv[16] = { 0 };
    CK_MECHANISM mech = { CKM_AES_CBC, iv, sizeof(iv) };
    CK_RV rv = C_EncryptInit(session, &mech, key);
    assert_int_equal(rv, CKR_OK);

    assert_int_equal(run_child("destroy", AES_LABEL), 0);

    /* another session's search sees the key gone, and doesn't take it from the operation */
    CK_SESSION_HANDLE other = open_user_session(ti->slot);
    assert_int_equal(find_by_label(other, AES_LABEL, NULL), 0);
    rv = C_CloseSession(other);
    assert_int_equal(rv, CKR_OK);

    CK_BYTE plain[32] = { 0 };
    CK_BYTE cipher[32] = { 0 };
    CK_ULONG cipher_len = sizeof(cipher);
    rv = C_Encrypt(session, plain, sizeof(plain), cipher, &cipher_len);
    assert_int_equal(rv, CKR_OK);
    assert_int_equal(cipher_len, sizeof(plain));

    CK_ATTRIBUTE unknown = { CKA_LABEL, NULL, 0 };
    CK_RV invalid = C_GetAttributeValue(session, UNKNOWN_HANDLE, &unknown, 1);
    CK_ATTRIBUTE t = { CKA_LABEL, NULL, 0 };
    rv = C_GetAttributeValue(session, key, &t, 1);
    assert_int_equal(rv, invalid);

    rv = C_EncryptInit(session, &mech, key);
    assert_int_not_equal(rv, CKR_OK);

    /* and once the operation is done, a search frees it */
    assert_int_equal(find_by_label(session, AES_LABEL, NULL), 0);
}

int main(int argc, char *argv[]) {

    if (argc > 1 && !strcmp(argv[1], "--child")) {
        return child_main(argc, argv);
    }

    const struct CMUnitTest tests[] = {
        cmocka_unit_test_setup_teardown(test_objects_of_another_process,
                test_setup, test_teardown),
        cmocka_unit_test_setup_teardown(test_key_in_use_destroyed_by_another_process,
                test_setup, test_teardown),
    };

    return cmocka_run_group_tests(tests, group_setup, group_teardown);
}
