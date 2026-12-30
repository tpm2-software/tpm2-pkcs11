/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef SRC_LIB_TYPED_MEMORY_H_
#define SRC_LIB_TYPED_MEMORY_H_

#define TYPE_BYTE_INT ((CK_BYTE)1)
#define TYPE_BYTE_BOOL ((CK_BYTE)2)
#define TYPE_BYTE_INT_SEQ ((CK_BYTE)3)
#define TYPE_BYTE_HEX_STR ((CK_BYTE)4)
/*
 * A template attribute (CKA_WRAP_TEMPLATE and the like), kept as one flat buffer of its members' types,
 * lengths and values (see attr_is_template()). It is stored as a hex string, and so reads back from the
 * store as TYPE_BYTE_HEX_STR: code that reads a template goes by the attribute type, not this tag.
 */
#define TYPE_BYTE_TEMP_SEQ ((CK_BYTE)5)

void *type_calloc(size_t nmemb, size_t size, CK_BYTE type);
void *type_zrealloc(void *ptr, size_t size, CK_BYTE type);

CK_BYTE type_from_ptr(void *ptr, size_t len);
CK_RV type_mem_dup(void *in, size_t len, void **dup);
void type_mem_cpy(void *dest, void *in, size_t size);
const char *type_to_str(CK_BYTE type);
CK_BYTE change_type(void *ptr, size_t len, CK_BYTE new_type);

#endif /* SRC_LIB_TYPED_MEMORY_H_ */
