# Changelog
All notable changes to this project will be documented in this file.

Starting with release 1.8.0, The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.11.0-rc1] - 2026-12-26

### Changed:
- Remove SHA-1 RSA-PSS test coverage that OpenSSL rejects under distribution
  crypto policies while retaining SHA-256, SHA-384, and SHA-512 coverage.

### Fixed:
- Protect `TPM2_ECDH_ZGen` authorization and its returned shared point with
  the established HMAC session and parameter encryption.
- Prevent searches and attribute reads from disclosing `CKA_VALUE` or private
  RSA components of sensitive or unextractable keys. See
  GHSA-qqv6-hr6c-965x.
- Validate RSA decryption output buffers against the TPM output length instead
  of the ciphertext input length, preventing a heap buffer overflow. See
  GHSA-6q34-27cq-vf3j.
- Bound FAPI object descriptions when copying them into the fixed-size PKCS #11
  token label, preventing a heap buffer overflow. See GHSA-xmqv-grv2-2cv4.
- Give callers sole ownership of partially populated key-generation data,
  preventing a double free after key-generation failures. See
  GHSA-f2wh-w4vm-3x82.

## [1.11.0-rc0] - 2026-12-25

### Added:
- PKCS #11 v3.0, v3.1, and v3.2 interfaces alongside the existing v2.40
  interface, including `C_GetInterfaceList` and `C_GetInterface`.
- Session objects and TPM-resident AES and HMAC secret keys through
  `C_GenerateKey` and `C_CreateObject`.
- The remaining PKCS #11 v3.2 entry points, including object copying and
  sizing, key digesting, signature recovery, message-based signing and
  verification, dual-function updates, and session cancellation.
- Secret-key wrapping and unwrapping with `CKM_RSA_PKCS_OAEP` and
  `CKM_AES_CBC_PAD`.
- Key encapsulation and decapsulation with `CKM_RSA_PKCS_OAEP` and
  `CKM_ECDH1_DERIVE`.
- `CKD_SHA1_KDF` support for ECDH key derivation, enabling arbitrary-length
  derived secrets and interoperability with OpenSSL CMS.
- PKCS #11 v3 object attributes and behavior, including `CKA_UNIQUE_ID`,
  `CKA_DESTROYABLE`, `CKA_COPYABLE`, `CKA_TRUSTED`, and the wrapping and
  encapsulation attributes.

### Changed:
- Align key templates, operation lifetimes, login behavior, and attribute
  mutability more closely with the PKCS #11 v3.2 specification.
- Use TPM capabilities when advertising curves, hashes, RSA-OAEP parameters,
  and combined ECDSA mechanisms.
- Use the TPM's RSASSA and RSAES operations for `CKM_RSA_PKCS` when available,
  avoiding raw RSA operations rejected by FIPS-restricted TPMs.
- End active cryptographic operations and discard cached key material on
  logout while allowing object searches to continue.
- Keep host-held secret values encrypted across reloads and prevent sensitive
  or unextractable key values from being exposed.

### Fixed:
- Buffer overreads during AES-GCM-protected object-auth decryption by reserving
  space for cipher padding and validating tag and IV lengths. See issue #946.
- OpenSSL 4.0 compatibility and `Host memory error` failures with
  `tpm2-tss-engine` and `wpa_supplicant` by avoiding unnecessary or
  provider-dependent `EVP_PKEY` conversions.
- In-memory object handle collisions after deleting low-numbered objects, and
  error handling when object handles are exhausted. See issue #931.
- Out-of-bounds attribute reads after updating a fixed-width attribute with an
  invalid size. See issue #959.
- ECDSA digest truncation and TPM hash-scheme selection for SHA-512 signatures
  with P-256 and P-384 keys.
- DER encoding of P-521 `CKA_EC_POINT` values and P-521 key creation through
  `tpm2_ptool`.
- `C_SignFinal` length queries discarding multipart input, and
  `C_VerifyRecover` length queries, short-buffer handling, and invalid-signature
  return values.
- CBC-PAD decryption, short output buffers, AES IV and ECDSA signature buffer
  validation, DER-encoded ECDH peer points, and cleanup after failed key
  generation.
- Incorrect PIN results from the FAPI backend, races around session access,
  and memory leaks in FAPI attribute updates and empty store attributes.
- Double-finalization of the TCTI context when using the FAPI backend.
- ECDH encapsulation and decapsulation accepting and ignoring non-null KDFs;
  KEM operations now require `CKD_NULL` as specified by PKCS #11.
- Autoconf failing to regenerate after the generated `VERSION` file changes.

## [1.10.1] - 2026-08-06
### Fixed:
- Revert commit fab314 - "configure: detect --prefix when checking for P11_KIT"
  - This will fix all of the work-arounds in package scripts.

## [1.10.0] - 2026-05-19
### Added:
- DB Schema Change from 8 to 9.
  - **Backup your DB before upgrading**

### Fixed:
- Formatting of error cases.
- tpm backend: `tpm_unseal` returning false, instead of NULL. Fixes compiler warnings.
- warning: src/lib/utils.c:243:17: error: initialization discards 'const' qualifier from pointer target type.
- missing `ECDH1_DERIVE` in supported mechanisms. See PR #913 for details.
- Database upgrade failure on upgrade `ERROR: Backup DB exists at "/etc/tpm2_pkcs11/tpm2_pkcs11.sqlite3.old" not overwriting...`.
  - Looking for `.old` when it should have been `.bak.`
- Database version 7 to 8 upgrade could have missed performing the upgrade of the database through the C code, add DB Schema version 9 and perform the update.
- Use ASN1 OpenSSL helpers rather than direct struct access. Newer OpenSSL everything is opaque.

## [1.9.2] - 2025-09-29
### Fixed:
- Fix tpm2\_ptool destroy command failures.
- Warning "UserWarning: Unknown distribution option: 'tests\_require'" from setup.py.
- Missing SHA1-RSA-PKCS from CKM\_ALLOWED\_MECHANISMS.
- In tests requiring Python, don't override HOME as it may be needed for user installed packages.
- Certificate finding logic in pkcs11-tool usage where `--label` was used instead of `--token-label`.
- Configure: Fix detection of javac.
- Configure: Fix detection of pkcs11 python module.
- Fix incorrect logging statement in create\_pkcs\_store.sh.
- Fix links in documentation.
- Fix OpenSuse Leap CI builds.
- Fix improper handling of chunks across IV multi-part handling.
- Fix memory leak.

### Added
- Add support for importing persistent TPM2 keys with tpm2\_ptool.

## [1.9.1] - 2024-09-23
### Fixed
- configure:
  - Change mistaken `+=` to `=`.
  - use user supplied `--prefix` even when p11kit is detected.
- Remove warning about unable to find FAPI when it's is not-compiled in and not chosen as the beckend.
- Fix memory leaks in `tpm_create_transient_primary_from_template`.
- Fix `NULL` pointer dereference in `db.c` on uses of `CKA_ALLOWED_MECHANISMS`.
- Fix offset miscalculation in FAPI backend that was corrupting data.
- Support `CKM_ECDH1_DERIVE` via `C_DeriveKey`.
- Fix usages of `tpm2-ptool` for its wrapped `tpm2_ptool` in tests.
- Fix failing db upgrades on double conversion to int.
- Fix db lock file due to missing parenthesis and order of operations.
- documentation:
  - Fix use of objects where tokens was meant.

### Changed
- `--enable-fapi` to `--with-fapi`. Note this is not a major version bump as its internal to builders only. However `--enable-fapi` left in place for backwards compat.

## [1.9.0] - 2023-01-31

### Added
- DB Schema Change from 7 to 8.
  - **Backup your DB before upgrading**
- Env varibale `PKCS11_SQL_LOCK` to allow setting a lock directory, eg for temprary directory so lock files do not persist across reboots.

### Fixed
- Fix autoconf invocation on a release tarball not being a git repo for VERSION. VERSION file now generated and packaged as part of the release tarball from the git version information.
- Fix TPM2_PKCS11_OWNER_AUTH not being used when a persistent SRK is needed in the C_InitToken path.
- During an upgrade of the database to version 4, the config key 'persistent' is added instead of 'transient', causing KeyError when using the upgraded database.
- Leave the original db on upgrade failure, a bug caused the original db to be unlinked not the upgraded db.
- A bug prevented the use of CreateLoaded if the TPM supports the command.
- A bug when creating keys through the PKCS11 interface (not tpm2-ptool), the attributes for `CKA_ALLOWED_MECHANISMS` were encoded as a hex string and not a sequence of ints within the YAML. Correcting this will trigger a db upgrade to 8

## [1.8.0 ] - 2022-03-21
### Fixed
- Fix GetRandom Memory Leak
- Fix some spelling mistakes
- Fix unit test test_parser
- Fix importing of RSA private key through pkcs11 interface should fail.
- Fix ECDSA signature length calculation.
- Fix memory leak of tokens.
- Fix suspicious sizeof usage in _str_padded_copy
- Fix encoding errors when importing a certificate into the pkcs11 store.
- Fix try/finally scope issues in tpm2\_ptool.
- Fix, an OOB access in db upgrade path.
- Fix ECDSA length calculation that was causing issues with Mutual TLS in Firefox and Chrome.

### Changed
- remove unused macro set_safe_rc

### 1.7.0 - 2021-09-27
  * DB Schema Change from 5 to 7.
    - **Backup your DB before upgrading**
  * Fixed compilation issues with GCC11.
  * Fixed errors on releases due to newer compilers from failing by only adding `-Werror` for non-release builds.
  * Fixed error message when the DB is too new in tpm2\_ptool.
  * Added support for tpm2\_ptool import with ssh-keygen format keys. Note: Requires cryptography >= 3.0.
  * Changed default long level from error to warning.
  * Added better error message for FAPI backend errors along with [docs/FAPI.md](docs/FAPI.md) document.
  * Changed `tpm2_ptool` make `--algorithm` optional.
  * Fixed error message of wrong attribute name on expected attribute check to be false.
  * Added support for ECDSA 256, 384 and 512.
  * Fixed a bug in the Python code DB upgrade path from 4 to 5 where it didn't add AES mode CTR to
    CKA\_ALLOWED\_MECHANISMS.
  * Added tpm2\_ptool support for ECC key size 192.
  * Added support passwordless login for tokens, ie not setting CKF\_LOGIN\_REQUIRED.
  * Fixed Running integration tests when Java version has the `-ea`, like on Debian 11 and OpenJDK 17.
  * Added support for HMAC keys using tpm2\_ptool and the C\_Sign and C\_Verify interfaces.
    The following interfaces in ptool have support:
      - addkey: previous working versions of tpm2-tools will support this.
      - link: previous working versions of tpm2-tools will support this.
      - import: requires tpm2-tools 5.2+ for support.
  * Fixed leaking of temp file descriptors in tpm2\_ptool.
  * Fixed wrong free in tpm code, should use Esys\_Free.
  * Fixed a space formatting issue in tpm2\_ptool verify.
  * Fixed leaked file descriptor in tpm2\_ptool.
  * Fixed a few suspicious sizeof usages in str\_padded\_copy
  * Fixed a memory leak of the token list on a failure condition in initialization.

### 1.6.0 - 2021-05-03
  * Spelling and grammar fixes throughout the project.
  * tpm2_ptool: fix bug in verify commandlet where `--sopin` leads to local variable referenced before assignment. See #624.
  * Docs: add a document describing SSH Hostkey configuration using tpm2-pkcs11.
  * Support changes in tpm2-tss-engine using TPM2_RH_OWNER instead of 0.
    * Since upstream commit tpm2-software/tpm2-tss-engine@06f57a3.
  * Fix endian issue in test_db.
  * Fix tpm2_ptool error messages when exceptions are raised during execution of tpm2-tools commands.
  * Support CKA_DERIVE=true which will support the newest pkcs11-tool EC template.
  * Fix requirement of having ESYS >= 2.4, see #632 for details.
  * Fix docs/INITIALIZING.md reference to `--pobj-pin`, should be `--hierarchy-auth`.
  * Fix missing libyaml dependency in documentation.
  * Fix bug in DB update logic where errors in handlers were ignored.
  * Fix NPD bug when ESAPI and FAPI return 0 tokens.
  * Add support for over TPM sized AES buffers.
  * Add support for mechanism CKM_AES_CBC_PAD.
  * Add support for mechanism CKM_AES_CTR.
  * Add support for RSA 3072 (3k) keys.
  * Remove usage of function Esys_TR_GetTpmHandle. FAPI Backend will no longer depend on ESAPI 2.4 or
    greater.
  * Add **Experimental** RSA 4096 support. **Use at your own risk**.

### 1.5.0 - 2020-11-16
  * C_Decrypt: Fix CKM_RSA_PKCS11 scheme not removing PKCS v1.5 block padding from returned plaintext.
  * C_Digest/C_DigestFinal: Fix Section 5.2 style returns.
  * C_OpenSession: fix valid session handles starting at 0, 0 is invalid per the spec.
  * C_OpenSession: fix handle issuance bug where handles could be exhausted at out of bounds.
  * Support swtpm in testing infrastructure.
  * Fix C_Encrypt/C_Decrypt interface not setting size when output buffer in NULL.
  * Fix warning ../configure: line 14383: ]: command not found
  * Fix CKM_RSA_PKCS_PSS mechanism.
  * C_GetMechanismList: Fix index 0 of the returned list being invalid.
  * C_GetMechanismInfo: Fix errors like ERROR: Unknown mechanism, got: 0xd.
  * Docs: use full paths from project root to help fix 404 errors.
  * tpm2_ptool init to attempt to persistent created primary object at 0x81000001 and fallback to
    first available address on failure.

### 1.4.0 - 2020-08-24
  * Fix superfluous error message when falling back from TPM2\_EncryptDecrypt2 interface.
  * Support importing EC keys via tpm2\_ptool import.
  * C\_InitToken: Fix improper SRK handle of 0x81000000, it should be 0x81000001.
  * Fix a leak in in tpm.c of an EVP\_PKEY object.
  * C\_GenerateKeyPair: was not adding PSS signatures as supported by RSA objects, add it.
  * Fix PSS signatures. Non-FIPS mode TPMs produce PSS signatures with a
    max salt len that poses interoperability issues with verifying clients,
    notably TLS in OpenSSL.
  * Fix Java PKCS11 Provider Signature Verification: #401
  * VerifyRecover support, known working with Public Key RSA objects and
    mechanism CKM_RSA_PKCS.
  * db: Modify search and create behavior. See
    [docs/INITIALIZING.md](https://github.com/tpm2-software/tpm2-pkcs11/blob/master/docs/INITIALIZING.md)
    for details.
  * Fix printf(3) format specifier errors.
  * ci: increase CI coverage to: Fedora 30, Ubuntu 16.04, Ubuntu 18.04.
  * configure: check for Python version >= 3.7 and pass to Automake. No
    need to set PYTHON\_INTERPRETER anymore.
  * Fix segfault/memory corruption bugs in C\_Destroy().
  * Fix segfault when no user pin is provisioned.
  * Support C\_SetAttributeValue.
  * Support for selectable backend using TPM2\_PKCS11\_BACKEND=esysdb being current version.
  * Support for backend fapi that uses the tss2-fapi keystore instead of an sqlite db.
    - This is auto-detected based on tss2-fapi being installed at configure time, and can be controlled
      via --enable/disable-fapi.
  * C\_CreateObject: Support for CKO\_DATA objects only with CKA\_PRIVATE set to CK\_TRUE. Token
    defaults to CK_TRUE.
  * Fix: src/lib/ssl\_util.c:555:54: error: passing argument 3 of ‘EVP\_PKEY\_verify\_recover’ from incompatible pointer type
  * Added tpm2\_ptool link commandlet for linking existing tpm2 objects into a compatible token. For details see
    [this](https://github.com/tpm2-software/tpm2-pkcs11/blob/master/docs/INTEROPERABILITY.md) document.

    Supported tpm2 objects are:
      - serialized TPM2B_PUBLIC and TPM2B_PRIVATE data structures, as produced by
      [tpm2_create](https://github.com/tpm2-software/tpm2-tools/blob/master/man/tpm2_create.1.md) -u and -r outputs
      respectively.
      - PEM encoded keys produced by
      [tpm2tss-genkey](https://github.com/tpm2-software/tpm2-tss-engine/blob/master/man/tpm2tss-genkey.1.md)

### 1.3.2 - 2020-08-10
  * Fix C\_InitToken, ensure no embedded nul byte.
  * Fix free of mutex being held in C\_InitToken failures: #573
  * Fix C\_Login CKU\_USER login attempt before pin is setup: #563
  * Fix C\_InitToken double init issues #577

### 1.3.1 - 2020-07-27
  * Fix double free.

### 1.3.0 - 2020-07-7
  * C\_CreateObject: Support for CKO\_DATA objects only with CKA\_PRIVATE set to CK\_TRUE.
    Token defaults to CK\_TRUE.
  * Fix Tests against simulator that support RSA 3072 keys

### 1.2.0 - 2020-03-30
  * Fix PSS signatures. Non-FIPS mode TPMs produce PSS signatures with a
    max salt len that poses interoperability issues with verifying clients,
    notably TLS in OpenSSL.
  * Handle Esys\_LoadExternal() API change where the hierarchy handle switches to an
    ESYS\_TR rather than a TPM2\_RH\_.

### 1.1.1 - 2020-06-19

  * test/pkcs-get-mechanism: allow a maximum key size of 3072 bits.

### 1.1.0 - 2020-03-09
  * DB Schema Change from 1 to 3.
    - **Backup your DB before upgrading**
  * Support C_InitToken interface.
  * Add Java PKCS11 Keystore support for RSA/ECB/RSAPKCS1.5
    via public encrypt and private decrypt.
  * Decouple handles from db primary keys. Key handles are
    no longer stable between runs.
  * tpm2_ptool objmod:
    - Support adding an attribute.
    - Fix bug in variable name vtype over type.
  * C_Sign: support mechanism CKM_RSA_X_509.
  * C_GetTokenInfo: add missing mechanism CKM_SHA512_RSA_PKCS.
  * Fix store search logic to fail when TPM2_PKCS11_STORE cannot be accessed.
  * Fix potential double free in token_free() logic.
  * Fix -Werror=format-truncation with GCC >= 7 #415
  * Fix uninitialized variable warnings #416
  * test: use release tarball vs source code.
  * build: clean leftover file in make clean.
  * release: add missing tests to tarball no matter configure options.
  * test: fix invalid flags on CKM_SHA512_RSA_PKCS causing test failures.
  * Switch OASIS pkcs11 headers to FSF Unlimited License Headers.

### 1.0.3 - 2020-06-15

  * test/pkcs-get-mechanism: allow a maximum key size of 3072 bits.

### 1.0.2 - 2020-06-09

  * Fix build issue about unused variable config. Notably fixes gcc10 builds.

### 1.0.1 - 2020-1-6

  * stop linking against libdl
  * add missing test integration scripts to dist tarball.

## 1.0 - 2019-12-28

  * Initial Release
