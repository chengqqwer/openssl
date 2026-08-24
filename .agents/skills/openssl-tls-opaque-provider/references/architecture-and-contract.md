# Architecture and opaque-secret contract

## 1. Start from the correct model

OpenSSL 3.0.9 already routes cryptographic primitives through providers. libssl still owns the TLS state machine, transcript, key-schedule orchestration, session state, record framing, and wire protocol. The custom provider should own:

- the 1024-byte encrypted private-key representation;
- ECDH private operations and, if required, the wrapped ECDH result;
- RSA/ECDSA private signing;
- TLS PRF/HKDF operations that consume or produce wrapped secrets;
- HMAC operations that consume a wrapped MAC/Finished key;
- AES operations that consume a wrapped traffic key.

Do not implement fictional cipher suites. TLS 1.2 already has ECDHE-ECDSA and ECDHE-RSA suites. TLS 1.3 cipher-suite names select AEAD plus hash only; group negotiation selects ECDHE and signature algorithms select ECDSA or RSA-PSS independently.

## 2. Separate representation length from cryptographic length

For every secret, track at least:

| Property | Meaning | Example |
| --- | --- | --- |
| storage length | Bytes carried between libssl and the provider | 1024 |
| logical length | TLS/algorithm length before wrapping | SHA-256 secret 32, AES-128 key 16 |
| format | Raw bytes or provider opaque envelope | `raw`, `vendor-opaque-v1` |
| purpose | What the key may be used for | traffic key, Finished key, TLS 1.2 MAC key |
| direction | Client/server and read/write role | client-write |
| epoch/generation | Handshake/application/KeyUpdate generation | application generation 2 |
| provider identity | Provider/format allowed to consume it | provider pointer plus stable format ID |

Use a dedicated internal type rather than enlarging unrelated arrays:

```c
#define SSL_OPAQUE_SECRET_MAX_LEN 1024

typedef enum {
    SSL_SECRET_FORMAT_RAW = 0,
    SSL_SECRET_FORMAT_OPAQUE = 1
} SSL_SECRET_FORMAT;

typedef enum {
    SSL_SECRET_ROLE_NONE = 0,
    SSL_SECRET_ROLE_ECDH,
    SSL_SECRET_ROLE_TLS12_MASTER,
    SSL_SECRET_ROLE_TLS12_MAC,
    SSL_SECRET_ROLE_TLS12_TRAFFIC_KEY,
    SSL_SECRET_ROLE_TLS13_SCHEDULE,
    SSL_SECRET_ROLE_TLS13_TRAFFIC_KEY,
    SSL_SECRET_ROLE_FINISHED,
    SSL_SECRET_ROLE_BINDER,
    SSL_SECRET_ROLE_RESUMPTION_PSK,
    SSL_SECRET_ROLE_EXPORTER_INTERMEDIATE
} SSL_SECRET_ROLE;

typedef struct {
    unsigned char data[SSL_OPAQUE_SECRET_MAX_LEN];
    size_t storage_len;
    size_t logical_len;
    SSL_SECRET_FORMAT format;
    SSL_SECRET_ROLE role;
    unsigned int generation;
    const OSSL_PROVIDER *provider; /* runtime provenance, never serialize pointer */
} SSL_SECRET;
```

This is illustrative. If increasing every `SSL` object by many kilobytes is undesirable, allocate opaque data dynamically or use one fixed-size internal envelope plus secure allocation. Keep raw fixed arrays where they are already appropriate. Avoid public ABI changes to exposed structures; OpenSSL 3 uses opaque public SSL structures, so internal layout changes are possible.

Recommended helpers in a new `ssl/ssl_opaque.c` and private header, or equivalently centralized private helpers:

```c
int ssl_secret_set_raw(SSL_SECRET *dst, const unsigned char *src,
                       size_t len, SSL_SECRET_ROLE role);
int ssl_secret_set_opaque(SSL_SECRET *dst, const unsigned char *src,
                          size_t storage_len, size_t logical_len,
                          SSL_SECRET_ROLE role,
                          const OSSL_PROVIDER *provider);
int ssl_secret_copy(SSL_SECRET *dst, const SSL_SECRET *src);
int ssl_secret_validate(const SSL_SECRET *secret,
                        SSL_SECRET_ROLE expected_role,
                        size_t expected_logical_len,
                        const OSSL_PROVIDER *consumer);
void ssl_secret_clear(SSL_SECRET *secret);
```

Add checked arithmetic helpers for aggregate/offset calculations. Reject `storage_len > capacity`, zero or unexpected logical lengths, malformed formats, and integer overflow.

## 3. Classify every value

Use this default taxonomy, then adjust it to the actual provider contract:

| TLS value | Opaque candidate | Logical length | Raw/wire output |
| --- | --- | --- | --- |
| EC/RSA private key | yes | group/modulus semantics | public key and signature are raw |
| ECDH shared secret | preferably yes if full offload is required | group-dependent | never sent on wire |
| TLS 1.2 master secret | yes | 48 | Finished/exporter output raw |
| TLS 1.2 write MAC key | yes | digest MAC key length | record MAC output raw |
| TLS 1.2 write AES key | yes | 16/32 | ciphertext/tag raw |
| TLS 1.2 fixed/explicit IV | no | suite-defined | raw |
| TLS 1.3 early/handshake/master secret | yes | hash length | no wire exposure |
| TLS 1.3 traffic secret | yes | hash length | no wire exposure |
| TLS 1.3 write AES key | yes | 16/32 | ciphertext/tag raw |
| TLS 1.3 IV | no | usually 12 | raw |
| TLS 1.3 Finished/binder key | yes | hash length | verify-data/binder raw |
| TLS 1.3 resumption PSK | yes | hash length | ticket identity is separate/raw |
| exporter intermediate secret | yes | hash length | requested exporter bytes raw |
| transcript hash | no | hash length | raw internal data |

If the provider only wraps terminal AES/MAC keys, leave schedule secrets raw. If it wraps all schedule outputs, use the opaque path consistently from the first wrapped derivation onward.

PBKDF/PBKDF2 is not part of the TLS 1.2 or TLS 1.3 traffic key schedule. It may still be used by surrounding key-file/PKCS#8/PKCS#12 loading code. Treat that as a separate provider-loading dependency; do not add PBKDF calls to libssl's handshake.

## 4. Define a namespaced provider contract

OpenSSL 3.0.9's KDF interface returns bytes into a caller buffer. It has no provider-native derived-secret object. Therefore define a private `OSSL_PARAM` protocol. Replace `vendor` with a stable organization/product prefix; do not use a generic unowned name.

Suggested capability/gettable context parameters:

```c
#define OSSL_KDF_PARAM_VENDOR_TLS_OPAQUE_CAPABLE "vendor-tls-opaque-capable"
#define OSSL_KDF_PARAM_VENDOR_TLS_BLOB_SIZE      "vendor-tls-blob-size"
#define OSSL_KDF_PARAM_VENDOR_TLS_FORMAT_ID      "vendor-tls-format-id"
```

Suggested KDF settable parameters:

```c
#define OSSL_KDF_PARAM_VENDOR_TLS_OUTPUT_KIND    "vendor-tls-output-kind"
#define OSSL_KDF_PARAM_VENDOR_TLS_LOGICAL_SIZE   "vendor-tls-logical-size"
#define OSSL_KDF_PARAM_VENDOR_TLS_STREAM_OFFSET  "vendor-tls-stream-offset"
#define OSSL_KDF_PARAM_VENDOR_TLS_INPUT_FORMAT   "vendor-tls-input-format"
#define OSSL_KDF_PARAM_VENDOR_TLS_DIRECTION      "vendor-tls-direction"
#define OSSL_KDF_PARAM_VENDOR_TLS_GENERATION     "vendor-tls-generation"
```

Suggested cipher initialization parameters:

```c
#define OSSL_CIPHER_PARAM_VENDOR_WRAPPED_KEY     "vendor-wrapped-key"
#define OSSL_CIPHER_PARAM_VENDOR_KEY_FORMAT      "vendor-key-format"
#define OSSL_CIPHER_PARAM_VENDOR_KEY_LOGICAL_LEN "vendor-key-logical-len"
```

Use stable string values or integer enums for output kinds such as:

- `tls13-schedule-secret`
- `tls13-traffic-key`
- `tls13-finished-key`
- `tls13-binder-key`
- `tls13-resumption-psk`
- `tls13-exporter-intermediate`
- `tls12-master-secret`
- `tls12-mac-key`
- `tls12-traffic-key`
- `raw-iv`
- `raw-protocol-output`

Put macros in a provider/libssl shared header. If third-party code must compile against the contract, expose a vendor header. Add to `include/openssl/core_names.h` only if this fork intentionally makes the contract part of its public OpenSSL API.

## 5. Discover capability explicitly

Use `EVP_KDF_gettable_ctx_params()` and `EVP_KDF_CTX_get_params()` to query opaque capability, blob size, and format ID after fetching `TLS13-KDF` or `TLS1-PRF`. Absence of the custom parameters means raw behavior, not opaque behavior.

Capability discovery must validate:

- expected blob size is nonzero and within the libssl maximum;
- format ID is recognized;
- required output purposes are supported;
- KDF, AES, HMAC, KEYEXCH, SIGNATURE, and KEYMGMT providers are coherent for the selected feature set;
- required algorithms can be fetched with the active library context/property query.

Cache only immutable capability data with correct provider lifetime handling. Do not retain an `OSSL_PROVIDER *` past its valid lifetime without an owning reference or an object that guarantees the lifetime.

## 6. Enforce provider coherence

An opaque blob may only go to the provider/format that created it. Compare provider identities before every producer-to-consumer boundary using the available accessors, for example:

- `EVP_KDF_get0_provider()`;
- `EVP_CIPHER_get0_provider()`;
- `EVP_MAC_get0_provider()`;
- `EVP_PKEY_CTX_get0_provider()`;
- the provider associated with the key management/signature/key-exchange implementation.

Use a strict property query when constructing the SSL context, for example through `SSL_CTX_new_ex(libctx, propq, TLS_method())`, so required implementations are fetched from the custom provider. A preference such as `?provider=...` is not sufficient when fallback could send ciphertext to the default provider.

Still check actual fetched providers. Property strings can select a set of implementations, and cache/fetch behavior can expose mistakes. Fail during SSL context initialization or first handshake setup with a precise error rather than halfway through a connection.

## 7. Preserve standard algorithm semantics

For AES-128 and AES-256:

- `EVP_CIPHER_get_key_length()` and provider `OSSL_CIPHER_PARAM_KEYLEN` remain 16 and 32;
- IV, block, and tag lengths remain standard;
- pass the 1024-byte envelope through a custom initialization parameter;
- call `EVP_CipherInit_ex2(ctx, cipher, NULL, iv, enc, params)` or a two-stage equivalent in which `key == NULL` and the custom param carries the envelope;
- provider `encrypt_init`/`decrypt_init` validates and imports the envelope;
- later IV-only reinitialization must retain the imported key.

Do not call `EVP_CIPHER_CTX_set_key_length(ctx, 1024)` for standard AES unless maintaining an isolated legacy experiment. It changes the semantic key length and interacts badly with suite checks and generic callers.

For HMAC, the wrapped buffer can be passed as a 1024-byte provider private-key import or MAC key only if the custom provider explicitly recognizes that format. Prefer explicit `EVP_MAC_fetch`/`EVP_MAC_CTX` setup where provider identity must be inspected instead of opaque one-shot helpers that hide the fetched implementation.

## 8. Make the envelope self-defending

The 1024-byte blob should be authenticated and versioned. Include or authenticate at least:

- magic and format version;
- provider/product identifier;
- wrapping-key identifier/version;
- algorithm and logical key length;
- purpose/role;
- client/server and read/write direction;
- TLS version and handshake/application epoch;
- KeyUpdate generation where relevant;
- connection/session binding if the design requires non-transferability;
- nonce, ciphertext, and authentication tag.

Reject role substitution such as using a Finished key as an AES key, client-write as server-write, AES-128 as AES-256, or an old wrapping-key version outside the rotation window. Do not rely only on libssl metadata; authenticate the same metadata inside the provider envelope.

## 9. Keep raw compatibility intentional

Maintain two explicit paths:

```text
raw provider capability absent -> original OpenSSL 3.0.9 behavior
opaque capability present       -> opaque helpers + strict coherence + fail closed
```

Do not silently downgrade an opaque session or connection to raw mode if the custom provider is unavailable. Do not silently wrap raw bytes merely because their length resembles a supported secret.

## 10. Avoid these failure patterns

- Increasing all hash/key constants to 1024.
- Using `EVP_KDF_derive(..., 1024, ...)` without a separate TLS logical output length.
- Treating a TLS 1.2 key block as six adjacent 1024-byte blobs without changing the PRF contract.
- Copying only `hashlen`, 16, or 32 bytes of an opaque envelope.
- Passing a wrapped AES key through the normal raw `key` argument.
- Serializing a runtime provider pointer.
- Printing opaque blobs because they are "only ciphertext".
- Enabling KTLS with opaque keys.
- Falling back to the default provider after an unsupported custom-provider operation.
- Assuming a successful handshake proves correct exporter, resumption, KeyUpdate, cleanup, or CBC behavior.
