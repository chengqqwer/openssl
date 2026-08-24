# TLS 1.2 implementation guide

## 1. Scope and suite semantics

For the requested ECDHE suites, ECDHE always supplies the premaster secret. ECDHE-ECDSA uses ECDSA to authenticate the ephemeral exchange; ECDHE-RSA uses RSA signature authentication. RSA key transport is not part of either suite.

Start with AEAD:

- `ECDHE-ECDSA-AES128-GCM-SHA256`;
- `ECDHE-ECDSA-AES256-GCM-SHA384`;
- `ECDHE-RSA-AES128-GCM-SHA256`;
- `ECDHE-RSA-AES256-GCM-SHA384`.

In OpenSSL 3.0.9, TLS 1.2 uses `OSSL_KDF_NAME_TLS1_PRF`, canonical `TLS1-PRF`, from `ssl/t1_enc.c`. Registering PBKDF, HKDF, or only `TLS13-KDF` does not cover this path.

The same `t1_enc.c` machinery also affects older TLS and DTLS. If opaque mode supports only TLS 1.2, configure minimum protocol TLS 1.2 and explicitly reject opaque mode for TLS 1.0/1.1. Decide and test DTLS 1.2 separately.

## 2. Preserve TLS 1.2 protocol lengths

Keep these distinctions:

| Value | Logical/raw protocol length | Opaque storage |
| --- | --- | --- |
| ECDH premaster | group-dependent | 1024 if wrapped |
| master secret | 48 | 1024 if wrapped |
| Finished verify-data | normally 12 | raw 12 |
| write MAC key | suite/digest-dependent | 1024 if wrapped |
| AES write key | 16/32 | 1024 if wrapped |
| GCM fixed/explicit IV | suite-defined | raw |
| exporter output | caller-requested | raw |

Do not change `SSL_MAX_MASTER_KEY_LENGTH` from 48. It expresses a TLS protocol value and is also involved in non-opaque paths. Add separate storage capacity and metadata to `SSL_SESSION`.

## 3. Redesign `tls1_PRF`

The stock `tls1_PRF` treats:

- secret input length as raw bytes;
- `olen` as both requested PRF stream length and caller buffer size;
- output as raw bytes.

Add an internal wrapper that can distinguish:

```c
int tls1_prf_secret(SSL *s,
                    const SSL_SECRET *secret,
                    const unsigned char *label, size_t labellen,
                    const unsigned char *seed1, size_t seed1len,
                    const unsigned char *seed2, size_t seed2len,
                    const unsigned char *seed3, size_t seed3len,
                    SSL_SECRET_ROLE out_role,
                    SSL_SECRET_FORMAT out_format,
                    size_t logical_out_len,
                    size_t stream_offset,
                    unsigned int direction,
                    SSL_SECRET *out);
```

Keep a raw byte-output wrapper for Finished and exporters.

The opaque wrapper must:

- fetch `TLS1-PRF` with the connection library context/property query;
- pass full input storage length and explicit input format/logical length;
- pass output role, logical output length, PRF stream offset, and direction;
- request 1024 buffer bytes for opaque output and exact protocol bytes for raw output;
- verify exact output storage size;
- enforce provider coherence;
- clear partial output on failure.

The provider should compute the standard PRF internally and wrap only the designated logical segment. `stream_offset` means “skip this many bytes in the standard PRF stream,” not “index into a concatenation of ciphertext envelopes.”

## 4. Replace the contiguous key-block assumption

Stock `tls1_generate_key_block` derives one raw stream. `tls1_change_cipher_state` then advances pointers through:

```text
client_write_MAC_secret
server_write_MAC_secret
client_write_key
server_write_key
client_write_IV
server_write_IV
```

with logical segment lengths:

```text
maclen, maclen, keylen, keylen, ivlen, ivlen
```

Deriving a 1024-byte envelope for each secret cannot fit or preserve the pointer arithmetic. Do not enlarge the raw key block and continue incrementing by logical lengths.

Add a separate opaque schedule, for example:

```c
typedef struct {
    SSL_SECRET client_mac;
    SSL_SECRET server_mac;
    SSL_SECRET client_key;
    SSL_SECRET server_key;
    unsigned char client_iv[EVP_MAX_IV_LENGTH];
    unsigned char server_iv[EVP_MAX_IV_LENGTH];
    size_t iv_len;
    int ready;
} SSL_TLS12_OPAQUE_KEY_BLOCK;
```

Use dynamic IV storage if the supported cipher set can exceed the chosen private bound. Store the schedule in the SSL3 temporary handshake state and cleanse/free it with the raw block.

For opaque mode, derive standard PRF stream segments using these offsets:

| Segment | Stream offset | Logical output | Storage |
| --- | ---: | ---: | ---: |
| client MAC | 0 | `maclen` | 1024 |
| server MAC | `maclen` | `maclen` | 1024 |
| client key | `2 * maclen` | `keylen` | 1024 |
| server key | `2 * maclen + keylen` | `keylen` | 1024 |
| client IV | `2 * maclen + 2 * keylen` | `ivlen` | raw `ivlen` |
| server IV | previous offset + `ivlen` | `ivlen` | raw `ivlen` |

Use checked addition/multiplication. For AEAD GCM, `maclen` is zero; MAC envelopes should be empty/uninitialized and traffic key offsets start at zero.

An efficient provider may generate only the required PRF range or generate through `offset + logical_len` internally and discard the prefix. Results must match a stock raw PRF byte-for-byte before wrapping.

## 5. Modify `tls1_setup_key_block`

Keep the original path unchanged for raw providers. In opaque mode:

1. Determine cipher, digest, logical `maclen`, `keylen`, and `ivlen` using the existing suite logic.
2. Validate the selected cipher/KDF/HMAC provider set before deriving.
3. Allocate/zero the opaque schedule.
4. Derive each required segment with its purpose, direction, logical length, and stream offset.
5. Derive IV segments as raw bytes.
6. Set `ready` only after all segments pass validation.
7. On failure, cleanse every envelope and IV and leave the raw block unset.

`new_mac_secret_size` and digest sizes remain logical protocol/MAC-output sizes. Add a separate field for the MAC envelope storage length; do not overwrite logical fields with 1024.

Update:

- `ssl/s3_msg.c::ssl3_do_change_cipher_spec` to use a common key-block-ready predicate;
- `ssl/s3_enc.c::ssl3_cleanup_key_block` to clear/free both layouts;
- handshake cleanup, renegotiation, and `SSL_clear` paths.

## 6. Modify `tls1_change_cipher_state`

For opaque mode:

1. Select client/server MAC, key, and IV by write/read direction exactly as the stock code does.
2. Validate envelope role, direction, algorithm, logical size, format, and provider.
3. Initialize the HMAC state using the full MAC envelope when `maclen != 0`.
4. Initialize the AES cipher using the custom wrapped-key parameter and normal raw IV.
5. Preserve standard AEAD tag, fixed-IV, explicit-IV, and record-version behavior.
6. Commit the new read/write state only after all initialization succeeds.
7. Cleanse temporary envelope copies.
8. Skip/reject KTLS.

Do not retain raw-key pointer arithmetic in the opaque branch. Do not pass the envelope as the normal AES `key` argument because EVP will otherwise validate/copy only the standard 16/32-byte key.

For TLS 1.2 record HMAC, OpenSSL may create an HMAC `EVP_PKEY` using `EVP_PKEY_new_raw_private_key_ex` and then use DigestSign. If retaining that path, the custom HMAC KEYMGMT import must interpret the entire 1024-byte private-key parameter as a wrapped MAC-key envelope, and the matching SIGNATURE/MAC path must remain in the same provider. Explicit `EVP_MAC` setup is easier to validate but may require careful integration with libssl's record-context copy behavior.

## 7. Master-secret generation

`tls1_generate_master_secret` handles normal and Extended Master Secret derivation.

Opaque behavior:

- ECDH premaster input may have storage length 1024 and its own logical length/format;
- PRF label/seed behavior remains exactly standard;
- output logical master-secret length is 48;
- output storage length is 1024;
- `session->master_key_length` records storage length only if all callers are audited;
- add separate `master_key_logical_length = 48` and format metadata;
- cleanse premaster and temporary output envelopes fully;
- key logging must be suppressed;
- all later PRF calls must pass storage and logical length separately.

Because existing code often interprets `master_key_length` as raw secret length, audit every reference before setting it to 1024. A safer internal design replaces raw pointer/length pairs with a session secret descriptor and provides compatibility helpers.

Test both ordinary master-secret and RFC 7627 EMS handshakes. Preserve the EMS session flag and resumption consistency checks.

## 8. Finished

`tls1_final_finish_mac` produces wire-visible verify-data. It must:

- consume the full wrapped master-secret envelope;
- use the standard Finished label and transcript hash/seed;
- request raw protocol output, normally 12 bytes;
- not wrap the result;
- compare received verify-data through the existing constant-time path;
- preserve any special suite behavior intentionally supported by the fork.

Never set Finished output length to 1024. Never use the first 12 bytes of a wrapped output.

## 9. Exporters

`tls1_export_keying_material` consumes the master secret but returns raw application bytes:

- keep prohibited-label checks unchanged;
- build client/server random and optional context seed exactly as stock;
- pass full opaque master-secret storage plus logical 48 metadata;
- request raw `olen` output;
- support zero-length and large valid outputs with checked allocation;
- never serialize/wrap the returned bytes unless a new API explicitly promises that.

Test RFC exporter vectors or compare against a stock endpoint/test-only unwrapped reference for multiple labels, contexts, and output lengths.

## 10. AES-GCM and CCM provider requirements

AEAD is the safest first target because no separate record HMAC key is present. The custom cipher must support the controls used by OpenSSL 3.0.9 libssl:

- normal logical key/IV/tag sizes;
- `OSSL_CIPHER_PARAM_AEAD_TLS1_AAD`;
- `OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD` where queried;
- `OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED`;
- `OSSL_CIPHER_PARAM_AEAD_TAG` and tag length;
- fixed and explicit IV sequencing;
- in-place record operations;
- tag verification without plaintext release on failure;
- context reset/dup/free as advertised;
- custom wrapped-key import at cipher init;
- IV-only reinitialization retaining the imported key.

Keep TLS record header, explicit nonce, ciphertext, and tag wire format identical to stock OpenSSL.

## 11. CBC is a separate security project

Do not mark CBC supported merely because AES-CBC encrypt/decrypt works.

In the provider path, `ssl/record/ssl3_record.c::tls1_enc` and `tls_provider_set_tls_params` rely on:

- `OSSL_CIPHER_PARAM_TLS_VERSION`;
- `OSSL_CIPHER_PARAM_TLS_MAC_SIZE`;
- provider-side TLS padding add/remove behavior;
- `OSSL_CIPHER_PARAM_TLS_MAC` retrieval for received records;
- HMAC `OSSL_MAC_PARAM_TLS_DATA_SIZE`;
- constant-time MAC-then-encrypt CBC verification;
- EtM/MtE distinctions.

The default `providers/implementations/macs/hmac_prov.c` can call `ssl3_cbc_digest_record` using a raw HMAC key. A 1024-byte ciphertext envelope is not that key. The custom provider/hardware boundary must implement an equivalent constant-time CBC record verification path without exposing the raw key to libssl.

Requirements before enabling CBC:

- all padding lengths and malformed padding are handled without secret-dependent early exit;
- bad MAC and bad padding are externally indistinguishable;
- MAC input length controls are implemented exactly;
- MtE and EtM are independently tested;
- record splitting/empty fragments/explicit IV behavior matches the negotiated TLS version;
- composite AES-CBC-HMAC implementations either understand both wrapped envelopes or are excluded by properties;
- timing analysis and negative fuzzing pass.

If these are not complete, configure AEAD-only cipher lists and fail CBC negotiation. Document the limitation.

## 12. Resumption, renegotiation, callbacks, and DTLS

TLS 1.2 sessions/tickets must preserve the wrapped master secret and format metadata. On resumption:

- validate provider/format/wrapping-key version before accepting the session;
- use the envelope directly for Finished/key-block PRF;
- do not unwrap into libssl;
- reject a stale or foreign envelope and perform a full handshake only if normal TLS policy permits it without security downgrade.

Renegotiation recreates the key block and master secret. Ensure old envelopes are fully cleansed and no raw/opaque readiness flag leaks across handshakes.

Audit external PSK and session-secret callbacks. Existing pointer/length APIs were designed for raw secrets and cannot safely infer the format. Add an explicit opaque callback/API or disable those modes in opaque configuration.

DTLS shares substantial TLS 1.2 key-schedule code but has epoch, replay, retransmission, and record differences. Supporting TLS 1.2 does not prove DTLS 1.2 support. Explicitly reject or run a dedicated DTLS matrix.

## 13. KTLS, errors, and cleanup

KTLS setup copies raw record keys to kernel crypto. Disable it when an opaque traffic key is active even if `SSL_OP_ENABLE_KTLS` is configured.

On all error paths:

- cleanse 1024-byte envelopes in full;
- avoid partially setting `ready`;
- preserve old active read/write state until new state commits;
- free HMAC/cipher contexts after clearing imported provider state;
- prevent fallback to default implementations;
- return a precise internal error and appropriate TLS alert without exposing provider decryption details.
