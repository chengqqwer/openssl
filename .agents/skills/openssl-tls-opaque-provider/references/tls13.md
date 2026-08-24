# TLS 1.3 implementation guide

## 1. Understand the OpenSSL 3.0.9 path

OpenSSL 3.0.9 does not fetch ordinary `HKDF` for the TLS 1.3 schedule. `ssl/tls13_enc.c` fetches `OSSL_KDF_NAME_TLS1_3_KDF`, whose canonical name is `TLS13-KDF`. Register that implementation and its expected aliases. Registering only `HKDF` is insufficient.

The important schedule is:

```text
PSK or zeros
  -> early_secret
  -> "derived"
ECDHE shared secret
  -> handshake_secret
  -> "c hs traffic" / "s hs traffic"
  -> Finished keys
  -> "derived"
zeros
  -> master_secret
  -> "c ap traffic" / "s ap traffic"
  -> "exp master" / "res master"
  -> traffic keys + raw IVs
  -> KeyUpdate generations
```

TLS 1.3 cipher suites choose AEAD and hash. ECDHE comes from `supported_groups`/`key_share`; ECDSA or RSA-PSS comes from certificate and `signature_algorithms`. Do not add ECDHE-RSA or ECDHE-ECDSA to TLS 1.3 suite names.

## 2. Redesign the KDF wrapper

The stock `tls13_hkdf_expand` assumes:

- the input secret occupies `hashlen` bytes;
- the caller's requested output length is both the TLS logical length and the number of bytes written;
- every result is raw.

Those assumptions are false for a 1024-byte envelope. Change the internal wrapper so it receives:

```c
int tls13_hkdf_expand_secret(SSL *s,
                             const EVP_MD *md,
                             const SSL_SECRET *in,
                             const unsigned char *label, size_t labellen,
                             const unsigned char *data, size_t datalen,
                             SSL_SECRET_ROLE out_role,
                             SSL_SECRET_FORMAT out_format,
                             size_t out_logical_len,
                             unsigned int direction,
                             unsigned int generation,
                             SSL_SECRET *out);
```

For raw destinations such as an IV or final exporter output, use a related checked byte-output helper rather than forcing them through a 1024-byte `SSL_SECRET`.

The helper must:

1. Fetch `TLS13-KDF` with the connection library context and property query.
2. Query opaque capability instead of testing provider name or input length.
3. Verify the KDF provider is allowed to consume `in->provider` and `in->format`.
4. Pass the input using `in->storage_len`; pass the input logical length/format through custom parameters when opaque.
5. Pass purpose, direction, generation, and logical output length.
6. Set the destination buffer size to 1024 only for an opaque result.
7. Set the destination buffer size to the requested raw length for IV, verify-data, or exporter bytes.
8. Verify the provider wrote the exact expected storage size and that the returned envelope metadata is consistent.
9. Clear partially produced output on every error.

Preserve all stock standard parameters: digest, mode, key, salt, `tls13 ` prefix, label, and context data.

## 3. Do not corrupt the HkdfLabel

This is the highest-risk bug in the change.

The TLS 1.3 HkdfLabel contains a two-byte output length. In the default provider, `providers/implementations/kdfs/hkdf.c` function `prov_tls13_hkdf_expand` builds that label using the `EVP_KDF_derive` output length.

If libssl calls:

```c
EVP_KDF_derive(kctx, wrapped_out, 1024, params)
```

and the provider encodes 1024 in HkdfLabel, it derives a different TLS secret from a conforming peer. The correct logical label length is:

- hash length for schedule/traffic/Finished/binder/resumption secrets;
- 16 for AES-128 traffic keys;
- 32 for AES-256 traffic keys;
- the cipher's standard IV length for IV derivation;
- requested application length for final exporter output.

The custom `TLS13-KDF` must use `vendor-tls-logical-size` when constructing HkdfLabel, while still writing a 1024-byte authenticated envelope. Reject a mismatch between logical size, purpose, digest, and cipher.

Add a unit test that unwraps only in a test build and compares every logical result to unmodified OpenSSL 3.0.9 vectors. A successful custom-to-custom handshake is not enough; two endpoints can share the same incorrect label-length bug.

## 4. Generate schedule secrets correctly

Modify `tls13_generate_secret` and its callers:

- `tls13_generate_handshake_secret`;
- `tls13_generate_master_secret`;
- early-secret initialization paths.

The stock code derives `mdlen` bytes and passes previous secret/salt lengths as `mdlen`. In opaque mode:

- pass each opaque input's full storage length to the provider;
- pass its logical hash length and input format separately;
- allocate 1024 bytes for each opaque output;
- record logical length as `EVP_MD_get_size(md)`;
- require Extract-only behavior to consume opaque salt/key values inside the provider;
- never hash or truncate the envelope in libssl.

Decide how all-zero inputs are represented. A zero IKM/salt mandated by TLS may remain a raw hash-length zero buffer and be explicitly tagged as raw; the provider must accept the raw-to-opaque transition for that defined operation. Do not manufacture a fake 1024-byte zero “opaque” envelope.

If ECDH KEYEXCH returns a 1024-byte envelope, pass the whole envelope as the input key to the extracting KDF with role `ECDH`. If ECDH returns raw bytes in a staged deployment, mark them raw and cleanse them immediately after extraction.

## 5. Update connection fields, not transcript fields

In `ssl/ssl_local.h`, convert or supplement these TLS 1.3 schedule fields with format/storage/logical metadata:

- `early_secret`;
- `handshake_secret`;
- `master_secret`;
- `resumption_master_secret`;
- `client_finished_secret`;
- `server_finished_secret`;
- `client_app_traffic_secret`;
- `server_app_traffic_secret`;
- `exporter_master_secret`;
- `early_exporter_master_secret`.

Do not enlarge the raw transcript-hash fields `server_finished_hash`, `handshake_traffic_hash`, or `cert_verify_hash`. A transcript hash remains 32/48/64 bytes according to the digest.

Replace local raw-sized secret buffers in `ssl/tls13_enc.c`, including the current Finished secret, traffic secret, and traffic key arrays. Use a raw IV buffer sized from the fetched cipher.

## 6. Derive and install record keys

In `derive_secret_key_and_iv`:

1. Derive a 1024-byte opaque traffic-key envelope with logical length equal to `EVP_CIPHER_get_key_length(cipher)`.
2. Derive IV as raw bytes with logical/storage length equal to the standard IV length.
3. Verify the KDF and cipher belong to the compatible provider/format domain.
4. Initialize the cipher by passing the envelope in a custom `OSSL_PARAM`, with normal key argument `NULL`.
5. Preserve standard cipher key length, IV length, mode, tag, and block-size reporting.
6. Cleanse the temporary traffic-key envelope after the cipher context has imported it; cleanse full 1024 bytes.

An illustrative initialization shape is:

```c
OSSL_PARAM params[4];
size_t logical_keylen = key.logical_len;

params[0] = OSSL_PARAM_construct_octet_string(
    OSSL_CIPHER_PARAM_VENDOR_WRAPPED_KEY,
    key.data, key.storage_len);
params[1] = OSSL_PARAM_construct_size_t(
    OSSL_CIPHER_PARAM_VENDOR_KEY_LOGICAL_LEN,
    &logical_keylen);
params[2] = OSSL_PARAM_construct_utf8_string(
    OSSL_CIPHER_PARAM_VENDOR_KEY_FORMAT,
    format_id, 0);
params[3] = OSSL_PARAM_construct_end();

if (!EVP_CipherInit_ex2(ciph_ctx, cipher, NULL, iv, enc, params))
    goto err;
```

Adapt this to the fork's exact context lifetime. The provider must retain imported key state across the later IV-only `EVP_CipherInit_ex(..., NULL, NULL, NULL, iv, ...)` behavior used by libssl.

In `tls13_change_cipher_state`, cover every label and direction:

- `c e traffic`;
- `c hs traffic`;
- `s hs traffic`;
- `c ap traffic`;
- `s ap traffic`;
- `e exp master`;
- `exp master`;
- `res master`.

When assigning traffic secrets, copy the entire secret object/envelope, not `hashlen` bytes. Preserve client/server role and read/write mapping independently of whether this process is client or server.

Disable/skip KTLS for these cipher states because KTLS requires raw record keys.

## 7. Finished and CertificateVerify

`tls13_derive_finishedkey` should produce a 1024-byte Finished-key envelope with logical hash length.

`tls13_final_finish_mac` should:

- compute the transcript hash as raw bytes;
- pass the full Finished-key envelope to the custom HMAC provider;
- set the digest normally;
- verify provider coherence;
- produce raw Finished verify-data of hash length;
- cleanse the envelope and MAC context.

Prefer explicit `EVP_MAC_fetch`, `EVP_MAC_CTX_new`, `EVP_MAC_init`, `EVP_MAC_update`, and `EVP_MAC_final` so the selected provider can be checked. If retaining `EVP_Q_mac`, prove that its property query always fetches the compatible provider and cannot fall back.

CertificateVerify signatures are wire-visible DER ECDSA or RSA-PSS signature bytes, not 1024-byte private-key blobs. Do not resize CertificateVerify merely because private storage is 1024. Correct KEYMGMT/SIGNATURE `get_params` and operation dispatch should make this path work without libssl signature-format changes.

## 8. PSK binders and early data

Modify `ssl/statem/extensions.c::tls_psk_do_binder`:

- early secret may be a 1024-byte envelope;
- `ext binder`/`res binder` derivation returns a binder-key envelope;
- `finished` derivation returns a Finished-key envelope;
- the transcript hash and final binder bytes remain raw hash-length values;
- local `binderkey[EVP_MAX_MD_SIZE]` and `finishedkey[EVP_MAX_MD_SIZE]` assumptions must be replaced;
- distinguish external PSK and resumption PSK roles;
- preserve HelloRetryRequest transcript behavior unchanged.

Review `ssl/statem/extensions_clnt.c` for the early-secret copy that currently assumes `EVP_MAX_MD_SIZE`. Use the checked secret copy helper.

`SSL_SESSION` also contains `early_secret[EVP_MAX_MD_SIZE]` for external PSK processing. Convert or supplement it with storage/logical/format metadata when external PSKs are in scope. `tls_psk_do_binder` may write this session field before the selected PSK is copied into the connection. Cleanse the full session early-secret envelope during `SSL_SESSION_free`; stock 3.0.9 explicitly cleanses the session master-key array but not this field.

Test:

- external PSK;
- ticket resumption PSK;
- no-PSK full handshake;
- PSK-only if supported;
- PSK-DHE;
- HelloRetryRequest with binder recomputation;
- 0-RTT accepted and rejected;
- multiple offered identities and selection of a non-first identity;
- corrupt binder, wrong role, and wrong provider.

Do not use the generic `PSK_MAX_PSK_LEN` raw-buffer path as an implicit opaque API. Define explicit format metadata for callbacks.

## 9. Resumption master secret and session PSK

In `ssl/statem/statem_clnt.c` and `ssl/statem/statem_srvr.c`, the `resumption` label derives the PSK placed in `SSL_SESSION::master_key`. Stock code expects hash-length raw bytes. Opaque mode must:

- derive a 1024-byte envelope with logical hash length and role `RESUMPTION_PSK`;
- store full storage length;
- store format ID/version and logical length separately;
- validate the session's provider compatibility before offering/accepting it;
- never log or expose it as a raw master secret;
- preserve it across ticket serialization only if the provider wrapping-key policy allows restart/resumption.

Session serialization and rotation details are in `persistence-lifecycle-observability.md`.

## 10. KeyUpdate

`tls13_update_key` derives:

1. the next traffic secret using `traffic upd`;
2. the next traffic-key envelope;
3. the next raw IV.

Changes must:

- allocate/copy full secret envelopes;
- increment and authenticate a generation counter;
- preserve client/server and read/write roles;
- initialize the new cipher using the wrapped-key parameter;
- replace old state only after every derivation and initialization succeeds;
- cleanse old and temporary envelopes in full;
- leave the connection using the old state if a recoverable pre-commit operation fails, or fail the connection without mixed old/new state;
- never re-enable KTLS.

Test repeated local and peer-initiated KeyUpdate in both directions, including KeyUpdate immediately after handshake and after resumption.

## 11. Exporters

TLS 1.3 exporter handling has two different output classes:

- `early_exporter_master_secret` and `exporter_master_secret`: opaque intermediate hash-length secrets;
- `SSL_export_keying_material[_early]` return buffer: raw application output of caller-requested length.

The final expansion must consume the full envelope but produce exactly `olen` raw bytes. Its HkdfLabel length is `olen`, not 1024. Support zero-length context correctly, reject prohibited labels exactly as stock OpenSSL does, and keep context hashing raw.

Do not wrap final exporter output unless introducing a different, explicitly named API; applications expect plaintext exported keying material.

## 12. Record-provider requirements

The provider AES-GCM/CCM implementation must support the controls libssl already uses:

- `OSSL_CIPHER_PARAM_IVLEN`;
- `OSSL_CIPHER_PARAM_AEAD_TAG`;
- `OSSL_CIPHER_PARAM_AEAD_TAGLEN`;
- `OSSL_CIPHER_PARAM_AEAD_TLS1_AAD`;
- `OSSL_CIPHER_PARAM_AEAD_TLS1_AAD_PAD` where queried;
- `OSSL_CIPHER_PARAM_AEAD_TLS1_IV_FIXED` where used;
- in-place and overlapping input/output patterns allowed by EVP/libssl;
- encrypt/decrypt final semantics and tag verification;
- context reset, duplicate if advertised, and secure free;
- IV-only reinitialization without losing the imported key.

`ssl/record/ssl3_record_tls13.c` should continue to own sequence-number XOR and record framing. A provider change that moves those semantics must match the existing API exactly and deserves separate wire/tamper tests.

## 13. Error and cleanup rules

On every path:

- validate digest size before converting to `size_t`;
- use checked bounds for labels, contexts, and output buffers;
- clear the entire 1024-byte capacity on failure and teardown;
- do not expose provider decryption/authentication distinctions to a peer;
- preserve the first meaningful error reason;
- ensure nonblocking handshake retries do not derive or install a different generation twice;
- do not log envelope bytes.

Audit `SSL_clear`, `SSL_free`, handshake cleanup, fatal alerts, session duplication, and failed early-data transitions, not just the success path.
