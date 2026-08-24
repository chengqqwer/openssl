# OpenSSL 3.0.9 source modification map

This map is based on the OpenSSL 3.0.9 source layout. Search by function name because downstream forks shift line numbers.

## 1. What not to change first

Do not add new cipher-suite IDs or rename suites. OpenSSL 3.0.9 already defines the relevant suites in `include/openssl/tls1.h` and `ssl/s3_lib.c`:

- `ECDHE-ECDSA-AES128-GCM-SHA256`
- `ECDHE-ECDSA-AES256-GCM-SHA384`
- `ECDHE-RSA-AES128-GCM-SHA256`
- `ECDHE-RSA-AES256-GCM-SHA384`
- ECDHE ECDSA/RSA AES-CBC variants;
- ECDHE-ECDSA AES-CCM/CCM8 variants.

TLS 1.3 already defines `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, and CCM variants. ECDHE and authentication are negotiated separately through groups, key shares, and signature algorithms.

Do not change:

- `EVP_MAX_MD_SIZE` (64);
- `EVP_MAX_KEY_LENGTH`;
- `SSL_MAX_MASTER_KEY_LENGTH` (protocol TLS 1.2 master secret length is 48);
- AES cipher advertised key sizes;
- EC/RSA logical bits, security bits, or maximum signature size to 1024 merely because private storage is 1024 bytes.

## 2. Required shared contract and helpers

### Provider/libssl shared parameter header

Create a vendor-owned shared header, or deliberately extend `include/openssl/core_names.h`, for opaque capability, format, purpose, logical length, stream offset, direction, generation, and wrapped-cipher-key parameters.

If extending public headers:

- update installed-header/build rules as required;
- document that the names are fork/vendor extensions;
- avoid collisions with future upstream names by using a vendor prefix.

### `ssl/ssl_opaque.c` and a private header (recommended new files)

Centralize:

- capability discovery;
- provider identity checks;
- raw/opaque secret construction, copy, validation, and cleanse;
- KDF invocation with storage length and logical length;
- wrapped-key cipher initialization;
- explicit HMAC invocation;
- session format validation;
- checked length/offset arithmetic;
- error raising.

Add new compilation units to `ssl/build.info`. If no new file is introduced, keep equivalent helpers in one existing private module rather than duplicating logic in `t1_enc.c` and `tls13_enc.c`.

### `ssl/ssl_local.h`

Add private types, flags, fields, and prototypes. Review:

- `struct ssl_st` TLS 1.3 secret fields;
- `struct ssl_session_st` `master_key`, `master_key_length`, and format metadata;
- `struct ssl_session_st::early_secret`, used while processing external TLS 1.3 PSKs;
- `struct ssl3_state_st` temporary key-block state;
- `TLS13_MAX_RESUMPTION_PSK_LENGTH` and the current session master-key buffer capacity;
- any fixed `[EVP_MAX_MD_SIZE]` field that actually stores a schedule secret rather than a transcript hash.

Keep these raw hash fields at `EVP_MAX_MD_SIZE`:

- `server_finished_hash`;
- `handshake_traffic_hash`;
- `cert_verify_hash`.

Convert or supplement these opaque candidates:

- `early_secret`;
- `handshake_secret`;
- `master_secret`;
- `resumption_master_secret`;
- `client_finished_secret` and `server_finished_secret`;
- `client_app_traffic_secret` and `server_app_traffic_secret`;
- `exporter_master_secret` and `early_exporter_master_secret`.

## 3. TLS 1.3 required modifications

### `ssl/tls13_enc.c`

Modify and review every call path around:

- `tls13_hkdf_expand`;
- `tls13_derive_key`;
- `tls13_derive_iv`;
- `tls13_derive_finishedkey`;
- `tls13_generate_secret`;
- `tls13_generate_handshake_secret`;
- `tls13_generate_master_secret`;
- `tls13_final_finish_mac`;
- `tls13_setup_key_block`;
- `derive_secret_key_and_iv`;
- `tls13_change_cipher_state`;
- `tls13_update_key`;
- early and normal exporter functions.

Replace local secret/key buffers that assume raw sizes, including `finsecret[EVP_MAX_MD_SIZE]`, `secret[EVP_MAX_MD_SIZE]`, and `key[EVP_MAX_KEY_LENGTH]`. Keep IV and transcript buffers raw.

### `ssl/statem/extensions.c`

Modify `tls_psk_do_binder` so `sess->master_key`, the connection/session early secret, binder key, and Finished key can be opaque while the binder hash output remains raw. Replace local `binderkey`/`finishedkey` assumptions and enforce provider coherence.

### `ssl/statem/extensions_clnt.c`

Review the early-secret copy and client key-share paths. The OpenSSL 3.0.9 client extension code copies early-secret data using hash-sized assumptions; use a checked secret copy and retain format/provenance.

### `ssl/statem/extensions_srvr.c`

Review server TLS 1.3 key-share parsing/generation, HelloRetryRequest group selection, PSK selection, and early-data decisions. ECDH private operations stay provider-owned; any derived envelope must be passed to the KDF with explicit format/provenance.

### `ssl/statem/statem_clnt.c` and `ssl/statem/statem_srvr.c`

Modify TLS 1.3 resumption-PSK derivation using the `resumption` label. Store the full opaque envelope plus logical length/format in `SSL_SESSION`. Review full handshake, resumed handshake, 0-RTT, and keylog calls.

### `ssl/statem/statem_lib.c`

Review CertificateVerify and master-secret transitions. Private-key ciphertext normally requires no libssl signature-buffer changes when KEYMGMT/SIGNATURE report logical sizes correctly. Modify secret logging and any raw-sized secret copies.

### `ssl/record/ssl3_record_tls13.c`

Usually review rather than structurally change. Confirm the custom cipher supports the existing TLS 1.3 record behavior: IV XOR with sequence number, AAD, tag get/set, in-place updates, and IV-only reinitialization while retaining the imported wrapped key.

## 4. TLS 1.2 required modifications

### `ssl/t1_enc.c`

Modify and review:

- `tls1_PRF`;
- `tls1_generate_key_block`;
- `tls1_setup_key_block`;
- `tls1_change_cipher_state`;
- `tls1_final_finish_mac`;
- `tls1_generate_master_secret`;
- `tls1_export_keying_material` and early exporter variant where present.

Introduce an opaque segmented key schedule. Do not point into the original contiguous raw key block in opaque mode.

### `ssl/s3_enc.c`

Extend `ssl3_cleanup_key_block` to securely cleanse and free the opaque TLS 1.2 schedule. Preserve raw cleanup.

### `ssl/s3_msg.c`

`ssl3_do_change_cipher_spec` currently uses raw key-block existence/readiness assumptions. Make it query a common raw-or-opaque readiness helper.

### `ssl/record/ssl3_record.c`

Review `tls1_enc`, `tls_provider_set_tls_params`, CBC MAC extraction, EtM/MtE handling, tag processing, and provider cipher controls. AEAD should need little libssl change once cipher initialization has imported the wrapped key. CBC has conditional changes/provider requirements described in `tls12.md`.

## 5. ECDHE and authentication paths

### `ssl/s3_lib.c`

Review:

- `ssl_generate_pkey`;
- `ssl_generate_pkey_group`;
- `ssl_derive`;
- cipher definitions;
- SSL method/cipher initialization.

`ssl_derive` already queries `EVP_PKEY_derive()` output length dynamically. A custom KEYEXCH can therefore return a 1024-byte wrapped ECDH result without a fixed libssl buffer change. Add explicit result format/provenance metadata; never infer it only from length.

### `ssl/statem/statem_srvr.c`

Review TLS 1.2 `tls_construct_server_key_exchange`, server processing of the client ECDHE key exchange, TLS 1.3 key-share handling, and resumption derivation. ECDHE-RSA means RSA signs the ephemeral parameters; RSA does not encrypt the premaster secret.

### `ssl/statem/statem_clnt.c`

Review `tls_process_ske_ecdhe`, `tls_process_key_exchange`, client ECDHE construction, CertificateVerify, and resumption derivation.

### `ssl/t1_lib.c`

Review group loading, signature-scheme availability, and provider checks. Under strict properties, provider TLS-GROUP capability must match the provider supplying the group's KEYMGMT.

## 6. Cipher and digest fetch/coherence

### `ssl/ssl_ciph.c`

Review `ssl_load_ciphers` and the EVP cipher/digest fetch tables. Add opaque-mode preflight and precise errors if helpful. Ensure strict property selection cannot fetch a raw default AES/HMAC/KDF consumer for a custom opaque producer.

Do not rewrite NID/suite mapping if canonical algorithm aliases are registered correctly. Register aliases expected by OpenSSL rather than adding special cipher suites.

Filter or reject composite TLS ciphers unless the provider explicitly implements the wrapped AES and MAC key contract for them.

## 7. Session persistence and public/callback behavior

### `ssl/ssl_asn1.c`

Update the current master-key length bound and serialize enough format/version metadata to distinguish raw and opaque sessions. Preserve backward decoding of raw sessions. Reject malformed, unknown, wrong-provider, or stale opaque sessions safely.

### `ssl/ssl_sess.c`

Review allocation, duplication, cache insertion/lookup, ticket-derived sessions, and full-length cleansing. Ensure provider/format metadata is duplicated correctly without serializing runtime pointers.

OpenSSL 3.0.9 `SSL_SESSION_free` explicitly cleanses `master_key` but not the session `early_secret`. Add full cleansing for an enlarged/opaque `early_secret`, and update duplication if either session secret becomes dynamic.

### Ticket protection paths and callbacks

Search ticket encrypt/decrypt construction and `SSL_CTX_set_tlsext_ticket_key_evp_cb` handling in the local 3.0.9 tree. The outer session-ticket AES/HMAC keys are distinct from the wrapped TLS 1.2 master secret or TLS 1.3 resumption PSK stored inside the ticket. A strict property query may fetch the custom AES/HMAC for both uses. Either support explicitly marked raw ticket-protection keys, provision wrapped ticket-protection keys through the EVP callback, or disable stateless tickets. Never let a cipher guess raw versus opaque by length.

### `ssl/ssl_lib.c`

Review:

- `SSL_SESSION_get_master_key` and `SSL_SESSION_set1_master_key` semantics;
- `ssl_log_secret`;
- `SSL_clear`, `SSL_free`, and reset/reuse;
- external PSK/session-secret callbacks;
- exporter entry points;
- context/property initialization.

Prefer a new explicit opaque import/export metadata API or reject misleading raw access. Do not silently return an opaque envelope as a plaintext TLS master secret.

### `ssl/ssl_txt.c`

Redact opaque master/PSK material from `SSL_SESSION_print` and `SSL_SESSION_print_keylog`. Metadata such as format/version may be printed, never the blob bytes.

### Public API and errors, if introduced

If callers require new APIs or error reasons, update as applicable:

- `include/openssl/ssl.h.in`;
- public documentation under `doc/man3` or `doc/man7`;
- `util/libssl.num`;
- generated error data according to the repository's normal workflow;
- build/export metadata.

Avoid a public API if private plumbing plus provider configuration is sufficient.

## 8. KTLS and logging gates

### `ssl/ktls.c` and its callers

The KTLS setup path passes raw record keys to the kernel. Skip or reject KTLS in `tls1_change_cipher_state` and `tls13_change_cipher_state` when the traffic key is opaque. Do not copy the first logical-key-length bytes of the envelope.

### Trace/keylog sites

Search the entire tree for:

```text
ssl_log_secret
keylog
master_key
early_secret
handshake_secret
traffic_secret
key_block
BIO_dump
TRACE
```

Suppress byte output for opaque values and print only safe metadata in diagnostics.

## 9. Provider implementation map

Use upstream default-provider files as interface references, not as proof that raw implementations accept opaque keys:

- `providers/implementations/kdfs/hkdf.c` for `TLS13-KDF` behavior;
- TLS PRF KDF implementation under `providers/implementations/kdfs`;
- AES cipher implementations under `providers/implementations/ciphers`;
- `providers/implementations/macs/hmac_prov.c`;
- EC/RSA key management, key exchange, and signature implementations;
- `providers/common/capabilities.c` and provider dispatch code for `TLS-GROUP` capability;
- provider algorithm tables/dispatch registration.

Add provider-side tests before libssl integration. Ensure operation queries, parameter descriptors, context duplication, reset, free, and error paths all handle the envelope safely.

## 10. Recommended implementation order

1. Freeze envelope format and custom parameter names.
2. Register canonical algorithms/aliases and strict property query.
3. Finish KEYMGMT, SIGNATURE, KEYEXCH, and TLS-GROUP support.
4. Finish provider KDF/HMAC/AES contract tests.
5. Add libssl secret abstraction and preflight.
6. Implement TLS 1.3 AES-GCM full handshake.
7. Add TLS 1.3 resumption, binder, 0-RTT, exporter, KeyUpdate, and cleanup.
8. Implement TLS 1.2 AES-GCM segmented PRF schedule.
9. Add TLS 1.2 resumption, Finished, exporter, EMS, renegotiation, and cleanup.
10. Add session serialization/restart/key rotation and observability gates.
11. Add CBC only if required and after constant-time validation.
12. Run the complete acceptance matrix.
