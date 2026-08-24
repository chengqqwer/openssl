# Persistence, lifecycle, observability, and API behavior

## 1. Session storage model

In OpenSSL 3.0.9, `SSL_SESSION` uses a fixed master-key/PSK buffer and a length. TLS 1.3 resumption PSKs may be much larger than TLS 1.2's 48-byte master secret, but the existing capacity is still below a 1024-byte envelope.

Prefer replacing the internal raw pair with, or supplementing it by, a descriptor:

```c
typedef struct {
    unsigned char data[SSL_OPAQUE_SECRET_MAX_LEN];
    size_t storage_len;
    size_t logical_len;
    SSL_SECRET_FORMAT format;
    unsigned int format_version;
    unsigned int wrapping_key_id;
    SSL_SECRET_ROLE role;
} SSL_SESSION_SECRET;
```

Do not serialize runtime pointers. The stable envelope/format metadata must be sufficient to identify the consuming provider after reload.

There are two session-level secret locations to audit:

- `master_key`: TLS <=1.2 master secret or TLS 1.3 resumption/external PSK;
- `early_secret[EVP_MAX_MD_SIZE]`: temporary TLS 1.3 external-PSK early secret.

The second field also needs a descriptor/full 1024-byte capacity when external PSKs are supported. It normally need not be serialized as a resumable session field, but it must be copied correctly where required and cleansed on session free.

If retaining `master_key` and `master_key_length`:

- increase only that storage capacity to at least 1024;
- add logical length and format fields;
- audit every read/write of `master_key_length`;
- never assume `master_key_length == 48` means TLS 1.2 semantics;
- never use `master_key_length` as the logical KDF input length for opaque data.

`TLS13_MAX_RESUMPTION_PSK_LENGTH` and associated bounds must also accommodate the envelope or be bypassed by the descriptor with explicit checks. Keep raw PSK API limits separate from internal opaque storage limits.

## 2. Session ASN.1 encoding

Audit `ssl/ssl_asn1.c` i2d/d2i paths. The current encoded master-key OCTET STRING and decode bounds assume the existing fixed capacity.

Opaque encoding must carry:

- the entire 1024-byte envelope;
- raw versus opaque marker;
- stable format identifier/version;
- logical length;
- role (TLS 1.2 master or TLS 1.3 resumption PSK);
- wrapping-key identifier/version if it is not authenticated inside the envelope.

An existing serialized flags field can gain an `SSL_SESS_FLAG_OPAQUE_SECRET` bit. Add optional ASN.1 fields only if the envelope/flag cannot carry unambiguous metadata. Preserve backward decoding of old raw sessions and old encodings.

Decoder rules:

- validate OCTET STRING length before copy;
- reject unknown format or impossible logical length;
- reject opaque flag with a raw-sized/malformed envelope;
- reject raw flag with opaque-only metadata;
- never infer format solely from 1024 bytes;
- clear destination on decode failure;
- do not resolve or serialize a runtime provider pointer;
- defer provider availability/key-version validation until the appropriate libctx/provider is known, then fail safely.

Update session round-trip tests and malformed ASN.1 fuzz corpus.

## 3. Tickets, cache, restart, and key rotation

TLS tickets may encapsulate serialized sessions, so a 1024-byte session secret increases ticket plaintext/ciphertext length. Existing broad ticket limits are likely sufficient, but calculate and test the exact encoded maximum instead of changing global record limits.

Keep two key domains separate:

1. The provider wrapping key that protects the 1024-byte master-secret/resumption-PSK envelope stored in the serialized session.
2. The server ticket-protection AES/HMAC keys that encrypt/authenticate the entire serialized session ticket.

OpenSSL's default ticket path may initialize AES/HMAC with ordinary raw server ticket keys. If the SSL property query fetches an opaque-only AES/HMAC implementation, ticket issuance/decryption will fail or, worse, the provider may misinterpret raw bytes. Choose one explicit design:

- make the custom AES/HMAC support both explicitly selected raw and opaque formats, never length inference;
- use `SSL_CTX_set_tlsext_ticket_key_evp_cb` to initialize provider EVP contexts with separately provisioned wrapped ticket keys;
- or disable stateless tickets and use session IDs/cache where supported.

Audit both ticket encryption and decryption. A wrapped resumption PSK inside a correctly encrypted ticket does not solve outer ticket-key handling.

Define provider wrapping-key behavior:

- stable key identifier in each envelope;
- persistence across server restart if tickets must survive restart;
- active and grace-period decrypt keys during rotation;
- issuance only with current key;
- retirement policy for old tickets;
- rejection behavior for unknown/stale key IDs;
- no downgrade to a raw secret when unwrap is unavailable.

For session IDs and external session caches:

- duplicate all format/logical metadata;
- ensure cache callbacks know whether they receive an opaque session;
- preserve provider-independent stable metadata, not pointers;
- validate on cache retrieval before resumption;
- remove or mark unusable sessions after wrapping-key retirement according to policy.

Test same-process resumption, process restart, session-file round trip, external cache round trip, current-key rotation, grace key, expired key, wrong provider, corrupt envelope, and cross-host behavior.

Test outer ticket-key rotation separately from inner envelope wrapping-key rotation, including every current/old combination and authentication failure.

## 4. Public session APIs and callbacks

Audit:

- `SSL_SESSION_get_master_key`;
- `SSL_SESSION_set1_master_key`;
- session duplication APIs;
- session-to-text/keylog functions;
- external PSK callbacks;
- TLS 1.2 session-secret callbacks;
- ticket callbacks and custom cache callbacks.

The generic master-key getter historically means raw TLS secret bytes. Returning a ciphertext envelope under that contract is misleading and can make applications treat it as keying material.

Choose and document one safe policy:

1. reject generic raw get/set for opaque sessions and add explicit vendor APIs carrying format/logical metadata; or
2. expose an explicitly named opaque-blob API while raw get/set remain raw-only; or
3. return only safe metadata from generic inspection and make opaque import a separate provider-reference operation.

Do not silently unwrap. Do not let `set1_master_key` decide format by length. New public APIs require header, symbol map, docs, ABI tests, and error reasons.

External PSK callback APIs normally provide raw byte buffers. Add explicit opaque callback variants or disable them for opaque mode. An application-supplied 1024-byte raw PSK is not automatically a provider envelope.

## 5. Key logging

`ssl/ssl_lib.c::ssl_log_secret` and callers assume they receive raw TLS secrets. Existing TLS 1.3 calls often pass `hashlen`; with a 1024-byte envelope, that would log the first 32/48 bytes of ciphertext under a standard NSS keylog label. That output is invalid and leaks stable sensitive material.

When an opaque secret is active:

- do not invoke the configured keylog callback for that secret;
- do not emit a standard keylog line containing the envelope;
- return success from an internal suppressed-log path if logging is optional, so enabling a callback does not break production handshakes unexpectedly;
- optionally expose only safe metadata through a separately named diagnostic event;
- allow test-only unwrap/keylog only in explicit non-production builds and never by default.

Cover all labels:

- TLS 1.2 `CLIENT_RANDOM`;
- client/server handshake traffic;
- client/server application traffic generations;
- early traffic;
- exporter secret;
- resumption-related diagnostics.

Test that a configured callback receives no opaque bytes.

## 6. Text output and tracing

`ssl/ssl_txt.c` prints session master keys and has a keylog-formatted session printer. Redact opaque values:

```text
Master-Key: <opaque vendor-opaque-v1, 1024 bytes, logical 48>
```

Do not print the bytes. Avoid exposing wrapping-key IDs if operational policy treats them as sensitive.

Search `ssl/t1_enc.c`, `ssl/tls13_enc.c`, state-machine files, provider code, and test hooks for trace/BIO dumps of:

- master secret;
- key block;
- traffic key;
- MAC key;
- Finished key;
- PSK;
- private envelope;
- ECDH result.

In opaque mode, log only role, format version, logical/storage lengths, provider name, and success/failure where safe. Never log authentication tags, ciphertext, or provider-internal handles merely because they are not plaintext.

## 7. Secret cleanup

Opaque ciphertext remains sensitive. It may be replayable, correlatable, accepted by the provider, or useful for offline analysis. Cleanse it like plaintext key material.

Audit:

- normal handshake completion;
- fatal handshake abort;
- `SSL_clear` and connection reuse;
- `SSL_free`;
- `SSL_SESSION_free`;
- the session external-PSK `early_secret` (stock 3.0.9 explicitly cleanses `master_key`, not this field);
- session duplication failure;
- TLS 1.2 key-block cleanup;
- renegotiation;
- TLS 1.3 KeyUpdate replacement;
- early-data rejection;
- PSK binder temporaries;
- exporter temporaries;
- cipher/MAC/KDF/PKEY provider context free;
- error `goto` paths.

Use `OPENSSL_cleanse` or the project's secure-clear primitive on the entire allocated capacity/storage, not only logical length. Clear metadata and provider references after data. Free secure allocations through their matching allocator.

OpenSSL's general struct free or zeroing behavior should not be assumed to cleanse every newly enlarged connection field. Add one centralized `ssl_clear_tls_secrets` helper and invoke it from all lifecycle transitions.

## 8. KTLS

OpenSSL KTLS setup passes record keys and IV/salt material to the kernel. The kernel cannot interpret the provider's 1024-byte envelope.

When the active traffic key is opaque:

- ignore or reject the KTLS enable request according to documented policy;
- skip KTLS setup in both TLS 1.2 and TLS 1.3 change-cipher-state paths;
- never pass the first 16/32 bytes as a kernel key;
- prevent later KeyUpdate from attempting KTLS migration;
- expose a safe status explaining that userspace provider crypto remains active.

Test with `SSL_OP_ENABLE_KTLS` configured and verify no kernel TLS offload is enabled.

## 9. Provider and object lifetimes

An `OSSL_PROVIDER *` stored as runtime provenance must remain valid for the connection/object lifetime. Prefer deriving it from owning fetched EVP objects or holding an appropriate provider reference if the public API permits it. Never serialize a pointer.

Audit:

- SSL_CTX free before SSL free;
- provider unload attempts;
- library context destruction;
- session surviving the SSL connection;
- session loaded into another library context;
- multithreaded session cache;
- asynchronous provider jobs;
- fork/process restart behavior.

An opaque session from one library context must be revalidated against the receiving context's provider and format, not trusted because a provider name string matches.

## 10. Async, retry, and transactional state changes

Hardware providers may return retry/pause states or fail after partially processing an operation. Keep state changes transactional:

- derive/import into temporary objects;
- validate all outputs;
- initialize new cipher/MAC contexts;
- atomically switch the connection's active pointers/state;
- cleanse old state only after commit;
- on fatal error, cleanse both temporary and connection secrets during teardown.

Nonblocking handshake retries must not regenerate a new opaque envelope on each retry unless the state machine expects regeneration. Bind operation completion to the correct handshake/KeyUpdate generation.

Test ASYNC jobs, WANT_READ/WANT_WRITE boundaries, cancellation, provider timeout, and cleanup from callback/error paths if the provider supports asynchronous work.

## 11. Operational security

Document and enforce:

- provider module integrity/loading policy;
- strict property query;
- wrapping-key storage and rotation;
- whether envelopes are portable across processes/hosts;
- crash/core-dump policy;
- swap/page-lock policy if relevant;
- diagnostic redaction;
- disabled KTLS/keylog/raw-secret APIs;
- allowed protocols/suites/groups/signatures;
- provider failure behavior.

Modification of libssl/provider boundaries invalidates assumptions behind upstream module certifications. Do not describe the fork as FIPS validated unless the exact resulting cryptographic module and operational environment have been assessed.
