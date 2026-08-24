# Testing and acceptance

## 1. Test in layers

Use five layers:

1. Provider contract/unit tests.
2. EVP fetch and operation tests.
3. libssl in-process handshake tests.
4. Stock/custom peer interoperability.
5. Memory, fuzz, lifecycle, timing, and operational tests.

Do not use a custom-client/custom-server handshake as the sole oracle. The same bug on both sides can interoperate.

## 2. Provider contract tests

For every opaque operation, test:

- size query returns exactly 1024 when opaque output is requested;
- actual derive writes exactly 1024 and does not touch canary bytes;
- raw output writes exactly the requested logical size;
- storage and logical lengths are independently validated;
- capability reports blob size, format ID, and purposes accurately;
- missing custom parameters select raw mode only when explicitly allowed;
- malformed parameter type/value is rejected;
- context reset/duplicate/free works;
- partial-output buffers are cleared on failure;
- provider errors do not leak raw keys.

Envelope negative tests:

- one-bit corruption in header, ciphertext, and authentication tag;
- wrong magic/version/provider format;
- wrong wrapping-key ID and expired key;
- wrong algorithm or logical length;
- wrong purpose;
- client/server swap;
- read/write swap;
- handshake/application swap;
- KeyUpdate generation replay;
- TLS 1.2/TLS 1.3 cross-use;
- truncated and oversized blobs;
- all-zero/random 1024-byte inputs.

## 3. Cryptographic oracle tests

Use an explicit test-only unwrap/consume facility compiled out of production. Compare the internal logical results against unmodified OpenSSL 3.0.9 or published vectors.

TLS 1.3 comparisons must include:

- early, handshake, and master secrets;
- derived secrets;
- client/server handshake traffic secrets;
- client/server application traffic secrets;
- Finished and binder keys;
- AES traffic keys and raw IVs;
- exporter and resumption secrets;
- KeyUpdate generations;
- SHA-256 and SHA-384 suites.

Assert that the custom `TLS13-KDF` encodes the logical result length in HkdfLabel, never 1024.

TLS 1.2 comparisons must include:

- master secret with and without EMS;
- full raw reference key block;
- each segment derived by stream offset;
- GCM write keys and IVs;
- CBC MAC keys if supported;
- client/server Finished;
- exporter outputs.

Concatenate the test-only unwrapped TLS 1.2 segments and verify they equal the corresponding ranges of the stock contiguous PRF stream.

Useful upstream data locations include:

- `test/recipes/30-test_evp_data/evpkdf_tls13_kdf.txt`;
- `test/recipes/30-test_evp_data/evpkdf_tls12_prf.txt`;
- EC DH/ECDSA/RSA EVP test data in the same recipe tree.

## 4. Fetch and provider-coherence tests

With the application's real configuration/library context, run equivalents of:

```sh
openssl list -providers -verbose
openssl list -digest-algorithms -propquery 'provider=vendor'
openssl list -cipher-algorithms -propquery 'provider=vendor'
openssl list -kdf-algorithms -propquery 'provider=vendor'
openssl list -mac-algorithms -propquery 'provider=vendor'
openssl list -key-managers -propquery 'provider=vendor'
openssl list -key-exchange-algorithms -propquery 'provider=vendor'
openssl list -signature-algorithms -propquery 'provider=vendor'
openssl ciphers -v
```

Adapt provider/property names and CLI options to the fork. Also test actual EVP fetches in code and inspect each `get0_provider` result.

Failure-injection cases:

- missing `TLS13-KDF`;
- only `HKDF` registered;
- missing `TLS1-PRF`;
- missing HMAC;
- missing AES-128 or AES-256;
- missing EC/RSA KEYMGMT;
- missing ECDH KEYEXCH;
- missing ECDSA/RSA SIGNATURE;
- missing TLS-GROUP capability;
- custom KDF plus default AES/HMAC;
- custom KEYMGMT plus default SIGNATURE/KEYEXCH;
- ambiguous/optional property query;
- provider unload or wrong library context.

Every opaque producer/raw consumer mismatch must fail before ciphertext is used as key data.

## 5. TLS 1.2 handshake matrix

At minimum run client and server roles for:

| Authentication | Suite | Group |
| --- | --- | --- |
| ECDSA | ECDHE-ECDSA-AES128-GCM-SHA256 | P-256 |
| ECDSA | ECDHE-ECDSA-AES256-GCM-SHA384 | P-384 |
| RSA | ECDHE-RSA-AES128-GCM-SHA256 | P-256 |
| RSA | ECDHE-RSA-AES256-GCM-SHA384 | P-384 |

For each applicable combination test:

- full handshake;
- client and server application data;
- close_notify;
- session-ID resumption;
- ticket resumption;
- EMS negotiated and required;
- exporter with/without context;
- mutual TLS;
- server and client group preference;
- fragmented handshake messages;
- nonblocking I/O;
- renegotiation if enabled;
- incorrect certificate/private key;
- unsupported signature scheme/group;
- corrupt record/tag;
- session restart/rotation.

Run both with opaque capability enabled and raw provider/default compatibility mode.

If CBC is supported, add:

- every padding length;
- zero/full/invalid padding;
- bad MAC, bad padding, and both bad;
- MtE and EtM;
- empty and one-byte records;
- timing distributions for failure classes;
- composite-cipher exclusion or supported behavior.

If TLS 1.0/1.1 and DTLS are not supported in opaque mode, assert negotiation fails safely. If DTLS 1.2 is supported, add retransmission, epoch, replay-window, reorder, loss, and MTU fragmentation tests.

## 6. TLS 1.3 handshake matrix

Run:

| Suite | Authentication | Group |
| --- | --- | --- |
| TLS_AES_128_GCM_SHA256 | ECDSA P-256 | P-256 |
| TLS_AES_128_GCM_SHA256 | RSA-PSS | P-256 |
| TLS_AES_256_GCM_SHA384 | ECDSA P-384 | P-384 |
| TLS_AES_256_GCM_SHA384 | RSA-PSS | P-384 |

Add supported cross-combinations and CCM only when implemented.

For each applicable combination test:

- full handshake;
- client/server records;
- close_notify;
- HelloRetryRequest;
- ticket resumption;
- PSK-DHE and PSK-only only if policy permits;
- external PSK;
- multiple identities and non-first selection;
- binder recomputation after HRR;
- 0-RTT accepted, rejected, replay-policy behavior;
- mutual TLS;
- post-handshake authentication if enabled;
- exporter and early exporter;
- client-initiated and server-initiated KeyUpdate;
- repeated KeyUpdate both directions;
- KeyUpdate after resumption;
- fragmented/nonblocking handshake;
- corrupt Finished, binder, signature, share, tag, and ticket;
- session restart and wrapping-key rotation.

Assert traffic-secret generation and roles at every state transition.

## 7. Stock peer interoperability

For every supported version/suite/authentication combination run:

- custom client to unmodified OpenSSL 3.0.9 server;
- unmodified OpenSSL 3.0.9 client to custom server;
- custom client to custom server;
- where practical, another TLS implementation as peer.

The peer does not need the custom provider because opaque representation is local; wire records, shares, signatures, Finished, binders, tickets, and exporters must remain standard.

Compare:

- negotiated version/suite/group/signature scheme;
- exporter output on both endpoints;
- resumption acceptance;
- early-data status;
- KeyUpdate continuity;
- record plaintext and alert behavior.

Use `s_client`/`s_server` for manual smoke tests, but automate the assertions in the test harness.

## 8. Record boundary and tamper tests

For each record cipher/direction test plaintext lengths:

- 0, 1;
- 15, 16, 17;
- around tag/explicit-IV boundaries;
- 255/256;
- 1023/1024/1025;
- maximum legal record and configured fragment sizes;
- multiple coalesced and fragmented records.

Test:

- in-place encryption/decryption;
- AAD/header mutation;
- sequence-number progression and exhaustion handling;
- tag mutation/truncation;
- ciphertext mutation;
- wrong IV/direction/generation envelope;
- decrypt final failure without unauthenticated plaintext use;
- cipher context reinit and reuse.

## 9. Lifecycle and persistence tests

Exercise:

- `SSL_clear` followed by a different handshake;
- SSL/SSL_CTX/session free in every partial handshake state;
- session duplicate;
- external-PSK session early-secret copy and full cleansing;
- session ASN.1 encode/decode;
- session file and external cache round trip;
- ticket size limits;
- raw versus opaque outer ticket-protection AES/HMAC initialization;
- independent outer ticket-key and inner envelope-key rotation;
- provider unload attempt;
- library-context mismatch;
- process restart;
- current/grace/expired wrapping keys;
- multithreaded simultaneous sessions;
- ASYNC pause/resume/cancel if supported;
- TLS 1.2 renegotiation;
- TLS 1.3 repeated KeyUpdate;
- early-data rejection cleanup.

Instrument cleanup tests so all 1024 bytes are zeroed, not only logical length. Verify no use-after-free of provider identity or keydata.

## 10. Observability and policy tests

Configure:

- NSS keylog callback;
- SSL/session text printing;
- tracing/debug BIOs;
- raw master-key getter/setter;
- external PSK/session callbacks;
- `SSL_OP_ENABLE_KTLS`.

Verify:

- no envelope bytes are logged or printed;
- generic raw APIs reject or clearly distinguish opaque sessions;
- KTLS remains disabled;
- unsupported callbacks/modes fail explicitly;
- errors contain useful local reason codes but peer alerts do not expose a key oracle;
- strict property configuration never falls back.

Search generated logs/artifacts for known envelope test patterns.

## 11. Memory, fuzz, and timing tools

Run the project's normal test suite plus:

- AddressSanitizer;
- UndefinedBehaviorSanitizer;
- MemorySanitizer where feasible;
- Valgrind or equivalent;
- leak checking;
- fuzzing of envelope headers, ASN.1 sessions, tickets, key shares, signatures, binders, and records;
- provider failure injection at every allocation/derive/import/init/final call;
- CBC timing tests if CBC is enabled.

Useful OpenSSL harness locations:

- `test/sslapitest.c`;
- `test/ssl_test.c`;
- `test/helpers/handshake.c`;
- `test/ssl-tests/`;
- SSL-related recipes under `test/recipes`;
- EVP data tests under `test/recipes/30-test_evp_data`.

Keep provider-only tests near the provider implementation and add libssl integration scenarios to the established SSL test harness.

## 12. Code-review search checklist

Search the modified tree for every occurrence of:

```text
EVP_MAX_MD_SIZE
EVP_MAX_KEY_LENGTH
SSL_MAX_MASTER_KEY_LENGTH
TLS13_MAX_RESUMPTION_PSK_LENGTH
master_key_length
early_secret
handshake_secret
master_secret
traffic_secret
finished_secret
key_block
ssl_derive
EVP_KDF_derive
EVP_CipherInit
EVP_PKEY_new_raw_private_key
ssl_log_secret
SSL_SESSION_print
OPENSSL_cleanse
ktls
```

For each hit involving secret material, record format, storage length, logical length, consumer, and cleanup. Review all copies and all failure exits.

## 13. Acceptance checklist

All applicable items must be true:

- [ ] OpenSSL 3.0.9 source baseline confirmed.
- [ ] Opaque format is explicit, authenticated, versioned, and domain-separated.
- [ ] No format inference uses only `len == 1024`.
- [ ] Storage and logical lengths remain distinct end-to-end.
- [ ] TLS13-KDF HkdfLabel uses logical length.
- [ ] TLS1-PRF segment offsets reproduce the stock contiguous key block.
- [ ] AES reports 16/32-byte logical keys and imports envelopes separately.
- [ ] EC/RSA report logical key/signature properties, not private storage size.
- [ ] KDF/cipher/MAC/KEYMGMT/KEYEXCH/SIGNATURE providers are coherent.
- [ ] Strict property query cannot silently fall back.
- [ ] TLS-GROUP capability works for every offered group.
- [ ] TLS 1.2 Finished/exporter and TLS 1.3 verify-data/binder/exporter outputs remain raw.
- [ ] Full handshake and application records interoperate with stock peers.
- [ ] Resumption, HRR, 0-RTT, KeyUpdate, EMS, exporters, and mTLS pass where supported.
- [ ] Sessions survive approved restart/rotation scenarios and reject stale/foreign blobs.
- [ ] Outer ticket-protection keys and inner wrapped session secrets use explicit, independent contracts.
- [ ] KTLS is disabled for opaque traffic keys.
- [ ] Keylog, session print, trace, and raw APIs do not disclose/mislabel envelopes.
- [ ] Every lifecycle/error path cleanses full envelope storage.
- [ ] Both session `master_key` and external-PSK `early_secret` are audited and cleansed.
- [ ] Unsupported CBC/DTLS/legacy TLS/PSK/callback modes fail safely.
- [ ] Sanitizer, fuzz, failure-injection, and timing requirements pass.
- [ ] No unmodified raw consumer receives an opaque envelope.

If any box is intentionally out of scope, document the exclusion and add a negative test proving it cannot be negotiated or invoked.
