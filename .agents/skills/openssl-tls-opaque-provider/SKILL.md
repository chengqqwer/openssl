---
name: openssl-tls-opaque-provider
description: Guide implementation and review of OpenSSL 3.0.9 libssl/provider changes for TLS 1.2 and TLS 1.3 when provider-owned private keys and derived symmetric secrets are fixed-size opaque ciphertext blobs, especially 1024-byte ECDH, traffic-key, MAC-key, Finished-key, master-secret, or PSK blobs. Use for ECDHE-ECDSA/ECDHE-RSA offload, opaque TLS key schedules, provider/property coherence, session persistence, record-layer integration, or verification of those changes. Do not use as generic provider authoring guidance unrelated to TLS opaque-secret plumbing.
---

# OpenSSL TLS Opaque Provider

Use this skill to modify an OpenSSL 3.0.9 tree without confusing a provider's 1024-byte ciphertext representation with TLS protocol lengths. Treat the provider as the only component allowed to interpret an opaque blob. Preserve all TLS wire formats and standard algorithm parameters.

## Establish the exact scope

Before editing:

1. Verify the source is OpenSSL 3.0.9 or diff the named functions against that tag. Do not apply offsets or assumptions blindly to another release.
2. Inventory the provider's registered algorithm names, aliases, properties, dispatch functions, key loading path, and its exact input/output contract.
3. Write down which values are opaque and which remain raw. Do not infer format from a length of 1024.
4. Confirm whether ECDH shared secrets, TLS 1.2 master secrets, all TLS 1.3 schedule secrets, resumption PSKs, and Finished keys are opaque, or only record encryption/MAC keys are opaque.
5. Confirm the intended protocol boundary: TLS 1.2, TLS 1.3, DTLS 1.2, TLS 1.0/1.1, AEAD-only, CBC, external PSK, 0-RTT, tickets, exporters, KeyUpdate, mutual TLS, and KTLS.

If the local contract is unclear, preserve a raw compatibility path and make opaque mode explicit and fail-closed. Never guess that an arbitrary 1024-byte value is a wrapped key.

## Read the references in this order

Always read:

1. [architecture-and-contract.md](references/architecture-and-contract.md) for invariants, secret taxonomy, custom parameters, and helper design.
2. [source-modification-map.md](references/source-modification-map.md) for the complete OpenSSL 3.0.9 file/function map and implementation order.

Then read the task-specific references:

- TLS 1.3 key schedule, binders, records, resumption, exporters, or KeyUpdate: [tls13.md](references/tls13.md).
- TLS 1.2 PRF, master secret, key block, Finished, AEAD, CBC, or exporters: [tls12.md](references/tls12.md).
- EC/RSA private keys, ECDHE, signatures, property queries, algorithm registration, or TLS-GROUP capability: [provider-and-asymmetric.md](references/provider-and-asymmetric.md).
- sessions, tickets, ASN.1, logging, KTLS, secret cleanup, callback/API compatibility, or key rotation: [persistence-lifecycle-observability.md](references/persistence-lifecycle-observability.md).
- tests, interoperability, negative cases, sanitizers, or completion review: [testing-and-acceptance.md](references/testing-and-acceptance.md).

Read all references before claiming a complete implementation.

## Execute the implementation

Use this sequence:

1. Define a versioned, authenticated opaque-blob contract and namespaced `OSSL_PARAM` names. Separate storage length, logical cryptographic length, format, purpose, direction, epoch, and provider identity.
2. Implement and unit-test provider support first: `TLS13-KDF`, `TLS1-PRF`, AES modes, HMAC, EC/RSA KEYMGMT, ECDH KEYEXCH, RSA/ECDSA SIGNATURE, and TLS-GROUP capability as applicable.
3. Add one internal libssl abstraction for opaque secrets and derivation. Avoid scattered `1024` literals and ad hoc length branches.
4. Keep the existing raw OpenSSL path intact. Enter opaque mode only after capability discovery and provider-coherence checks.
5. Implement TLS 1.3 and TLS 1.2 protocol paths independently. Do not reuse TLS 1.2 contiguous-key-block assumptions for opaque outputs.
6. Update session persistence, cleanup, diagnostics, key logging, KTLS handling, and external callback/API behavior.
7. Add provider contract tests, libssl integration tests, stock-peer interoperability, failure-injection tests, and memory/side-channel validation.

Prefer a narrow first milestone: TLS 1.3 AES-GCM plus TLS 1.2 ECDHE-ECDSA/ECDHE-RSA AES-GCM, P-256/P-384, RSA-PSS/ECDSA authentication, full handshake, resumption, exporter, and KeyUpdate. Add CBC only after its constant-time provider-side MAC/padding path is proven.

## Enforce the non-negotiable invariants

- Never change `EVP_MAX_MD_SIZE`, `EVP_MAX_KEY_LENGTH`, or `SSL_MAX_MASTER_KEY_LENGTH` globally to 1024.
- Never advertise AES-128/AES-256 key length as 1024. Their logical key lengths remain 16/32 bytes.
- Never encode 1024 into the TLS 1.3 `HkdfLabel.length` when the logical output is a hash-length secret or a 16/32-byte traffic key.
- Never treat the 1024-byte private-key ciphertext length as RSA/EC bits, security bits, or signature size.
- Never export a provider private key into libssl merely to make provider selection work.
- Never allow default/custom provider mixing where a consumer could interpret an opaque blob as raw key bytes.
- Never hand an opaque blob to KTLS or print it through keylog, session text, trace, or raw-master-secret APIs as if it were plaintext.
- Keep transcript hashes, IVs, nonces, randoms, public key shares, signatures, record tags, Finished verify-data, and application exporter output at their protocol-defined raw lengths.
- Treat opaque ciphertext as secret material: authenticate it, domain-separate it, validate it before use, and cleanse its full storage length.
- Do not claim FIPS compliance for a modified OpenSSL/provider combination unless that exact module boundary and build have been independently validated.

## Review every change

For each edit, record:

- the secret's role and format before and after the call;
- storage length versus logical length;
- producing and consuming provider identities;
- whether the value is protocol-visible;
- cleanup and persistence behavior;
- raw-mode behavior;
- negative behavior for wrong provider, corrupt blob, wrong purpose, stale wrapping-key version, and wrong length.

Reject a patch that merely enlarges arrays, changes a constant to 1024, special-cases `len == 1024`, or copies the first 16/32 bytes into AES. Those approaches can compile and still generate an incorrect TLS key schedule or silently use ciphertext bytes as keys.

## Completion condition

Declare the work complete only when the acceptance checklist in [testing-and-acceptance.md](references/testing-and-acceptance.md) passes and an audit shows that no opaque secret crosses into a raw consumer. Report unsupported features explicitly and configure them to fail safely rather than falling back.
