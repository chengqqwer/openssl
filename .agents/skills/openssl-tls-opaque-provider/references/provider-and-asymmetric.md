# Provider, ECDHE, RSA, and ECDSA guide

## 1. Register the algorithms libssl actually fetches

Under a strict property query, the custom provider must expose every operation that will touch an opaque key or that libssl requires to negotiate the selected suites.

Minimum for the recommended AES-GCM scope:

| Operation | Required names/capability |
| --- | --- |
| Digest | SHA2-256/SHA256 and SHA2-384/SHA384; SHA2-512 if enabled signature schemes need it |
| Cipher | AES-128-GCM and AES-256-GCM |
| KDF | TLS13-KDF and TLS1-PRF |
| MAC | HMAC |
| Key management | EC and RSA, including expected aliases |
| Key exchange | ECDH |
| Signature | ECDSA and RSA |
| Capability | TLS-GROUP entries for each offered EC group |
| Encoder/decoder/store | whichever path loads certificates, public keys, and 1024-byte private references |

Add AES-CCM, AES-CBC, extra digests/groups, and composite algorithms only when fully implemented and tested.

Use canonical OpenSSL names and aliases in the provider algorithm tables. Do not work around missing aliases by editing TLS cipher-suite definitions. Give each implementation a property such as `provider=vendor` and use a strict application/libssl property query that selects it.

Run algorithm listing/fetch tests with the same library context and property query the TLS application uses. A provider appearing in `openssl list -providers` does not prove the TLS fetches succeed.

## 2. Keep private storage provider-internal

Represent a private key inside provider KEYMGMT keydata, for example:

```c
struct vendor_ec_key {
    unsigned char wrapped_private[1024];
    size_t wrapped_private_len;
    char group_name[...];
    unsigned char *encoded_public;
    size_t encoded_public_len;
    unsigned int has_private : 1;
    unsigned int has_public : 1;
    unsigned int format_version;
    unsigned int wrapping_key_id;
};
```

RSA additionally needs public modulus/exponent or a provider/hardware reference that can return them. Do not copy the 1024-byte private ciphertext into a legacy `EC_KEY`/`RSA` private scalar field.

The encrypted storage length is not:

- EC group bits;
- RSA modulus bits;
- security bits;
- RSA signature length;
- ECDSA DER signature maximum length;
- encoded public-key length.

Return logical values from KEYMGMT `get_params`:

- `OSSL_PKEY_PARAM_BITS`: EC group/RSA modulus bits;
- `OSSL_PKEY_PARAM_SECURITY_BITS`: algorithm security estimate;
- `OSSL_PKEY_PARAM_MAX_SIZE`: maximum signature/output size expected by EVP, not wrapped private storage;
- group name, public key, encoded public key, and RSA public parameters as appropriate.

This is why libssl normally needs no 1024-byte signature-buffer modification.

## 3. Implement complete KEYMGMT behavior

Implement and test the 3.0.9 KEYMGMT dispatches required by the actual application:

- new/free and secure cleanup;
- load/reference handling if a store/decoder passes a provider reference;
- import plus import type descriptions;
- export plus export type descriptions;
- get/set params and parameter descriptors;
- `has` for public/private/domain selections;
- `match` for domain/public/keypair comparisons;
- generate init, parameter setup, generate, and cleanup;
- duplicate if used by the EVP/provider path.

Selection rules matter:

- private selection imports/exports must never reveal raw private material;
- public/domain selection should be interoperable so X.509 and peer public keys can move to the custom provider;
- `has(private)` must reflect a valid wrapped private envelope;
- `match(public)` must compare the real public key, not the 1024-byte private ciphertext;
- domain matching must include the EC group;
- malformed or wrong-purpose private envelopes fail import/load.

If private export is requested, either export a provider reference/opaque format explicitly defined for that purpose or reject it. Never label wrapped bytes as a standard raw EC scalar or RSA private parameter.

## 4. Make certificate/private-key checks work

OpenSSL applications commonly call `SSL_CTX_use_certificate`, load a private key separately, then call `SSL_CTX_check_private_key`. The X.509 public key may initially be decoded by another provider.

Support public-only import/export and matching so OpenSSL can:

- compare the certificate public key with the custom private key's public component;
- construct peer public keys from TLS key shares;
- verify signatures;
- serialize SubjectPublicKeyInfo and certificate data.

Provide a custom decoder/store scheme when the 1024-byte private envelope has a proprietary file, URI, handle, or reference format. If the provider key comes from an `OSSL_STORE` loader, preserve provider ownership through a reference instead of exporting private data.

Test:

- PEM/DER certificate plus custom private reference;
- mismatched certificate/private key;
- public-only key;
- private-only malformed object;
- key duplication and context reuse;
- provider unload attempts while SSL contexts/keys exist.

## 5. ECDH KEYEXCH

The KEYEXCH implementation needs:

- new/free context;
- init with the local provider key;
- set peer with a validated public key on the same group;
- derive size query;
- actual derive;
- context parameters and duplication if used;
- peer/public-point validation;
- cofactor/padding/KDF behavior consistent with the EVP contract.

`ssl/s3_lib.c::ssl_derive` already follows the dynamic EVP pattern:

```text
EVP_PKEY_derive(ctx, NULL, &len)
allocate len
EVP_PKEY_derive(ctx, out, &len)
```

Therefore an opaque derive can report and return 1024 bytes. Do not change global ECDH maximum constants.

Patch `ssl_derive` or a nearby helper to set/query explicit custom KEYEXCH context parameters:

- requested output format: raw or opaque;
- expected format ID/blob size;
- logical shared-secret length/group;
- output role `ECDH`.

After derive, attach provider provenance from `EVP_PKEY_CTX_get0_provider()` and validate returned length. Do not infer opaque format only because `len == 1024`.

The provider must ensure:

- private operation never leaves the provider/hardware;
- invalid/infinity/off-curve peer points fail;
- group mismatch fails;
- envelope is authenticated and role-bound;
- size-query and actual derive lengths agree;
- derive failure does not leave partial plaintext/envelope output.

For a staged implementation, raw ECDH output can feed the opaque KDF, but it must be immediately cleansed and this is not full shared-secret offload.

## 6. TLS-GROUP capability

Under provider-aware group loading, supplying EC KEYMGMT alone is insufficient. The provider must answer `OSSL_PROVIDER_get_capabilities(..., "TLS-GROUP", ...)` for each group it offers.

Use `providers/common/capabilities.c` and the default/fips provider dispatch as the OpenSSL 3.0.9 shape reference. Each callback record needs the appropriate capability parameters, including:

- external TLS group name;
- internal provider group name;
- algorithm name used to fetch KEYMGMT;
- IANA group ID;
- security bits;
- minimum/maximum TLS and DTLS versions.

For typical initial support:

| Group | TLS ID | Internal name | Security target |
| --- | ---: | --- | ---: |
| secp256r1 | 23 | prime256v1 | 128 |
| secp384r1 | 24 | secp384r1 | 192 |
| secp521r1 | 25 | secp521r1 | 256 |

Only advertise groups the provider can generate, import, encode, validate, and derive. `ssl/t1_lib.c::ssl_load_groups` checks that capability and fetched KEYMGMT providers are compatible. A group advertised by one provider with KEYMGMT fetched from another can disappear from negotiation or cause failure.

Test supported-groups enumeration, client/server group preference, HelloRetryRequest, wrong-curve shares, and an empty intersection.

## 7. ECDSA SIGNATURE

Implement both one-shot/raw signature and digest-sign flows required by EVP/libssl:

- context new/free/duplicate;
- sign/verify init;
- digest-sign/digest-verify init, update, final, and one-shot where dispatched;
- digest selection and property parameters;
- signature size query;
- provider-owned private operation;
- public verification;
- gettable/settable context parameters.

Wire output must be standard DER-encoded `ECDSA-Sig-Value`, with maximum/output size reported from the curve, not 1024. Validate digest/group combinations required by TLS signature schemes, including:

- `ecdsa_secp256r1_sha256`;
- `ecdsa_secp384r1_sha384`;
- `ecdsa_secp521r1_sha512` if offered.

Do not advertise schemes the provider cannot complete. Preserve low-level randomness/nonce requirements and hardware error handling. If deterministic ECDSA is used, document and validate the exact policy.

## 8. RSA SIGNATURE

For ECDHE-RSA, RSA authenticates handshake data. Support the signature schemes allowed by the configured protocol:

- TLS 1.2 RSA PKCS#1 v1.5 schemes when enabled;
- TLS 1.2 RSA-PSS schemes when negotiated;
- TLS 1.3 RSA-PSS only for CertificateVerify; TLS 1.3 does not use `rsa_pkcs1_*` CertificateVerify schemes.

Implement/validate:

- digest name/properties;
- padding mode;
- RSA-PSS salt length;
- MGF1 digest;
- RSA versus RSA-PSS restricted key semantics;
- size query equal to modulus length in bytes;
- signature output raw modulus-sized bytes;
- verification with public parameters;
- digest-sign context duplication/reset.

Offer `rsa_pss_rsae_sha256/384/512` and/or `rsa_pss_pss_sha256/384/512` only when the loaded key type and provider parameters support them. Test policy boundaries for too-small modulus, incompatible PSS restrictions, and salt length.

## 9. Provider pairing for EVP_PKEY operations

EVP operations require an operation implementation that can use the KEYMGMT keydata. If OpenSSL fetches SIGNATURE or KEYEXCH from a different provider, it may attempt public/private export/import. Private export must fail, so provider mixing becomes an operation failure.

Prevent this by:

- registering KEYMGMT, SIGNATURE, and KEYEXCH in the same provider with coherent properties;
- using strict property queries;
- checking `EVP_PKEY_CTX_get0_provider()` after operation initialization;
- failing preflight if a private operation would cross providers;
- supporting public-only cross-provider conversion where needed for X.509/peer keys.

Do not “fix” a fetch failure by enabling private-key export.

## 10. AES and HMAC provider details

AES cipher `get_params` must keep standard logical key length. Add the custom wrapped-key parameters to the cipher's gettable/settable context parameter descriptors and parse them during encrypt/decrypt initialization.

On import:

- require exactly the advertised blob size for opaque format;
- authenticate header/tag before using internal plaintext/key handle;
- validate AES algorithm, 16/32 logical length, purpose, direction, and generation;
- do not cache plaintext longer than the hardware/provider design requires;
- retain enough imported state for IV-only reinit;
- securely clear provider contexts.

HMAC must:

- accept a wrapped HMAC/Finished/binder key through the agreed import/init path;
- distinguish role and digest;
- keep MAC output at digest-defined length;
- support context duplication because libssl copies digest/MAC state;
- support `OSSL_MAC_PARAM_TLS_DATA_SIZE` if TLS 1.2 CBC is enabled;
- implement CBC record behavior inside the trusted boundary if raw key access is unavailable.

## 11. Digest/provider requirements

Transcript digests remain raw, but strict properties may require the custom provider's SHA implementations. They need:

- init/update/final;
- size/block-size/security properties;
- context duplicate/copy;
- reset/free;
- canonical aliases.

Transcript state is copied for CertificateVerify, Finished, binders, HelloRetryRequest, and post-handshake operations. A digest implementation that cannot duplicate context will break TLS even if one-shot hashing works.

## 12. Preflight and failure policy

Before accepting an opaque-mode handshake, verify the complete negotiated dependency set:

```text
TLS version
  -> suite AEAD + digest
  -> TLS13-KDF or TLS1-PRF
  -> HMAC where Finished/binder/record MAC needs it
  -> selected TLS group + EC KEYMGMT + ECDH KEYEXCH
  -> certificate key KEYMGMT + RSA/ECDSA SIGNATURE
  -> matching provider/format domain
```

Fail closed for:

- missing implementation or alias;
- wrong provider;
- unsupported group/signature scheme;
- opaque capability mismatch;
- unexpected blob/logical length;
- corrupt envelope;
- private export request;
- default-provider fallback.

Use distinct internal reason codes, while mapping failures to appropriate generic TLS alerts so the peer cannot use detailed provider errors as an oracle.
