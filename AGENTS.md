# OpenSSL Repository Guide (3.5.x)

## Build System

OpenSSL uses a custom Perl-based build system (not autotools/cmake). The top-level `Configure` Perl script generates a platform-specific Makefile.

```bash
# Configure (required before building)
./Configuring   # WRONG – the script is ./Configure (capital C)
./Configure     # correct – auto-detects platform

# Typical developer configure
./Configure --strict-warnings enable-fips

# Full build cycle
./Configure && make -j$(nproc) && make test
```

The `config` wrapper script at the root auto-selects the platform target and delegates to `Configure`. On most Linux systems `./config` and `./Configure` behave the same.

**No top-level Makefile exists in the source tree.** Running `make` without first running `./Configure` will fail.

## Running Tests

```bash
make test                           # full suite (slow, ~10+ min)
make test TESTS='test_rsa test_dsa' # specific tests by name
make test TESTS='-test_fuzz*'       # exclude glob patterns
make list-tests                     # list all available test names
make test VF=1                      # verbose output on failures only
make test V=1                       # full verbose output
make test HARNESS_JOBS=4            # parallel test execution
```

Tests require an **unprivileged** user account. Running as root causes failures.

Random seeds can be reproduced:
```bash
make OPENSSL_TEST_RAND_SEED=42 test
```

## Key Make Targets

| Target | Purpose |
|---|---|
| `build_sw` | Default – builds all software |
| `build_docs` | Builds documentation |
| `update` | Regenerates bookkeeping files (error codes, OIDs, symbol exports) |
| `doc-nits` | Checks documentation formatting |
| `clean` | Removes all build artifacts |

## Architecture

Three main deliverables:
- **libcrypto** (`crypto/`) – general-purpose cryptographic library
- **libssl** (`ssl/`) – TLS/DTLS/QUIC protocol implementation; depends on libcrypto
- **openssl** (`apps/`) – CLI tool

**Providers** (`providers/`) are loadable algorithm containers: default, legacy, FIPS, base, null. The FIPS provider is a separate dynamically-loadable module.

Key directories:
- `include/openssl/` – public API headers (only these define public functions)
- `providers/implementations/` – algorithm implementations grouped by type (ciphers, digests, kdfs, etc.)
- `test/` – test suite (Perl-driven via `Test::Harness`)
- `doc/man[1357]/` – documentation in `.pod` format
- `util/` – build helpers, code generators, format checker
- `Configurations/` – platform templates for the build system
- `fuzz/` – fuzzing harnesses (corpora in a git submodule)

## Adding New Source Files

Edit `build.info` files in the relevant directory. The path in `SOURCE[...]` is relative to where the library is built:

```
# In crypto/evp/build.info → SOURCE[../../libcrypto]=newfile.c
# In ssl/build.info → SOURCE[../libssl]=newfile.c
```

See `HACKING.md` for details.

## Adding Public Functions

1. Add prototype in an `include/openssl/*.h` file
2. If the function is for libssl (not libcrypto), also add the header to `@sslheaders_tmpl` in `Configurations/unix-Makefile.tmpl`
3. Run `make update` to regenerate `util/libcrypto.num` and `util/libssl.num`

**Workflow:** `./Configure --strict-warnings ... && make update && make doc-nits`

## Code Style

- Style checker: `util/check-format.pl <files>`
- Per-commit style check: `util/check-format-commit.sh <rev-range>`
- The CI style-checks workflow (`style-checks.yml`) runs `check-format-commit.sh` on every PR
- Max line length is 100 characters (not 80)
- OpenSSL C coding style differs from common conventions; see the [coding style policy](https://openssl-library.org/policies/technical/coding-style/)

## Prerequisites

- **Perl 5.10+** with `Text::Template` module (bundled in `external/perl/`)
- ANSI C compiler (gcc or clang)
- `make`
- For documentation: `pod2html` or `pod2pdf`

## CI

The main CI workflow is `.github/workflows/ci.yml`. Key jobs:
- `check_update` – verifies `make update` produces no diff (generated files are up to date)
- `check_docs` – runs `make doc-nits` and `make md-nits`
- `basic_gcc` / `basic_clang` – full build + test with `--strict-warnings`
- `run-checker-ci.yml` – builds/tests with individual features disabled

## Common Mistakes

- Forgetting `./Configure` before `make`
- Editing generated files (in `crypto/objects/`, error files, `.num` files) directly instead of running `make update`
- Adding source files without updating the corresponding `build.info`
- Adding public functions without running `make update` to update symbol version scripts
- Running tests as root
- Committing to the `openssl/openssl` repo directly – the canonical repo is private; the GitHub mirror is read-only for non-committers
