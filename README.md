# uECC Microservice

An embedded Microservice that provides Elliptic Curve Cryptography (ECC)
operations based on the **micro-ecc** open-source library. This Microservice
is restricted to the **secp256r1** curve and exposes key generation, ECDH
shared-secret computation, ECDSA signing, and ECDSA verification.

## Overview

This Microservice wraps the excellent **micro-ecc** library.

> ### Credits
> - **Library:** micro-ecc
> - **Author / Owner:** Ken MacKay (`kmackay`)
> - **Repository:** https://github.com/kmackay/micro-ecc
> - **Pinned commit:** `541b3a7`
> - **License:** BSD 2-Clause License
>
> All credit for the cryptographic implementation goes to the original author,
> **Ken MacKay**. This Microservice merely adapts the library into the embedded
> Microservice model. Please refer to the upstream repository for the full
> license text and terms.

## Prerequisites
 1. **REQUIRED RESOURCES**: The target shall implement/provide Random Generator in `eMR (embedded Microservice Runtime)` and shall give access for the `RNG` Universal Resource in the Microservice Store Product Dashboard.
      > * The target is responsible to provide a Trusted RNG.

## Build & Run

### Steps
1. Clone and Initialise the Repo using 
    > make init_repo

    It will clone the open-source library (see the version in the `Libs/libraries.txt`)

2. Apply `Libs/0001-Removing-static-const-structs-holding-function-point.patch`

    (micro-ecc has "static const structs holding function pointers" that is not supported yet; this patch makes the library PIE-friendly)


3. Copy the required `CPU Core SDK` from Microservice Store's Developer Dashboards to `Environment/CPU/`.

4. Generate the Microservice Store Package to submit
    > make package CONFIG=<CONFIG_NAME>
  
      (Find configs under `Configurations` directory)

## Running Test Simulator
You dont need and embedded target to run the tests. There is a simulator config where you can run the Microservice and a Test Application in the development environment (Linux).

Then run the simulator
 > make simulator CONFIG=sim

You should see the test results

```
$ make simulator CONFIG=sim

Running simulator (timeout 1s)...

========================================

    0 > uECC Microservice. Version : 1.0
    1 > Container : Microservice Test User App
    1 > Test InitCtx : expected=0 actual=0 : SUCCESS
    1 > Test make_key A : expected=1 actual=1 : SUCCESS
    1 > Test make_key B : expected=1 actual=1 : SUCCESS
    1 > Test shared_secret A : expected=1 actual=1 : SUCCESS
    1 > Test shared_secret B : expected=1 actual=1 : SUCCESS
    1 > Test shared_secret match : SUCCESS
    1 > Test sign : expected=1 actual=1 : SUCCESS
    1 > Test verify valid : expected=1 actual=1 : SUCCESS
    1 > Test verify tampered : expected=0 actual=0 : SUCCESS
    1 > Test DeInitCtx : expected=0 actual=0 : SUCCESS
    1 > usTest : SUCCESS

========================================
Simulator run complete.

```

### Configuration (compiler flags)
The following micro-ecc compile-time options are configured through
`uSERVICE_CFLAGS`:

| Flag | Value | Purpose |
|------|-------|---------|
| `uECC_SUPPORTS_secp160r1` | 0 | Disable unused curve |
| `uECC_SUPPORTS_secp192r1` | 0 | Disable unused curve |
| `uECC_SUPPORTS_secp224r1` | 0 | Disable unused curve |
| `uECC_SUPPORTS_secp256r1` | 1 | Enable secp256r1 (the only curve used) |
| `uECC_SUPPORTS_secp256k1` | 0 | Disable unused curve |
| `uECC_SUPPORT_COMPRESSED_POINT` | 0 | Disable point compression |
| `uECC_OPTIMIZATION_LEVEL` | 2 | Balanced optimisation |

The Microservice itself is compiled with `-Os` for the wrapper code while the
balanced optimisation level applies to the micro-ecc internals.

## Implementation Details

- **Curve:** Only `secp256r1` is enabled and used. All buffer sizes are fixed:
  - Private key: 32 bytes
  - Public key: 64 bytes (uncompressed)
  - Hash: 32 bytes
  - Signature: 64 bytes
  - Shared secret: 32 bytes
- **Point compression** is disabled; public keys are always the full 64-byte
  uncompressed representation.
- **Single session model:** Only one caller can use the Microservice at a time.
  A caller must call `us_uECC_InitCtx()` to acquire the session and
  `us_uECC_DeInitCtx()` to release it. Ownership is enforced by tracking the
  IPC `senderID`. Other callers receive `usStatus_NoSessionSlotAvailable`
  while the session is held, and non-owners attempting any operation receive
  `usStatus_InvalidSession`.
- **No references between Microservices:** All input/output buffers are copied
  by value into/out of the request/response payloads. Both packages remain
  well within the 244-byte payload limit.
- **Stack clearing:** After each operation the request and response local
  buffers on the stack are cleared (`memset` to zero) before returning to the
  caller, to reduce the exposure of sensitive key material.

## Limitations

- Only the **secp256r1** curve is enabled.
- Only **one active session** is supported at any time.
- The maximum request/response payload is **244 bytes** (all operations fit
  within this limit).
- The `us_uECC_verify` API returns `1` for a valid signature and `0`
  otherwise, matching the upstream micro-ecc semantics.
- micro-ecc needs modification due to PIE(Position-Independent Code)-Limitation. See `Libs\0001-Removing-static-const-structs-holding-function-point.patch` patch that removes "static const structs holding function pointers".
