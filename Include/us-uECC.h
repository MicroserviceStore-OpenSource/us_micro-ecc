#ifndef US_UECC_H
#define US_UECC_H

#include "uService.h"

/*
 * Default Status
 */
typedef enum
{
    usStatus_Success = 0,
    /* Operation not defined or the access not granted */
    usStatus_InvalidOperation,
    /* Timeout occurred during the opereration */
    usStatus_Timeout,
    /* Microservice does not have any available session */
    usStatus_NoSessionSlotAvailable,
    /* Request to an invalid session */
    usStatus_InvalidSession,
    /* Invalid Parameter - Insufficient Input or Output Size  */
    usStatus_InvalidParam_UnsufficientSize,
    /* Invalid Parameter - Input or Output exceeds the allowed capacity  */
    usStatus_InvalidParam_SizeExceedAllowed,
    /* The developer can defines custom statuses */
    usStatus_CustomStart = 32
} usStatus;

/*
 * This Microservice provides Elliptic Curve Cryptography (ECC) operations
 * based on the micro-ecc library, limited to the secp256r1 curve.
 *
 * Supported functionality:
 *   - ECC key pair generation
 *   - ECDH shared secret computation
 *   - ECDSA signature generation
 *   - ECDSA signature verification
 *
 * Fixed sizes for secp256r1:
 *   - Private key : 32 bytes
 *   - Public key  : 64 bytes (uncompressed, point compression disabled)
 *   - Hash        : 32 bytes
 *   - Signature   : 64 bytes
 *   - Shared secret : 32 bytes
 *
 * All buffers passed to and from this Microservice are copied by value.
 * The maximum payload buffer of any request/response is limited to 244 bytes,
 * which all the above fixed sizes comfortably satisfy.
 *
 * IMPORTANT:
 *   The Microservice allows only ONE active session at a time. A caller must
 *   acquire the session using us_uECC_InitCtx() and release it using
 *   us_uECC_DeInitCtx(). While a session is held by a caller, other callers
 *   receive usStatus_NoSessionSlotAvailable.
 */

/* Fixed byte sizes for the secp256r1 curve */
#define US_UECC_PRIVATE_KEY_SIZE    32
#define US_UECC_PUBLIC_KEY_SIZE     64
#define US_UECC_HASH_SIZE           32
#define US_UECC_SIGNATURE_SIZE      64
#define US_UECC_SHARED_SECRET_SIZE  32

/*
 * Acquire the single session of the Microservice.
 * Returns usStatus_Success on success, or usStatus_NoSessionSlotAvailable
 * if the session is already held by another caller.
 */
usStatus us_uECC_InitCtx(void);

/*
 * Release the session of the Microservice.
 * Only the caller that acquired the session may release it.
 */
usStatus us_uECC_DeInitCtx(void);

/*
 * Generate an ECC key pair (secp256r1).
 * publicKey  : output buffer, US_UECC_PUBLIC_KEY_SIZE (64) bytes
 * privateKey : output buffer, US_UECC_PRIVATE_KEY_SIZE (32) bytes
 * Returns 1 on success, 0 on failure (matching micro-ecc semantics).
 */
int us_uECC_make_key(uint8_t* publicKey, uint8_t* privateKey);

/*
 * Compute an ECDH shared secret (secp256r1).
 * publicKey    : input, peer public key, US_UECC_PUBLIC_KEY_SIZE (64) bytes
 * privateKey   : input, own private key, US_UECC_PRIVATE_KEY_SIZE (32) bytes
 * secret       : output buffer, US_UECC_SHARED_SECRET_SIZE (32) bytes
 * Returns 1 on success, 0 on failure.
 */
int us_uECC_shared_secret(const uint8_t* publicKey, const uint8_t* privateKey, uint8_t* secret);

/*
 * Generate an ECDSA signature (secp256r1).
 * privateKey   : input, US_UECC_PRIVATE_KEY_SIZE (32) bytes
 * messageHash  : input, US_UECC_HASH_SIZE (32) bytes
 * signature    : output buffer, US_UECC_SIGNATURE_SIZE (64) bytes
 * Returns 1 on success, 0 on failure.
 */
int us_uECC_sign(const uint8_t* privateKey, const uint8_t* messageHash, uint8_t* signature);

/*
 * Verify an ECDSA signature (secp256r1).
 * publicKey    : input, US_UECC_PUBLIC_KEY_SIZE (64) bytes
 * messageHash  : input, US_UECC_HASH_SIZE (32) bytes
 * signature    : input, US_UECC_SIGNATURE_SIZE (64) bytes
 * Returns 1 if the signature is valid, 0 otherwise.
 */
int us_uECC_verify(const uint8_t* publicKey, const uint8_t* messageHash, const uint8_t* signature);

SysStatus us_uECC_Initialise(void);

#endif /* US_UECC_H */
