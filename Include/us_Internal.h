#ifndef __US_INTERNAL_H
#define __US_INTERNAL_H

#include "uService.h"

#include "us-uECC.h"

#include "micro-ecc/uECC.h"

/*
 * Operations supported by this Microservice.
 */
typedef enum
{
    usOp_InitCtx,
    usOp_DeInitCtx,
    usOp_make_key,
    usOp_shared_secret,
    usOp_sign,
    usOp_verify
} usOperations;

/*
 * Request Package
 */
typedef struct
{
    uServicePackageHeader header;

    union
    {
        struct
        {
            uint8_t publicKey[US_UECC_PUBLIC_KEY_SIZE];
            uint8_t privateKey[US_UECC_PRIVATE_KEY_SIZE];
        } shared_secret;

        struct
        {
            uint8_t privateKey[US_UECC_PRIVATE_KEY_SIZE];
            uint8_t messageHash[US_UECC_HASH_SIZE];
        } sign;

        struct
        {
            uint8_t publicKey[US_UECC_PUBLIC_KEY_SIZE];
            uint8_t messageHash[US_UECC_HASH_SIZE];
            uint8_t signature[US_UECC_SIGNATURE_SIZE];
        } verify;
    } payload;
} usRequestPackage;

/*
 * Response Package
 */
typedef struct
{
    uServicePackageHeader header;

    union
    {
        struct
        {
            int result;
            uint8_t publicKey[US_UECC_PUBLIC_KEY_SIZE];
            uint8_t privateKey[US_UECC_PRIVATE_KEY_SIZE];
        } make_key;

        struct
        {
            int result;
            uint8_t secret[US_UECC_SHARED_SECRET_SIZE];
        } shared_secret;

        struct
        {
            int result;
            uint8_t signature[US_UECC_SIGNATURE_SIZE];
        } sign;

        struct
        {
            int result;
        } verify;
    } payload;
} usResponsePackage;

#endif /* __US_INTERNAL_H */
