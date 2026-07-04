/*
 * @file
 *
 * @brief Microservice API static library source file. This source file/library
 *        runs in the caller execution.
 *
 ******************************************************************************/

/********************************* INCLUDES ***********************************/

#include "us-uECC.h"

#include "us_Internal.h"

#include "uService.h"

#include <stddef.h>
#include <stdint.h>

/***************************** MACRO DEFINITIONS ******************************/

/***************************** TYPE DEFINITIONS *******************************/
typedef struct
{
    struct
    {
        uint32_t initialised        : 1;
    } flags;

    /*
    * The "Execution Index" is a system wide enumaration by the Microservice Runtime
    * to interact with the Microservice.
    */
    uint32_t execIndex;
} uS_UserLibSettings;

/**************************** FUNCTION PROTOTYPES *****************************/

/******************************** VARIABLES ***********************************/
PRIVATE uS_UserLibSettings userLibSettings;

PRIVATE const char usUID[SYS_EXEC_NAME_MAX_LENGTH] = "UECC";

/***************************** PRIVATE FUNCTIONS *******************************/
PRIVATE void* us_memcpy(void* dst, const void* src, size_t len)
{
    uint8_t* d = (uint8_t*)dst;
    const uint8_t* s = (const uint8_t*)src;

    if ((d == s) || (len == 0U))
    {
        return dst;
    }

    /* Copy by machine word when source and destination have compatible alignment. */
    if ((((uintptr_t)d ^ (uintptr_t)s) & (sizeof(size_t) - 1U)) == 0U)
    {
        while ((((uintptr_t)d & (sizeof(size_t) - 1U)) != 0U) && (len > 0U))
        {
            *d++ = *s++;
            --len;
        }

        while (len >= sizeof(size_t))
        {
            *(size_t*)d = *(const size_t*)s;
            d += sizeof(size_t);
            s += sizeof(size_t);
            len -= sizeof(size_t);
        }
    }

    while (len > 0U)
    {
        *d++ = *s++;
        --len;
    }

    return dst;
}

/***************************** PUBLIC FUNCTIONS *******************************/
#define INITIALISE_FUNCTIONEXPAND(a, b, c) a##b##c
#define INITIALISE_FUNCTION(name) INITIALISE_FUNCTIONEXPAND(us_, name, _Initialise)
SysStatus INITIALISE_FUNCTION(USERVICE_NAME_NONSTR)(void)
{
    /* Get the Microservice Index to interact with the Microservice */
    return uService_Initialise(usUID, &userLibSettings.execIndex);
}

usStatus us_uECC_InitCtx(void)
{
    const uint32_t timeoutInMs = 2000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_InitCtx;
        request.header.length = sizeof(usRequestPackage);
    }

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success)
    {
        return (usStatus)response.header.status;
    }

    return usStatus_Timeout;
}

usStatus us_uECC_DeInitCtx(void)
{
    const uint32_t timeoutInMs = 2000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_DeInitCtx;
        request.header.length = sizeof(usRequestPackage);
    }

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success)
    {
        return (usStatus)response.header.status;
    }

    return usStatus_Timeout;
}

int us_uECC_make_key(uint8_t* publicKey, uint8_t* privateKey)
{
    const uint32_t timeoutInMs = 10000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_make_key;
        request.header.length = sizeof(usRequestPackage);
    }

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(publicKey, response.payload.make_key.publicKey, US_UECC_PUBLIC_KEY_SIZE);
        us_memcpy(privateKey, response.payload.make_key.privateKey, US_UECC_PRIVATE_KEY_SIZE);
        return response.payload.make_key.result;
    }

    return 0;
}

int us_uECC_shared_secret(const uint8_t* publicKey, const uint8_t* privateKey, uint8_t* secret)
{
    const uint32_t timeoutInMs = 10000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_shared_secret;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.shared_secret.publicKey, publicKey, US_UECC_PUBLIC_KEY_SIZE);
        us_memcpy(request.payload.shared_secret.privateKey, privateKey, US_UECC_PRIVATE_KEY_SIZE);
    }

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(secret, response.payload.shared_secret.secret, US_UECC_SHARED_SECRET_SIZE);
        return response.payload.shared_secret.result;
    }

    return 0;
}

int us_uECC_sign(const uint8_t* privateKey, const uint8_t* messageHash, uint8_t* signature)
{
    const uint32_t timeoutInMs = 10000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_sign;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.sign.privateKey, privateKey, US_UECC_PRIVATE_KEY_SIZE);
        us_memcpy(request.payload.sign.messageHash, messageHash, US_UECC_HASH_SIZE);
    }

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        us_memcpy(signature, response.payload.sign.signature, US_UECC_SIGNATURE_SIZE);
        return response.payload.sign.result;
    }

    return 0;
}

int us_uECC_verify(const uint8_t* publicKey, const uint8_t* messageHash, const uint8_t* signature)
{
    const uint32_t timeoutInMs = 10000;
    SysStatus retVal;
    usResponsePackage response;
    usRequestPackage request;

    {
        request.header.operation = usOp_verify;
        request.header.length = sizeof(usRequestPackage);
        us_memcpy(request.payload.verify.publicKey, publicKey, US_UECC_PUBLIC_KEY_SIZE);
        us_memcpy(request.payload.verify.messageHash, messageHash, US_UECC_HASH_SIZE);
        us_memcpy(request.payload.verify.signature, signature, US_UECC_SIGNATURE_SIZE);
    }

    retVal = uService_RequestBlocker(userLibSettings.execIndex, (uServicePackage*)&request, (uServicePackage*)&response, timeoutInMs);

    if (retVal == SysStatus_Success && response.header.status == usStatus_Success)
    {
        return response.payload.verify.result;
    }

    return 0;
}
