#define LOG_ERROR_ENABLED   1
#define LOG_WARNING_ENABLED 1
#define LOG_INFO_ENABLED    1
#include "uService.h"

#include "us-uECC.h"

#include "us_Internal.h"

#include <string.h>

#ifndef CFG_US_MAX_NUM_OF_SESSION
#define CFG_US_MAX_NUM_OF_SESSION   1       /* Let us allow one session at a time */
#endif

#define US_UECC_INVALID_SENDER      0xFF

PRIVATE void startService(void);
PRIVATE void processRequest(uint8_t senderID, usRequestPackage* request);
PRIVATE void sendError(uint8_t receiverID, uint16_t operation, uint8_t status);

/* Single-session ownership tracking */
PRIVATE bool     sessionActive = false;
PRIVATE uint8_t  sessionOwner  = US_UECC_INVALID_SENDER;

/* Adapter for micro-ecc RNG callback interface. */
PRIVATE int usRng(uint8_t* dest, unsigned size)
{
    SysStatus retVal = rng_get((uint32_t)size, dest);
    if (retVal == SysStatus_InvalidAccess)
    {
        LOG_PRINTF(" > RNG access denied. Ensure the uService has the proper credentials to access the RNG.");
    }
    else if (retVal != SysStatus_Success)
    {
        LOG_PRINTF(" > RNG failed. Error : %d", retVal);
    }

    return (retVal == SysStatus_Success) ? 1 : 0;
}

int main()
{
    SysStatus retVal;

    uService_PrintIntro();

    SYS_INITIALISE_IPC_MESSAGEBOX(retVal, CFG_US_MAX_NUM_OF_SESSION);
    if (retVal != SysStatus_Success)
    {
        LOG_ERROR("Failed to initialise MessageBox. Error : %d", retVal);
    }
    else
    {
        uECC_set_rng(usRng);
        startService();
    }

    LOG_ERROR("Exiting the Microservice...");
    Sys_Exit();
}

PRIVATE void startService(void)
{
    usRequestPackage request;

    uint32_t sequenceNo; (void)sequenceNo;
    usStatus responseStatus;
    uint8_t senderID = 0xFF;

    while (true)
    {
        bool dataReceived = false;
        uint32_t receivedLen = 0;
        responseStatus = usStatus_Success;

        (void)Sys_IsMessageReceived(&dataReceived, &receivedLen, &sequenceNo);
        if (!dataReceived || receivedLen == 0)
        {
            /* Sleep until receive an IPC message */
            Sys_WaitForEvent(SysEvent_IPCMessage, 0);

            continue;
        }

        if (receivedLen <= USERVICE_PACKAGE_HEADER_SIZE)
        {
            responseStatus = usStatus_InvalidParam_UnsufficientSize;
            LOG_PRINTF(" > Unsufficint Mandatory Received Length (%d)/(%d)",
                receivedLen, USERVICE_PACKAGE_HEADER_SIZE);
        }

        /* Get the message */
        (void)Sys_ReceiveMessage(&senderID, (uint8_t*)&request, receivedLen, &sequenceNo);

        /* Do not process the message if there was an error */
        if (responseStatus != usStatus_Success)
        {
            sendError(senderID, request.header.operation, responseStatus);
            continue;
        }

        /* Process the request */
        processRequest(senderID, &request);
    }
}

PRIVATE void processRequest(uint8_t senderID, usRequestPackage* request)
{
    SysStatus retVal = SysStatus_Success;
    usResponsePackage response;
    uint32_t sequenceNo;
    (void)retVal;

    memset(&response, 0, sizeof(response));
    response.header = request->header;

    /*
     * Session ownership control (single session at a time).
     * InitCtx acquires; DeInitCtx releases; every other operation requires the
     * caller to be the current session owner.
     */
    switch (request->header.operation)
    {
        case usOp_InitCtx:
            if (sessionActive && sessionOwner != senderID)
            {
                sendError(senderID, request->header.operation, usStatus_NoSessionSlotAvailable);
                return;
            }
            sessionActive = true;
            sessionOwner = senderID;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;

        case usOp_DeInitCtx:
            if (!sessionActive || sessionOwner != senderID)
            {
                sendError(senderID, request->header.operation, usStatus_InvalidSession);
                return;
            }
            sessionActive = false;
            sessionOwner = US_UECC_INVALID_SENDER;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;

        case usOp_make_key:
        {
            int result;
            if (!sessionActive || sessionOwner != senderID)
            {
                sendError(senderID, request->header.operation, usStatus_InvalidSession);
                return;
            }
            result = uECC_make_key(response.payload.make_key.publicKey,
                                   response.payload.make_key.privateKey,
                                   uECC_secp256r1());
            if (result == 0)
            {
                LOG_ERROR("uECC_make_key failed");
                sendError(senderID, request->header.operation, usStatus_InvalidOperation);
                return;
            }
            response.payload.make_key.result = result;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_shared_secret:
        {
            int result;
            if (!sessionActive || sessionOwner != senderID)
            {
                sendError(senderID, request->header.operation, usStatus_InvalidSession);
                return;
            }
            result = uECC_shared_secret(request->payload.shared_secret.publicKey,
                                        request->payload.shared_secret.privateKey,
                                        response.payload.shared_secret.secret,
                                        uECC_secp256r1());
            if (result == 0)
            {
                LOG_ERROR("uECC_shared_secret failed");
                sendError(senderID, request->header.operation, usStatus_InvalidOperation);
                return;
            }
            response.payload.shared_secret.result = result;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_sign:
        {
            int result;
            if (!sessionActive || sessionOwner != senderID)
            {
                sendError(senderID, request->header.operation, usStatus_InvalidSession);
                return;
            }
            result = uECC_sign(request->payload.sign.privateKey,
                               request->payload.sign.messageHash,
                               US_UECC_HASH_SIZE,
                               response.payload.sign.signature,
                               uECC_secp256r1());
            if (result == 0)
            {
                LOG_ERROR("uECC_sign failed");
                sendError(senderID, request->header.operation, usStatus_InvalidOperation);
                return;
            }
            response.payload.sign.result = result;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        case usOp_verify:
        {
            int result;
            if (!sessionActive || sessionOwner != senderID)
            {
                sendError(senderID, request->header.operation, usStatus_InvalidSession);
                return;
            }
            result = uECC_verify(request->payload.verify.publicKey,
                                 request->payload.verify.messageHash,
                                 US_UECC_HASH_SIZE,
                                 request->payload.verify.signature,
                                 uECC_secp256r1());
            response.payload.verify.result = result;
            response.header.status = usStatus_Success;
            response.header.length = sizeof(usResponsePackage);
            (void)Sys_SendMessage(senderID, (uint8_t*)&response, sizeof(usResponsePackage), &sequenceNo);
            break;
        }

        /* Unrecognised operation */
        default:
            sendError(senderID, response.header.operation, usStatus_InvalidOperation);
            break;
    }

    /* Clear the stack (request/response local buffers) before returning to caller */
    memset(&response, 0, sizeof(response));
    memset(request, 0, sizeof(usRequestPackage));
}

PRIVATE void sendError(uint8_t receiverID, uint16_t operation, uint8_t status)
{
    uint32_t sequenceNo;
    (void)sequenceNo;
    usResponsePackage response =
    {
        .header.operation = operation,
        .header.status = status,
        .header.length = 0
    };

    (void)Sys_SendMessage(receiverID, (uint8_t*)&response, sizeof(response), &sequenceNo);
}
