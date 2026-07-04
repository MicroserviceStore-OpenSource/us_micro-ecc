/* Enable all the log levels */
#define LOG_INFO_ENABLED        1
#define LOG_WARNING_ENABLED     1
#define LOG_ERROR_ENABLED       1
#include "SysCall.h"

#include "us-uECC.h"

#include <string.h>

int main(void)
{
    SysStatus retVal;
    bool testPass = true;

    LOG_PRINTF(" > Container : Microservice Test User App");

    SYS_INITIALISE_IPC_MESSAGEBOX(retVal, 4);

    retVal = us_uECC_Initialise();
    if (retVal != SysStatus_Success)
    {
        if (retVal == SysStatus_NotFound)
        {
            LOG_PRINTF(" > us_uECC does not exists.");
        }
        else
        {
            LOG_PRINTF(" > us_uECC_Initialise failed with error %d. Exiting the User Application...", retVal);
        }
        Sys_Exit();
    }

    /* Test Cases */
    {
        usStatus status;

        uint8_t pubA[US_UECC_PUBLIC_KEY_SIZE];
        uint8_t privA[US_UECC_PRIVATE_KEY_SIZE];
        uint8_t pubB[US_UECC_PUBLIC_KEY_SIZE];
        uint8_t privB[US_UECC_PRIVATE_KEY_SIZE];
        uint8_t secretA[US_UECC_SHARED_SECRET_SIZE];
        uint8_t secretB[US_UECC_SHARED_SECRET_SIZE];
        uint8_t hash[US_UECC_HASH_SIZE];
        uint8_t signature[US_UECC_SIGNATURE_SIZE];
        int rc;
        int i;

        /* Prepare a fixed message hash */
        for (i = 0; i < US_UECC_HASH_SIZE; i++)
        {
            hash[i] = (uint8_t)(i + 1);
        }

        /* Test 1 : Acquire session */
        status = us_uECC_InitCtx();
        {
            bool ok = (status == usStatus_Success);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test InitCtx : expected=%d actual=%d : %s",
                usStatus_Success, status, ok ? "SUCCESS" : "FAIL");
        }

        /* Test 2 : Generate key pair A */
        rc = us_uECC_make_key(pubA, privA);
        {
            bool ok = (rc == 1);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test make_key A : expected=%d actual=%d : %s",
                1, rc, ok ? "SUCCESS" : "FAIL");
        }

        /* Test 3 : Generate key pair B */
        rc = us_uECC_make_key(pubB, privB);
        {
            bool ok = (rc == 1);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test make_key B : expected=%d actual=%d : %s",
                1, rc, ok ? "SUCCESS" : "FAIL");
        }

        /* Test 4 : ECDH shared secret (A with B) */
        rc = us_uECC_shared_secret(pubB, privA, secretA);
        {
            bool ok = (rc == 1);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test shared_secret A : expected=%d actual=%d : %s",
                1, rc, ok ? "SUCCESS" : "FAIL");
        }

        /* Test 5 : ECDH shared secret (B with A) */
        rc = us_uECC_shared_secret(pubA, privB, secretB);
        {
            bool ok = (rc == 1);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test shared_secret B : expected=%d actual=%d : %s",
                1, rc, ok ? "SUCCESS" : "FAIL");
        }

        /* Test 6 : Both shared secrets must match */
        {
            bool ok = (memcmp(secretA, secretB, US_UECC_SHARED_SECRET_SIZE) == 0);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test shared_secret match : %s", ok ? "SUCCESS" : "FAIL");
        }

        /* Test 7 : ECDSA sign with A */
        rc = us_uECC_sign(privA, hash, signature);
        {
            bool ok = (rc == 1);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test sign : expected=%d actual=%d : %s",
                1, rc, ok ? "SUCCESS" : "FAIL");
        }

        /* Test 8 : ECDSA verify (valid signature) */
        rc = us_uECC_verify(pubA, hash, signature);
        {
            bool ok = (rc == 1);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test verify valid : expected=%d actual=%d : %s",
                1, rc, ok ? "SUCCESS" : "FAIL");
        }

        /* Test 9 : ECDSA verify (tampered hash must fail) */
        hash[0] ^= 0xFF;
        rc = us_uECC_verify(pubA, hash, signature);
        {
            bool ok = (rc == 0);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test verify tampered : expected=%d actual=%d : %s",
                0, rc, ok ? "SUCCESS" : "FAIL");
        }
        hash[0] ^= 0xFF;

        /* Test 10 : Release session */
        status = us_uECC_DeInitCtx();
        {
            bool ok = (status == usStatus_Success);
            if (!ok) testPass = false;
            LOG_PRINTF(" > Test DeInitCtx : expected=%d actual=%d : %s",
                usStatus_Success, status, ok ? "SUCCESS" : "FAIL");
        }
    }

    LOG_PRINTF(" > usTest : %s", testPass ? "SUCCESS" : "FAIL");
    /* Exit the Container */
    Sys_Exit();

    return 0;
}
