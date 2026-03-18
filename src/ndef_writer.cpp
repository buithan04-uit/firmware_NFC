/**
 * NDEF Writer Implementation
 */

#include "ndef_writer.h"
#include "config.h"

void NDEFWriter::detectNTAGType(Adafruit_PN532 &nfc)
{
    // Read page 3 (CC) to detect chip type
    uint8_t ccData[4];
    if (nfc.ntag2xx_ReadPage(3, ccData))
    {
        Serial.println("  📊 Chip Information:");
        Serial.printf("      CC Byte 0: 0x%02X %s\n",
                      ccData[0], (ccData[0] == 0xE1) ? "(Valid NDEF)" : "(Blank/Invalid)");
        Serial.printf("      CC Byte 1: 0x%02X (Version %d.%d)\n",
                      ccData[1], (ccData[1] >> 4), (ccData[1] & 0x0F));

        uint8_t sizeIndicator = ccData[2];
        int memorySize = sizeIndicator * 8;
        const char *chipType = "Unknown";

        if (sizeIndicator == 0x06)
        {
            chipType = "NTAG210 (48 bytes)";
        }
        else if (sizeIndicator == 0x12)
        {
            chipType = "NTAG213 (144 bytes)";
        }
        else if (sizeIndicator == 0x3E)
        {
            chipType = "NTAG215 (504 bytes)";
        }
        else if (sizeIndicator == 0x6D)
        {
            chipType = "NTAG216 (888 bytes)";
        }

        Serial.printf("      Memory Size: %d bytes (%s)\n", memorySize, chipType);
        Serial.printf("      Access: 0x%02X %s\n",
                      ccData[3], (ccData[3] == 0x00) ? "(R/W)" : "(Restricted)");
    }
    else
    {
        Serial.println("  ℹ️  Could not read chip info");
    }
}

uint8_t NDEFWriter::createUrlMessage(uint8_t *buffer, const char *url, uint8_t uriIdentifier)
{
    uint8_t urlLen = strlen(url);
    uint8_t payloadLen = urlLen + 1; // +1 for URI identifier byte
    uint8_t messageLen = 0;

    // NDEF Record Header
    // MB=1 (Message Begin), ME=1 (Message End), CF=0 (not chunked)
    // SR=1 (Short Record), IL=0 (no ID), TNF=0x01 (Well-known URI)
    buffer[messageLen++] = 0xD1;

    // Type Length = 1 byte (for "U")
    buffer[messageLen++] = 0x01;

    // Payload Length
    buffer[messageLen++] = payloadLen;

    // Type: "U" for URI
    buffer[messageLen++] = 'U';

    // URI Identifier Code
    buffer[messageLen++] = uriIdentifier;

    // Copy URL (without protocol prefix since identifier handles it)
    memcpy(&buffer[messageLen], url, urlLen);
    messageLen += urlLen;

    return messageLen;
}

uint8_t NDEFWriter::createTLV(uint8_t *tlvData, const uint8_t *ndefMessage, uint8_t messageLen)
{
    tlvData[0] = NDEF_MESSAGE_TLV; // Type: NDEF Message
    tlvData[1] = messageLen;       // Length
    memcpy(&tlvData[2], ndefMessage, messageLen);
    tlvData[2 + messageLen] = TERMINATOR_TLV; // Terminator

    return 2 + messageLen + 1; // Type + Length + Message + Terminator
}

bool NDEFWriter::writeToNTAG(Adafruit_PN532 &nfc, const char *url, uint8_t uriIdentifier)
{
    // Step 1: Read existing CC to check chip status
    uint8_t currentCC[4];
    Serial.println("  🔍 Reading current Capability Container...");

    if (nfc.ntag2xx_ReadPage(3, currentCC))
    {
        if (DEBUG_MODE)
        {
            Serial.printf("  📄 Current CC: %02X %02X %02X %02X\n",
                          currentCC[0], currentCC[1], currentCC[2], currentCC[3]);
        }

        // Check if CC is already valid (0xE1 = NDEF magic)
        if (currentCC[0] == 0xE1)
        {
            Serial.println("  ✅ Valid CC already exists, using existing");
            // CC is good, skip writing
        }
        else
        {
            // CC is invalid or blank, try to write
            Serial.println("  📝 Writing new Capability Container (CC)...");
            uint8_t newCC[4] = {
                0xE1, // NDEF Magic Number
                0x10, // Version 1.0
                0x12, // Size: 18 x 8 = 144 bytes (NTAG213)
                0x00  // Read/Write access
            };

            if (!nfc.ntag2xx_WritePage(3, newCC))
            {
                Serial.println("  ⚠️  CC write failed - chip may be locked");
                Serial.println("  ℹ️  Attempting to continue with existing CC...");
                // Don't return false - try to write NDEF anyway
            }
            else if (DEBUG_MODE)
            {
                Serial.printf("  ✅ Page 3 (CC): %02X %02X %02X %02X\n",
                              newCC[0], newCC[1], newCC[2], newCC[3]);
            }
        }
    }
    else
    {
        Serial.println("  ⚠️  Cannot read CC page - possible communication issue");
        Serial.println("  ℹ️  Attempting to write anyway...");

        uint8_t newCC[4] = {0xE1, 0x10, 0x12, 0x00};
        if (!nfc.ntag2xx_WritePage(3, newCC))
        {
            Serial.println("  ❌ Failed to write CC - chip may be damaged or locked");
            return false;
        }
    }

    // Step 2: Create NDEF message
    uint8_t ndefMessage[128];
    uint8_t messageLen = createUrlMessage(ndefMessage, url, uriIdentifier);

    if (DEBUG_MODE)
    {
        Serial.printf("  NDEF Message: %d bytes\n", messageLen);
    }

    // Create TLV structure
    uint8_t tlvData[132];
    uint8_t totalLen = createTLV(tlvData, ndefMessage, messageLen);

    if (DEBUG_MODE)
    {
        Serial.printf("  TLV Total: %d bytes\n", totalLen);
    }

    // Step 3: Write NDEF data starting from Page 4
    uint8_t currentPage = 4;
    uint8_t bytesWritten = 0;

    while (bytesWritten < totalLen)
    {
        uint8_t pageData[4] = {0x00, 0x00, 0x00, 0x00};
        uint8_t bytesToWrite = min(4, totalLen - bytesWritten);

        memcpy(pageData, &tlvData[bytesWritten], bytesToWrite);

        if (!nfc.ntag2xx_WritePage(currentPage, pageData))
        {
            Serial.printf("  ❌ Failed to write page %d\n", currentPage);
            return false;
        }

        if (DEBUG_MODE)
        {
            Serial.printf("  ✅ Page %d: %02X %02X %02X %02X\n",
                          currentPage, pageData[0], pageData[1], pageData[2], pageData[3]);
        }

        bytesWritten += 4;
        currentPage++;
    }

    Serial.printf("✅ NDEF written successfully (%d bytes)\n", totalLen);
    return true;
}

bool NDEFWriter::writeToMifareClassic(
    Adafruit_PN532 &nfc,
    uint8_t *uid,
    uint8_t uidLen,
    const uint8_t *key,
    const char *url,
    uint8_t uriIdentifier)
{
    // Step 1: Write MAD (MIFARE Application Directory) to Sector 0
    Serial.println("  📝 Writing MAD (MIFARE Application Directory)...");

    // Authenticate Block 1
    if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLen, 1, 0, (uint8_t *)key))
    {
        Serial.println("  ❌ MAD Auth failed for block 1");
        return false;
    }

    // MAD Block 1: CRC + AIDs for sectors 1-15
    // AID 0x03E1 = NFC Forum Type (sector 1 contains NDEF)
    uint8_t madBlock1[16] = {
        0x14,       // MAD CRC (will be calculated, using 0x14 as default)
        0x01,       // Info byte (MAD V1)
        0x03, 0xE1, // Sector 1: NFC Forum AID
        0x03, 0xE1, // Sector 2: NFC Forum AID (continuation if needed)
        0x00, 0x00, // Sector 3: Empty
        0x00, 0x00, // Sector 4: Empty
        0x00, 0x00, // Sector 5: Empty
        0x00, 0x00, // Sector 6: Empty
        0x00, 0x00  // Sector 7: Empty
    };

    if (!nfc.mifareclassic_WriteDataBlock(1, madBlock1))
    {
        Serial.println("  ❌ Failed to write MAD block 1");
        return false;
    }
    if (DEBUG_MODE)
    {
        Serial.println("  ✅ MAD Block 1 written");
    }

    // Authenticate Block 2
    if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLen, 2, 0, (uint8_t *)key))
    {
        Serial.println("  ❌ MAD Auth failed for block 2");
        return false;
    }

    // MAD Block 2: AIDs for sectors 8-15 (all empty)
    uint8_t madBlock2[16] = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};

    if (!nfc.mifareclassic_WriteDataBlock(2, madBlock2))
    {
        Serial.println("  ❌ Failed to write MAD block 2");
        return false;
    }
    if (DEBUG_MODE)
    {
        Serial.println("  ✅ MAD Block 2 written");
    }

    // Step 2: Create NDEF message
    uint8_t ndefMessage[128];
    uint8_t messageLen = createUrlMessage(ndefMessage, url, uriIdentifier);

    if (DEBUG_MODE)
    {
        Serial.printf("  NDEF Message: %d bytes\n", messageLen);
    }

    // Create TLV structure
    uint8_t tlvData[132];
    uint8_t totalLen = createTLV(tlvData, ndefMessage, messageLen);

    if (DEBUG_MODE)
    {
        Serial.printf("  TLV Total: %d bytes\n", totalLen);
    }

    // Step 3: Write NDEF data starting from Block 4 (Sector 1)
    uint8_t currentBlock = 4;
    uint8_t bytesWritten = 0;

    while (bytesWritten < totalLen)
    {
        // Skip trailer blocks (every 4th block starting from 3, 7, 11, ...)
        if ((currentBlock % 4) == 3)
        {
            currentBlock++;
            continue;
        }

        // Authenticate block
        if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLen, currentBlock, 0, (uint8_t *)key))
        {
            Serial.printf("  ❌ Auth failed for block %d\n", currentBlock);
            return false;
        }

        // Prepare block data (16 bytes)
        uint8_t blockData[16] = {0};
        uint8_t bytesToWrite = min(16, totalLen - bytesWritten);
        memcpy(blockData, &tlvData[bytesWritten], bytesToWrite);

        // Write block
        if (!nfc.mifareclassic_WriteDataBlock(currentBlock, blockData))
        {
            Serial.printf("  ❌ Failed to write block %d\n", currentBlock);
            return false;
        }

        if (DEBUG_MODE)
        {
            Serial.printf("  ✅ Block %d: %d bytes written\n", currentBlock, bytesToWrite);
        }

        bytesWritten += 16;
        currentBlock++;
    }

    // Step 4: Write Sector 1 Trailer with NFC-compliant access bits
    // Apply trailer after data write to avoid mid-flow auth/access changes.
    Serial.println("  📝 Writing Sector 1 Trailer (access control)...");

    if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLen, 7, 0, (uint8_t *)key))
    {
        Serial.println("  ❌ Failed to auth sector 1 trailer");
        return false;
    }

    uint8_t sectorTrailer[16] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x7F, 0x07, 0x88,
        0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

    if (!nfc.mifareclassic_WriteDataBlock(7, sectorTrailer))
    {
        Serial.println("  ❌ Failed to write sector 1 trailer");
        return false;
    }

    if (DEBUG_MODE)
    {
        Serial.println("  ✅ Sector 1 Trailer written (NFC access bits)");
    }

    Serial.printf("✅ NDEF written successfully (%d bytes)\n", totalLen);
    return true;
}
