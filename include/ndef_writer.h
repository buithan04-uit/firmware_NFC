/**
 * NDEF Writer Library
 *
 * Handles NDEF (NFC Data Exchange Format) URL record creation
 * and writing to both NTAG and MIFARE Classic chips.
 */

#ifndef NDEF_WRITER_H
#define NDEF_WRITER_H

#include <Arduino.h>
#include <Adafruit_PN532_NTAG424.h>

class NDEFWriter
{
public:
    /**
     * Detect and print NTAG chip information
     *
     * @param nfc PN532 instance
     */
    static void detectNTAGType(Adafruit_PN532 &nfc);

    /**
     * Create NDEF URL message
     *
     * @param buffer Output buffer for NDEF message
     * @param url URL to encode (without protocol prefix)
     * @param uriIdentifier URI identifier code (0x00-0x23)
     * @return Length of created message in bytes
     */
    static uint8_t createUrlMessage(uint8_t *buffer, const char *url, uint8_t uriIdentifier = 0x02);

    /**
     * Write NDEF URL to NTAG chip
     *
     * @param nfc PN532 instance
     * @param url URL to write
     * @param uriIdentifier URI identifier code
     * @return true if successful, false otherwise
     */
    static bool writeToNTAG(Adafruit_PN532 &nfc, const char *url, uint8_t uriIdentifier = 0x02);

    /**
     * Write NDEF URL to MIFARE Classic chip
     *
     * @param nfc PN532 instance
     * @param uid Card UID
     * @param uidLen UID length
     * @param key Authentication key (Key A)
     * @param url URL to write
     * @param uriIdentifier URI identifier code
     * @return true if successful, false otherwise
     */
    static bool writeToMifareClassic(
        Adafruit_PN532 &nfc,
        uint8_t *uid,
        uint8_t uidLen,
        const uint8_t *key,
        const char *url,
        uint8_t uriIdentifier = 0x02);

private:
    /**
     * Create TLV structure for NDEF message
     *
     * @param tlvData Output buffer for TLV data
     * @param ndefMessage NDEF message data
     * @param messageLen Length of NDEF message
     * @return Total length of TLV structure
     */
    static uint8_t createTLV(uint8_t *tlvData, const uint8_t *ndefMessage, uint8_t messageLen);
};

#endif // NDEF_WRITER_H
