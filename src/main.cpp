/**
 * ESP32 Blank Card Provisioner
 *
 * End-to-end flow for white-card onboarding (multi-chip):
 *   1. Read UID from blank card.
 *   2. Register card on server based on chip type.
 *   3a. NTAG: fetch provisioning data (keys + verify URL template).
 *   3b. MIFARE: use scan URL route.
 *   4. Write URL to card via NDEF.
 *
 * Notes:
 * - Key/SDM APDU personalization for NTAG424 must be done by an APDU-capable tool.
 * - This firmware performs server registration + URL configuration in one step.
 */

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <Adafruit_PN532_NTAG424.h>
#include <ArduinoJson.h>
#include <cstring>
#include "config.h"
#include "ndef_writer.h"
#include "ntag424_personalizer.h"

// ── PN532 instance (SPI mode) ─────────────────────────────────────────────
Adafruit_PN532 nfc(PN532_SS);

// ── Scan state ────────────────────────────────────────────────────────────
static String lastUID = "";
static bool cardPresent = false;
static bool g_type4TransportUnavailable = false;

struct ProvisioningData
{
    String key0Hex;
    String key1Hex;
    String sunUrlTemplate;
};

struct RegisterResult
{
    bool success;
    bool alreadyRegistered;
    String verificationUrlTemplate;
};

// ─────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────

/**
 * Convert UID bytes to uppercase hex string.
 * e.g. {0x04, 0x9E, 0xB0} → "049EB0"
 */
String uidToString(uint8_t *uid, uint8_t uidLen)
{
    String s = "";
    for (uint8_t i = 0; i < uidLen; i++)
    {
        if (uid[i] < 0x10)
            s += "0";
        s += String(uid[i], HEX);
    }
    s.toUpperCase();
    return s;
}

String buildScanUrl(const String &uid)
{
    String url = String(WEB_PROTOCOL) + String(WEB_DOMAIN) + "/scan/" + uid;
#if USE_NGROK_BYPASS
    url += "?ngrok-skip-browser-warning=1";
#endif
    return url;
}

String buildVerifySunUrlTemplate()
{
    String url = String(WEB_PROTOCOL) + String(WEB_DOMAIN) + "/api/v1/verify?u=" + SUN_UID_TOKEN + "&c=" + SUN_CTR_TOKEN + "&s=" + SUN_MAC_TOKEN + "&r=1";
#if USE_NGROK_BYPASS
    url += "&ngrok-skip-browser-warning=1";
#endif
    return url;
}

String buildProvisionEndpoint()
{
    return String(API_BASE_URL) + String(PROVISION_KEYS_PATH);
}

String buildProvisionRegisterEndpoint()
{
    return String(API_BASE_URL) + String(PROVISION_REGISTER_PATH);
}

String buildChipRegisterEndpoint()
{
    return String(API_BASE_URL) + String(CHIP_REGISTER_PATH);
}

bool splitUrlForNdef(const String &fullUrl, uint8_t &identifier, String &payload);
bool selectType4NdefApplication();
bool selectType4File(uint16_t fileId);
bool canAccessType4Ndef();
bool ensureSameTagPresent(const uint8_t *expectedUid, uint8_t expectedUidLen, uint32_t timeoutMs);
bool enterIsoDepMode();

void logApduFailure(const char *label, bool transportOk, const uint8_t *resp, uint8_t respLen)
{
    if (!transportOk)
    {
        g_type4TransportUnavailable = true;
        Serial.printf("  ❌ %s transport failed (no APDU response)\n", label);
        return;
    }

    if (respLen < 2)
    {
        Serial.printf("  ❌ %s short APDU response (len=%u)\n", label, respLen);
        return;
    }

    Serial.printf("  ❌ %s SW=%02X%02X\n", label, resp[respLen - 2], resp[respLen - 1]);
}

String detect7ByteCardType()
{
    uint8_t cc[4] = {0};

    // Retry CC read to reduce transient mis-detection.
    for (int attempt = 0; attempt < 3; attempt++)
    {
        if (nfc.ntag2xx_ReadPage(3, cc))
        {
            // Observed NTAG424 factory/protected signature in this setup.
            if (cc[0] == 0x67 && cc[2] == 0x83 && cc[3] == 0x00)
                return "NTAG424_DNA";

            if (cc[0] == 0xE1 && cc[1] == 0x10)
            {
                if (cc[2] == 0x12)
                    return "NTAG213";
                if (cc[2] == 0x3E)
                    return "NTAG215";
                if (cc[2] == 0x6D)
                    return "NTAG216";
            }
        }
        delay(20);
    }

    return "ISO14443A_7B_UNKNOWN";
}

bool sendIsoDepApdu(const uint8_t *apdu, uint8_t apduLen, uint8_t *resp, uint8_t &respLen)
{
    g_type4TransportUnavailable = false;

    // Retry APDU transport to reduce transient PN532 exchange failures.
    for (int attempt = 0; attempt < 3; attempt++)
    {
        uint8_t rxLen = respLen;
        if (nfc.inDataExchange((uint8_t *)apdu, apduLen, resp, &rxLen))
        {
            respLen = rxLen;
            return true;
        }

        // First APDU failure is often because tag is still at ISO14443-3; request ISO-DEP.
        if (attempt == 0)
            enterIsoDepMode();

        delay(8);
    }
    return false;
}

bool enterIsoDepMode()
{
    // RATS (Request for Answer To Select), FSDI=5 (64 bytes), CID=0.
    const uint8_t rats[] = {0xE0, 0x50};
    uint8_t ats[32] = {0};
    uint8_t atsLen = sizeof(ats);

    if (!nfc.inDataExchange((uint8_t *)rats, sizeof(rats), ats, &atsLen))
    {
        Serial.println("  ⚠️  ISO-DEP activation (RATS) failed");
        return false;
    }

    Serial.printf("  ℹ️  ISO-DEP activated (ATS len=%u)\n", atsLen);
    return true;
}

bool ensureSameTagPresent(const uint8_t *expectedUid, uint8_t expectedUidLen, uint32_t timeoutMs)
{
    uint32_t start = millis();
    while ((millis() - start) < timeoutMs)
    {
        uint8_t uid[7] = {0};
        uint8_t uidLen = 0;
        if (nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLen, 120))
        {
            if (uidLen == expectedUidLen && memcmp(uid, expectedUid, uidLen) == 0)
                return true;
        }
        delay(20);
    }
    return false;
}

bool selectType4NdefApplication()
{
    // Some readers/tags are picky about Le byte in SELECT by DF name.
    const uint8_t apduWithLe[] = {
        0x00, 0xA4, 0x04, 0x00, 0x07,
        0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01,
        0x00};
    const uint8_t apduNoLe[] = {
        0x00, 0xA4, 0x04, 0x00, 0x07,
        0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};

    uint8_t resp[48] = {0};
    uint8_t respLen = sizeof(resp);
    bool ok = sendIsoDepApdu(apduWithLe, sizeof(apduWithLe), resp, respLen);
    if (ok && (respLen >= 2 && resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00))
    {
        return true;
    }
    logApduFailure("Select NDEF App (with Le)", ok, resp, respLen);

    delay(5);
    respLen = sizeof(resp);
    ok = sendIsoDepApdu(apduNoLe, sizeof(apduNoLe), resp, respLen);
    if (ok && (respLen >= 2 && resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00))
    {
        return true;
    }
    logApduFailure("Select NDEF App (no Le)", ok, resp, respLen);

    return false;
}

bool canAccessType4Ndef()
{
    if (selectType4NdefApplication())
        return true;

    // Fallback profile seen in TagInfo: NDEF EF directly selectable as E104.
    if (selectType4File((uint16_t)NTAG424_FALLBACK_NDEF_FILE_ID))
    {
        Serial.println("  ℹ️  Type 4 direct NDEF file access available (fallback profile)");
        return true;
    }

    return false;
}

bool selectType4File(uint16_t fileId)
{
    // Try both P2=0x0C (no FCI) and P2=0x00 (FCI), card-dependent behavior.
    uint8_t apduNoFci[] = {0x00, 0xA4, 0x00, 0x0C, 0x02,
                           (uint8_t)(fileId >> 8), (uint8_t)(fileId & 0xFF)};
    uint8_t apduFci[] = {0x00, 0xA4, 0x00, 0x00, 0x02,
                         (uint8_t)(fileId >> 8), (uint8_t)(fileId & 0xFF)};

    uint8_t resp[24] = {0};
    uint8_t respLen = sizeof(resp);
    bool ok = sendIsoDepApdu(apduNoFci, sizeof(apduNoFci), resp, respLen);
    if (ok && (respLen >= 2 && resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00))
    {
        return true;
    }
    char labelNoFci[48];
    snprintf(labelNoFci, sizeof(labelNoFci), "Select file 0x%04X (P2=0x0C)", fileId);
    logApduFailure(labelNoFci, ok, resp, respLen);

    delay(5);
    respLen = sizeof(resp);
    ok = sendIsoDepApdu(apduFci, sizeof(apduFci), resp, respLen);
    if (ok && (respLen >= 2 && resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00))
    {
        return true;
    }
    char labelFci[48];
    snprintf(labelFci, sizeof(labelFci), "Select file 0x%04X (P2=0x00)", fileId);
    logApduFailure(labelFci, ok, resp, respLen);

    return false;
}

bool readBinaryType4(uint16_t offset, uint8_t le, uint8_t *out, uint8_t &outLen)
{
    uint8_t apdu[] = {0x00, 0xB0, (uint8_t)(offset >> 8), (uint8_t)(offset & 0xFF), le};
    uint8_t resp[250] = {0};
    uint8_t respLen = sizeof(resp);
    if (!sendIsoDepApdu(apdu, sizeof(apdu), resp, respLen))
        return false;
    if (respLen < 2)
        return false;
    if (resp[respLen - 2] != 0x90 || resp[respLen - 1] != 0x00)
        return false;

    outLen = respLen - 2;
    for (uint8_t i = 0; i < outLen; i++)
        out[i] = resp[i];
    return true;
}

bool updateBinaryType4(uint16_t offset, const uint8_t *data, uint8_t len)
{
    if (len == 0)
        return true;

    uint8_t apdu[5 + 200] = {0};
    apdu[0] = 0x00;
    apdu[1] = 0xD6;
    apdu[2] = (uint8_t)(offset >> 8);
    apdu[3] = (uint8_t)(offset & 0xFF);
    apdu[4] = len;
    for (uint8_t i = 0; i < len; i++)
        apdu[5 + i] = data[i];

    uint8_t resp[24] = {0};
    uint8_t respLen = sizeof(resp);
    if (!sendIsoDepApdu(apdu, 5 + len, resp, respLen))
        return false;

    return (respLen >= 2 && resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00);
}

uint8_t createNdefUriRecord(uint8_t *buffer, const String &urlPayload, uint8_t uriIdentifier)
{
    uint8_t urlLen = (uint8_t)urlPayload.length();
    uint8_t payloadLen = urlLen + 1;
    uint8_t idx = 0;

    buffer[idx++] = 0xD1;          // MB=1, ME=1, SR=1, TNF=Well-known
    buffer[idx++] = 0x01;          // Type Length
    buffer[idx++] = payloadLen;    // Payload Length
    buffer[idx++] = 'U';           // URI type
    buffer[idx++] = uriIdentifier; // URI identifier code

    for (uint8_t i = 0; i < urlLen; i++)
        buffer[idx++] = (uint8_t)urlPayload[i];

    return idx;
}

bool writeUrlToType4Ndef(const String &fullUrl)
{
    uint8_t uriId = URI_IDENTIFIER_HTTPS;
    String payload;
    if (fullUrl.startsWith("https://www."))
    {
        uriId = URI_IDENTIFIER_HTTPS_WWW;
        payload = fullUrl.substring(strlen("https://www."));
    }
    else if (fullUrl.startsWith("http://www."))
    {
        uriId = URI_IDENTIFIER_HTTP_WWW;
        payload = fullUrl.substring(strlen("http://www."));
    }
    else if (fullUrl.startsWith("https://"))
    {
        uriId = URI_IDENTIFIER_HTTPS;
        payload = fullUrl.substring(strlen("https://"));
    }
    else if (fullUrl.startsWith("http://"))
    {
        uriId = URI_IDENTIFIER_HTTP;
        payload = fullUrl.substring(strlen("http://"));
    }
    else
    {
        uriId = URI_IDENTIFIER_NONE;
        payload = fullUrl;
    }

    uint16_t ndefFileId = (uint16_t)NTAG424_FALLBACK_NDEF_FILE_ID;
    uint16_t maxNdef = (uint16_t)NTAG424_FALLBACK_MAX_NDEF_SIZE;

    bool appSelected = selectType4NdefApplication();
    if (appSelected)
    {
        // Standard NFC Forum Type 4 path (CC file E103).
        if (selectType4File(0xE103))
        {
            uint8_t cc[32] = {0};
            uint8_t ccLen = 0;
            if (readBinaryType4(0x0000, 0x0F, cc, ccLen) && ccLen >= 15)
            {
                ndefFileId = ((uint16_t)cc[9] << 8) | cc[10];
                maxNdef = ((uint16_t)cc[11] << 8) | cc[12];
            }
            else
            {
                Serial.println("  ⚠️  Cannot read CC header, using fallback NDEF profile");
            }
        }
        else
        {
            Serial.println("  ⚠️  Cannot select CC file (E103), using fallback NDEF profile");
        }
    }
    else
    {
        Serial.println("  ⚠️  Cannot select NFC Forum AID, trying direct NDEF file profile");
    }

    if (!selectType4File(ndefFileId))
    {
        Serial.printf("  ❌ Cannot select NDEF file (0x%04X)\n", ndefFileId);
        return false;
    }

    uint8_t ndefMsg[240] = {0};
    uint8_t msgLen = createNdefUriRecord(ndefMsg, payload, uriId);
    uint16_t totalNdef = msgLen;

    if ((uint16_t)(totalNdef + 2) > maxNdef)
    {
        Serial.printf("  ❌ NDEF too large (%u) > max (%u)\n", totalNdef + 2, maxNdef);
        return false;
    }

    // Step 1: set NLEN = 0 to avoid partially-valid NDEF during write
    uint8_t nlenZero[2] = {0x00, 0x00};
    if (!updateBinaryType4(0x0000, nlenZero, 2))
    {
        Serial.println("  ❌ Failed to clear NLEN");
        return false;
    }

    // Step 2: write message body at offset 0x0002 in chunks
    uint16_t written = 0;
    while (written < totalNdef)
    {
        uint8_t chunk = (uint8_t)min((int)(totalNdef - written), 120);
        if (!updateBinaryType4(0x0002 + written, &ndefMsg[written], chunk))
        {
            Serial.printf("  ❌ Failed to write NDEF chunk at offset %u\n", 0x0002 + written);
            return false;
        }
        written += chunk;
    }

    // Step 3: set final NLEN
    uint8_t nlen[2] = {(uint8_t)(totalNdef >> 8), (uint8_t)(totalNdef & 0xFF)};
    if (!updateBinaryType4(0x0000, nlen, 2))
    {
        Serial.println("  ❌ Failed to set NLEN");
        return false;
    }

    Serial.printf("✅ Type 4 NDEF URL written (%u bytes payload)\n", totalNdef);
    return true;
}

bool splitUrlForNdef(const String &fullUrl, uint8_t &identifier, String &payload)
{
    if (fullUrl.startsWith("https://www."))
    {
        identifier = URI_IDENTIFIER_HTTPS_WWW;
        payload = fullUrl.substring(strlen("https://www."));
        return true;
    }
    if (fullUrl.startsWith("http://www."))
    {
        identifier = URI_IDENTIFIER_HTTP_WWW;
        payload = fullUrl.substring(strlen("http://www."));
        return true;
    }
    if (fullUrl.startsWith("https://"))
    {
        identifier = URI_IDENTIFIER_HTTPS;
        payload = fullUrl.substring(strlen("https://"));
        return true;
    }
    if (fullUrl.startsWith("http://"))
    {
        identifier = URI_IDENTIFIER_HTTP;
        payload = fullUrl.substring(strlen("http://"));
        return true;
    }

    identifier = URI_IDENTIFIER_NONE;
    payload = fullUrl;
    return false;
}

bool requestProvisioningData(const String &uid, ProvisioningData &out)
{
#if !NFC_USE_SERVER_PROVISION
    (void)uid;
    (void)out;
    return false;
#else
    if (WiFi.status() != WL_CONNECTED)
    {
        Serial.println("  ⚠️  WiFi not connected - cannot request provisioning keys");
        return false;
    }

    String endpoint = buildProvisionEndpoint();

    StaticJsonDocument<128> requestDoc;
    requestDoc["uid"] = uid;

    String requestBody;
    serializeJson(requestDoc, requestBody);

    String responseBody;
    int status = -1;

    // Retry once for transient ngrok/TLS failures.
    for (int attempt = 0; attempt < 2; attempt++)
    {
        HTTPClient http;
        if (!http.begin(endpoint))
        {
            Serial.println("  ❌ Failed to connect provisioning endpoint");
            return false;
        }

        http.addHeader("Content-Type", "application/json");
        http.addHeader("X-API-Key", DEVICE_API_KEY);
        http.addHeader("ngrok-skip-browser-warning", "1");
        http.addHeader("User-Agent", "esp32-pn532-provisioner/1.0");
        http.setTimeout(12000);

        status = http.POST(requestBody);
        if (status == 200)
        {
            responseBody = http.getString();
            http.end();
            break;
        }

        Serial.printf("  ⚠️  Provisioning API attempt %d failed: HTTP %d\n", attempt + 1, status);
        http.end();
        delay(250);
    }

    if (status != 200)
    {
        Serial.printf("  ❌ Provisioning API failed after retry: HTTP %d\n", status);
        Serial.println("  ℹ️  Check DEVICE_API_KEY, ngrok tunnel, and backend endpoint");
        return false;
    }

    StaticJsonDocument<1024> responseDoc;
    DeserializationError err = deserializeJson(responseDoc, responseBody);
    if (err)
    {
        Serial.printf("  ❌ Invalid provisioning response JSON: %s\n", err.c_str());
        return false;
    }

    const char *key0 = responseDoc["key0_hex"];
    const char *key1 = responseDoc["key1_hex"];
    const char *sunTemplate = responseDoc["sun_url_template"];

    if (!key0 || !key1 || !sunTemplate)
    {
        Serial.println("  ❌ Provisioning response missing key0_hex/key1_hex/sun_url_template");
        return false;
    }

    out.key0Hex = String(key0);
    out.key1Hex = String(key1);
    out.sunUrlTemplate = String(sunTemplate);
    return true;
#endif
}

RegisterResult registerBlankTag(
    const String &uid,
    const char *chipType,
    const char *namePrefix,
    const char *source)
{
    RegisterResult result = {false, false, ""};

#if !NFC_USE_SERVER_PROVISION
    (void)uid;
    return result;
#else
    if (WiFi.status() != WL_CONNECTED)
    {
        Serial.println("  ⚠️  WiFi not connected - cannot register tag");
        return result;
    }

    bool secureProvisionPath = (strcmp(chipType, "NTAG424_DNA") == 0 ||
                                strcmp(chipType, "NTAG424_DNA_TT") == 0 ||
                                strcmp(chipType, "DESFIRE_EV2") == 0 ||
                                strcmp(chipType, "DESFIRE_EV3") == 0);

    String endpoint = secureProvisionPath ? buildProvisionRegisterEndpoint() : buildChipRegisterEndpoint();
    StaticJsonDocument<384> requestDoc;
    requestDoc["uid"] = uid;
    requestDoc["name"] = String(namePrefix) + " " + uid;
    if (secureProvisionPath)
        requestDoc["chip_type"] = chipType;
    else
        requestDoc["type"] = chipType;
    JsonObject metadata = requestDoc.createNestedObject("metadata");
    metadata["source"] = source;
    metadata["device"] = "esp32_pn532";

    String requestBody;
    serializeJson(requestDoc, requestBody);

    String responseBody;
    int status = -1;

    for (int attempt = 0; attempt < 2; attempt++)
    {
        HTTPClient http;
        if (!http.begin(endpoint))
        {
            Serial.println("  ❌ Failed to connect register endpoint");
            return result;
        }

        http.addHeader("Content-Type", "application/json");
        http.addHeader("X-API-Key", DEVICE_API_KEY);
        http.addHeader("ngrok-skip-browser-warning", "1");
        http.addHeader("User-Agent", "esp32-pn532-provisioner/1.0");
        http.setTimeout(12000);

        status = http.POST(requestBody);
        responseBody = http.getString();
        http.end();

        if (status == 201 || status == 409)
            break;

        Serial.printf("  ⚠️  Register API attempt %d failed: HTTP %d\n", attempt + 1, status);
        if (responseBody.length() > 0)
            Serial.println("  ↳ " + responseBody);
        delay(250);
    }

    if (status == 201)
    {
        StaticJsonDocument<1024> responseDoc;
        DeserializationError err = deserializeJson(responseDoc, responseBody);
        if (!err)
        {
            const char *url = responseDoc["verification_url_template"];
            if (url)
            {
                result.verificationUrlTemplate = String(url);
            }
        }
        result.success = true;
        return result;
    }

    if (status == 409)
    {
        // Card already exists in DB, continue provisioning via /provision-keys.
        result.success = true;
        result.alreadyRegistered = true;
        return result;
    }

    Serial.printf("  ❌ Register API failed: HTTP %d\n", status);
    if (responseBody.length() > 0)
        Serial.println("  ↳ " + responseBody);
    return result;
#endif
}

String pickVerifyTemplate(const RegisterResult &registration, const ProvisioningData &provisioning)
{
    String templateUrl;
    if (provisioning.sunUrlTemplate.length() > 0)
    {
        templateUrl = provisioning.sunUrlTemplate;
    }
    else if (registration.verificationUrlTemplate.length() > 0)
    {
        templateUrl = registration.verificationUrlTemplate;
    }
    else
    {
        templateUrl = buildVerifySunUrlTemplate();
    }

    // ESP32 may call backend over private LAN URL; force tag URL to public host.
    String publicPrefix = String(WEB_PROTOCOL) + String(WEB_DOMAIN);
    int verifyPathPos = templateUrl.indexOf("/api/v1/verify");
    if (verifyPathPos >= 0 && !templateUrl.startsWith(publicPrefix))
    {
        String normalized = publicPrefix + templateUrl.substring(verifyPathPos);
#if USE_NGROK_BYPASS
        if (normalized.indexOf("ngrok-skip-browser-warning=1") < 0)
        {
            normalized += (normalized.indexOf('?') >= 0) ? "&" : "?";
            normalized += "ngrok-skip-browser-warning=1";
        }
#endif
        Serial.println("  ℹ️  Normalized verify URL template to public domain");
        return normalized;
    }

    return templateUrl;
}

String normalizeTokens(String urlTemplate)
{
    urlTemplate.replace("{CMAC}", "{MAC}");
    urlTemplate.replace("uid={UID}", "u={UID}");
    urlTemplate.replace("ctr={CTR}", "c={CTR}");
    urlTemplate.replace("cmac={MAC}", "s={MAC}");
    urlTemplate.replace("cmac={CMAC}", "s={MAC}");
    return urlTemplate;
}

String buildUrlPayloadFromFullUrl(const String &fullUrl)
{
    uint8_t identifier = URI_IDENTIFIER_NONE;
    String payload;
    splitUrlForNdef(fullUrl, identifier, payload);
    return payload;
}

// ─────────────────────────────────────────────────────────────────────────
// Serial UI helpers
// ─────────────────────────────────────────────────────────────────────────

void printBoxHeader(const char *title)
{
    Serial.println("\n╔════════════════════════════════════════╗");
    Serial.printf("║ %-38s ║\n", title);
    Serial.println("╠════════════════════════════════════════╣");
}

void printBoxFooter()
{
    Serial.println("╚════════════════════════════════════════╝");
}

// ─────────────────────────────────────────────────────────────────────────
// Chip handlers
// ─────────────────────────────────────────────────────────────────────────

/**
 * Configure an NTAG213/215/216 chip (7-byte UID).
 */
void handleNTAG(uint8_t *uid, uint8_t uidLen, const String &detectedCardType)
{
    Serial.println("⚡ Configuring NTAG chip...");
    bool likelyNTAG424 = (detectedCardType == "NTAG424_DNA");

    if (likelyNTAG424)
    {
        Serial.println("  ℹ️  Skipping NTAG2xx probe for NTAG424 (ISO-DEP path)");
    }
    else
    {
        NDEFWriter::detectNTAGType(nfc);
    }

    String uidStr = uidToString(uid, uidLen);
    String fullUrl;
    uint8_t identifier = URI_IDENTIFIER_HTTPS;
    String urlPayload;

    bool type4NdefReady = false;
    if (!likelyNTAG424)
        type4NdefReady = selectType4NdefApplication();

    String resolvedChipType = "NTAG215";
    if (detectedCardType == "NTAG213" || detectedCardType == "NTAG215" || detectedCardType == "NTAG216")
        resolvedChipType = detectedCardType;
    else if (likelyNTAG424 || type4NdefReady)
        resolvedChipType = "NTAG424_DNA";

    Serial.println("  🧩 Detected card profile: " + detectedCardType);
    Serial.println("  🧩 Registration chip_type: " + resolvedChipType);

    RegisterResult registration = registerBlankTag(
        uidStr,
        resolvedChipType.c_str(),
        DEFAULT_NTAG_NAME_PREFIX,
        "esp32_ntag_flow");
    if (!registration.success)
    {
        Serial.println("  ⚠️  Registration failed, fallback to local URL writing");
    }
    else if (registration.alreadyRegistered)
    {
        Serial.println("  ℹ️  Card already registered, continue with configuration");
    }
    else
    {
        Serial.println("  ✅ Card registered on server");
    }

    ProvisioningData provisioning;
    if (resolvedChipType == "NTAG424_DNA")
    {
        if (registration.success && requestProvisioningData(uidStr, provisioning))
        {
            fullUrl = normalizeTokens(pickVerifyTemplate(registration, provisioning));
            fullUrl.replace(SUN_UID_TOKEN, uidStr);

            Serial.println("  🔐 Provisioning handshake successful");
            Serial.printf("  Key0: %s\n", provisioning.key0Hex.c_str());
            Serial.printf("  Key1: %s\n", provisioning.key1Hex.c_str());
            Serial.println("  ℹ️  Program Key 0/1 and SDM via NTAG424 APDU provisioning tool");
        }
        else
        {
            fullUrl = normalizeTokens(buildVerifySunUrlTemplate());
            fullUrl.replace(SUN_UID_TOKEN, uidStr);
            Serial.println("  ⚠️  Using local SUN URL template (no key handshake)");
        }
    }
    else
    {
        // NTAG21x does not support SUN dynamic CMAC; use plain scan flow.
        fullUrl = buildScanUrl(uidStr);
        Serial.println("  ℹ️  Non-NTAG424 card: using scan URL (no SUN/CMAC)");
    }

    splitUrlForNdef(fullUrl, identifier, urlPayload);

    Serial.printf("🔗 URL: %s\n", fullUrl.c_str());
    Serial.println("📝 Writing NDEF record...");

    bool writeOk = false;
    if (resolvedChipType == "NTAG424_DNA")
    {
        g_type4TransportUnavailable = false;

        if (!ensureSameTagPresent(uid, uidLen, 2500))
        {
            Serial.println("  ❌ Cannot reacquire same NTAG424 for ISO-DEP write");
            Serial.println("  ℹ️  Keep tag still on reader during provisioning/write phase");
            return;
        }

        Serial.println("  ℹ️  Using Type 4 APDU writer (NTAG424)");

        writeOk = writeUrlToType4Ndef(fullUrl);

        if (!writeOk)
        {
            if (g_type4TransportUnavailable)
            {
                Serial.println("  ❌ PN532 cannot establish ISO-DEP/APDU transport with this NTAG424.");
                Serial.println("  ℹ️  Use PC APDU tool to write NDEF (E104) and SDM settings for this tag.");
                return;
            }

            Serial.println("  ⚠️  NTAG424 write failed. Skip legacy NTAG2xx writes to avoid corruption.");
            Serial.println("  ℹ️  Starting professional personalization workflow...");
#if ENABLE_NTAG424_PERSONALIZER
            Ntag424Personalizer personalizer(nfc);
            Ntag424PersonalizationReport report = personalizer.runProfessionalFlow(
                uidStr,
                provisioning.key0Hex,
                provisioning.key1Hex,
                fullUrl);
            if (report.completed)
                Serial.println("  ✅ NTAG424 personalization completed.");
            else
                Serial.println("  ⚠️  NTAG424 personalization requires EV2 secure step completion.");
#else
            Serial.println("  ℹ️  Complete APDU personalization, then retry URL write.");
#endif
            return;
        }
    }
    else
    {
        Serial.println("  ℹ️  Using NTAG2xx page writer (legacy Type 2)");
        writeOk = NDEFWriter::writeToNTAG(nfc, urlPayload.c_str(), identifier);
    }

    if (writeOk)
    {
        Serial.println("✅ Chip configured successfully!");
        Serial.println("📱 Tap with your phone to test");
        Serial.println("✅ Flow complete: scanned blank card -> registered -> configured");
    }
    else
    {
        Serial.println("❌ Configuration failed!");
        Serial.println("   → Try placing the chip again");
    }
}

/**
 * Configure a MIFARE Classic chip (4-byte UID).
 */
void handleMifareClassic(uint8_t *uid, uint8_t uidLen)
{
    Serial.println("⚡ Configuring MIFARE Classic chip...");

    String uidStr = uidToString(uid, uidLen);

    RegisterResult registration = registerBlankTag(
        uidStr,
        DEFAULT_MIFARE_CHIP_TYPE,
        DEFAULT_MIFARE_NAME_PREFIX,
        "esp32_mifare_flow");

    if (!registration.success)
    {
        Serial.println("  ⚠️  Registration failed, fallback to local scan URL writing");
    }
    else if (registration.alreadyRegistered)
    {
        Serial.println("  ℹ️  Card already registered, continue with scan URL config");
    }
    else
    {
        Serial.println("  ✅ Card registered on server");
    }

    String fullUrl = buildScanUrl(uidStr);
    uint8_t identifier = URI_IDENTIFIER_HTTPS;
    String urlPayload;
    splitUrlForNdef(fullUrl, identifier, urlPayload);

    Serial.printf("🔗 URL: %s\n", fullUrl.c_str());
    Serial.println("📝 Writing NDEF record...");

    if (NDEFWriter::writeToMifareClassic(
            nfc,
            uid,
            uidLen,
            MIFARE_KEY_A,
            urlPayload.c_str(),
            identifier))
    {
        Serial.println("✅ MIFARE configured successfully!");
        Serial.println("📱 Tap with your phone to test scan page");
    }
    else
    {
        Serial.println("❌ MIFARE configuration failed!");
        Serial.println("   → Card may be locked or non-default key");
    }
}

// ─────────────────────────────────────────────────────────────────────────
// setup()
// ─────────────────────────────────────────────────────────────────────────

void setup()
{
    Serial.begin(SERIAL_BAUD);
    delay(1000);

    printBoxHeader("NFC PROVISIONER  —  MULTI CHIP");
    Serial.println("║ ESP32 + PN532 (SPI)                   ║");
    printBoxFooter();

    // ── Initialize PN532 ─────────────────────────────────────────────────
    Serial.println("\n🔧 Initializing PN532...");
    nfc.begin();

    uint32_t versiondata = nfc.getFirmwareVersion();
    if (!versiondata)
    {
        Serial.println("❌ PN532 not detected!");
        Serial.println("   Check SPI wiring:");
        Serial.printf("   SCK  → GPIO %d\n", PN532_SCK);
        Serial.printf("   MISO → GPIO %d\n", PN532_MISO);
        Serial.printf("   MOSI → GPIO %d\n", PN532_MOSI);
        Serial.printf("   SS   → GPIO %d\n", PN532_SS);
        while (true)
            delay(500);
    }

    Serial.printf("✅ PN532 firmware v%d.%d\n",
                  (versiondata >> 24) & 0xFF,
                  (versiondata >> 16) & 0xFF);
    nfc.SAMConfig();
    Serial.println("✅ PN532 ready");

    // ── Connect to WiFi (required for server registration/provisioning) ───
    Serial.println("\n🔧 Connecting to WiFi...");
    Serial.printf("   SSID: %s\n", WIFI_SSID);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

    for (int i = 0; i < 20 && WiFi.status() != WL_CONNECTED; i++)
    {
        delay(500);
        Serial.print(".");
    }
    Serial.println();

    if (WiFi.status() == WL_CONNECTED)
        Serial.printf("✅ WiFi connected  →  %s\n", WiFi.localIP().toString().c_str());
    else
        Serial.println("⚠️  WiFi failed (server provisioning will fail)");

    // ── Print active configuration ────────────────────────────────────────
    Serial.println("\n📋 Active configuration:");
    Serial.printf("   Protocol : %s\n", WEB_PROTOCOL);
    Serial.printf("   Domain   : %s\n", WEB_DOMAIN);
    Serial.printf("   Register : %s\n", buildProvisionRegisterEndpoint().c_str());
    Serial.printf("   Key API  : %s\n", buildProvisionEndpoint().c_str());
    Serial.printf("   SUN URL  : %s", buildVerifySunUrlTemplate().c_str());
    Serial.printf("\n   Scan URL : %s", buildScanUrl("{UID}").c_str());
#if USE_NGROK_BYPASS
    Serial.println();
    Serial.println("   Ngrok bypass: enabled (?ngrok-skip-browser-warning=1)");
#else
    Serial.println();
    Serial.println("   Ngrok bypass: disabled");
#endif

    Serial.println("\n════════════════════════════════════════");
    Serial.println("✅ Ready — place a chip on the reader...");
    Serial.println("════════════════════════════════════════\n");
}

// ─────────────────────────────────────────────────────────────────────────
// loop()
// ─────────────────────────────────────────────────────────────────────────

void loop()
{
    uint8_t uid[7] = {0};
    uint8_t uidLength = 0;

    bool detected = nfc.readPassiveTargetID(
        PN532_MIFARE_ISO14443A, uid, &uidLength, SCAN_TIMEOUT_MS);

    if (detected)
    {
        String uidStr = uidToString(uid, uidLength);

        // Only process each chip once per placement
        if (uidStr != lastUID)
        {
            lastUID = uidStr;

            String detectedCardType = "";
            if (uidLength == NTAG424_UID_LENGTH)
                detectedCardType = detect7ByteCardType();

            printBoxHeader("📡 CHIP DETECTED");
            Serial.printf("║ UID        : %-25s ║\n", uidStr.c_str());
            Serial.printf("║ UID length : %d bytes                    ║\n", uidLength);

            if (uidLength == NTAG424_UID_LENGTH)
            {
                char typeBuf[27];
                snprintf(typeBuf, sizeof(typeBuf), "%-26s", detectedCardType.c_str());
                Serial.printf("║ Type       : %s ║\n", typeBuf);
            }
            else if (uidLength == MIFARE_UID_LENGTH)
                Serial.println("║ Type       : MIFARE Classic           ║");
            else
                Serial.println("║ Type       : Unknown                  ║");

            printBoxFooter();

            if (uidLength == NTAG424_UID_LENGTH)
                handleNTAG(uid, uidLength, detectedCardType);
            else if (uidLength == MIFARE_UID_LENGTH)
                handleMifareClassic(uid, uidLength);
            else
            {
                Serial.println("⚠️  Unsupported chip type for current firmware");
                Serial.printf("   UID length read: %d bytes\n", uidLength);
            }

            Serial.println("════════════════════════════════════════\n");
            delay(POST_WRITE_DELAY);
        }

        cardPresent = true;
    }
    else
    {
        // Card was just removed
        if (cardPresent)
        {
            delay(CARD_REMOVAL_DELAY);

            // Double-check it's really gone
            uint8_t recheckUid[7];
            uint8_t recheckLen = 0;
            if (!nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A,
                                         recheckUid, &recheckLen, RECHECK_DELAY))
            {
                Serial.println("ℹ️  Chip removed — ready for next chip\n");
                cardPresent = false;
                lastUID = "";
            }
        }
        else
        {
            delay(50);
        }
    }
}
