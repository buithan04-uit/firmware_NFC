/*
 * ESP32 + PN532 + NTAG424 DNA SDM Provisioning Tool
 * SPDX-License-Identifier: MIT
 * Copyright (c) 2026 ShadowLord0710
 *
 * This project uses:
 * - Adafruit PN532 NTAG424 Library
 * - Arduino Core libraries
 * - References NXP NTAG424 DNA specifications
 *
 * See LICENSES.md for full attribution details
 */

#include <Arduino.h>
#include <SPI.h>
#include <Wire.h>
#include <esp_system.h>
#include <Adafruit_PN532_NTAG424.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>
#include <string.h>

#ifndef WIFI_SSID
#define WIFI_SSID "C"
#endif

#ifndef WIFI_PASSWORD
#define WIFI_PASSWORD "18102001"
#endif

#ifndef API_BASE_URL
#define API_BASE_URL "http://10.102.244.107:5002"
#endif

#ifndef PROVISION_KEYS_PATH
#define PROVISION_KEYS_PATH "/api/v1/verify/provision-keys"
#endif

#ifndef PROVISION_SAVE_KEYS_PATH
#define PROVISION_SAVE_KEYS_PATH "/api/v1/verify/provision-save-keys"
#endif

#ifndef DEVICE_API_KEY
#define DEVICE_API_KEY "1TcZkAk0aLr24dr6BcxSbRryzUYiJeDBD4-PQfJDQwk"
#endif

// ============================================================================
// CONFIG
// ============================================================================
static const bool RUN_CHANGE_KEY = true;
static const bool RUN_WRITE_DYNAMIC_URL = true;
static const bool RUN_ENABLE_SDM = true;
static const bool DUMP_FILE_SETTINGS = true;
static const bool AUTO_DETECT_AUTH_KEY = true;
static const bool NDEF_WRITE_REQUIRES_AUTH = true;
static const bool ALLOW_NDEF_WRITE_NO_AUTH_FALLBACK = true;
static const bool ALLOW_NDEF_PAYLOAD_ONLY_FALLBACK = true;
static const bool DEBUG_TRY_BASELINE_VARIANT = false;
static const char *FW_DEBUG_TAG = "SDM-1BAR-DIAG-v2";
static const uint32_t API_TIMEOUT_MS = 12000;
static const uint8_t AUTH_RETRY_ROUNDS = 3;
static const uint16_t AUTH_RETRY_DELAY_MS = 120;
static const bool REQUIRE_API_KEYS_WHEN_CONFIGURED = true;
static const bool LOG_SHOW_ALL_KEYS_EVERY_RUN = true;
static const bool SAVE_KEYS_TO_API_AFTER_PROVISION = true;
static const bool SAVE_KEYS_TO_API_REQUIRED = false;
static const bool STRICT_NDEF_READBACK_VERIFY = false;
static const bool RUN_POST_PROVISION_READ_CHECK = true;
static const bool READ_CHECK_REQUIRE_NDEF_NLEN = false;

// Dynamic URL template with placeholders. NTAG424 SDM will mirror over these.
static const char *DYNAMIC_URL_TEMPLATE =
    "https://unuseable-brysen-kittenishly.ngrok-free.dev/verify?uid=00000000000000&ctr=000000&cmac=0000000000000000";
static String gDynamicUrlRuntime = DYNAMIC_URL_TEMPLATE;

// URI identifier 0x00 means no prefix compression.
static const uint8_t URI_IDENTIFIER = 0x00;

// File number 2 is the default NDEF file on NTAG424.
static const uint8_t NDEF_FILE_NO = 0x02;

// --------------------------------------------------------------------------
// POLICY MAPPING (adjust these to your real tag policy)
// --------------------------------------------------------------------------
// FACTORY-FRESH profile (new from manufacturer):
// - All AES keys are 00..00
// - Start with key0 for admin/config operations
// - Keep key change OFF until read/write/SDM flow works
// Authentication key used to change keys.
static const uint8_t POLICY_ADMIN_KEYNO = 0;

// Authentication key used to update NDEF payload.
// Current card profile shows Write with key 0x3.
static const uint8_t POLICY_NDEF_WRITE_KEYNO = 3;

// Authentication key used to change file settings / SDM config.
// According to your tag permissions: Change = 0x0, so use key0.
static const uint8_t POLICY_FILE_SETTINGS_KEYNO = 0;

// Nibble-based access rights for file settings:
// byte1 = (RW << 4) | CAR, byte2 = (R << 4) | W
static const uint8_t POLICY_AR_RW = 0xE;
static const uint8_t POLICY_AR_CAR = 0x0;
static const uint8_t POLICY_AR_R = 0xE;
static const uint8_t POLICY_AR_W = 0xE;

// SDM access-right bytes are policy dependent. Keep as explicit bytes.
// Configure SDM MAC-related access to use key1.
static const uint8_t POLICY_SDM_AR_B1 = 0xF1;
static const uint8_t POLICY_SDM_AR_B2 = 0xE1;

// SDM options: 0xC1 enables ASCII UID mirror + Read Counter mirror.
static const uint8_t POLICY_SDM_OPTIONS = 0xC1;
static const uint8_t MAX_CONFIGURED_KEY_NO = 3;
static const uint8_t ACCESS_CONDITION_FREE = 0xE;
static const uint8_t ACCESS_CONDITION_NEVER = 0xF;
static const uint8_t ISO_WRITE_CHUNK_SIZE = 48;

// ============================================================================
// PIN CONFIG
// ============================================================================
#define PN532_SCK 18
#define PN532_MOSI 23
#define PN532_SS 5
#define PN532_MISO 19

static Adafruit_PN532 nfc(PN532_SCK, PN532_MISO, PN532_MOSI, PN532_SS);

// ============================================================================
// KEYS
// ============================================================================
// OLD = current key on tag
static const uint8_t KEY0_OLD[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

static const uint8_t KEY1_OLD[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

static const uint8_t KEY2_OLD[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

static const uint8_t KEY3_OLD[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

// NEW = target key
static uint8_t KEY0_NEW[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

static uint8_t KEY1_NEW[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

static uint8_t KEY2_NEW[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

static uint8_t KEY3_NEW[16] = {
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00};

struct AuthContext
{
    bool valid;
    uint8_t keyNo;
    uint8_t cmd;
};

enum StepState : uint8_t
{
    STEP_SKIP = 0,
    STEP_PASS = 1,
    STEP_FAIL = 2,
};

struct ProvisionSummary
{
    StepState wifi;
    StepState api;
    StepState keyChange;
    StepState ndefWrite;
    StepState sdmConfig;
    StepState readCheck;
    StepState backup;
};

static const uint8_t *getKeyByNo(uint8_t keyNo, bool useNewKeys)
{
    if (useNewKeys)
    {
        if (keyNo == 0)
        {
            return KEY0_NEW;
        }
        if (keyNo == 1)
        {
            return KEY1_NEW;
        }
        if (keyNo == 2)
        {
            return KEY2_NEW;
        }
        if (keyNo == 3)
        {
            return KEY3_NEW;
        }
        return nullptr;
    }

    if (keyNo == 0)
    {
        return KEY0_OLD;
    }
    if (keyNo == 1)
    {
        return KEY1_OLD;
    }
    if (keyNo == 2)
    {
        return KEY2_OLD;
    }
    if (keyNo == 3)
    {
        return KEY3_OLD;
    }
    return nullptr;
}

static void printHexLine(const char *label, const uint8_t *buf, size_t len)
{
    Serial.print(label);
    for (size_t i = 0; i < len; ++i)
    {
        if (buf[i] < 0x10)
        {
            Serial.print('0');
        }
        Serial.print(buf[i], HEX);
        if (i + 1 < len)
        {
            Serial.print(' ');
        }
    }
    Serial.println();
}

static void printTargetKeysSnapshot(const char *title)
{
    Serial.println();
    Serial.println(title);
    printHexLine("KEY0_NEW: ", KEY0_NEW, sizeof(KEY0_NEW));
    printHexLine("KEY1_NEW: ", KEY1_NEW, sizeof(KEY1_NEW));
    printHexLine("KEY2_NEW: ", KEY2_NEW, sizeof(KEY2_NEW));
    printHexLine("KEY3_NEW: ", KEY3_NEW, sizeof(KEY3_NEW));
}

static bool allTargetKeysAreZero()
{
    for (size_t i = 0; i < sizeof(KEY0_NEW); ++i)
    {
        if (KEY0_NEW[i] != 0 || KEY1_NEW[i] != 0 || KEY2_NEW[i] != 0 || KEY3_NEW[i] != 0)
        {
            return false;
        }
    }
    return true;
}

static const char *stepIcon(StepState state)
{
    if (state == STEP_PASS)
    {
        return "[PASS]";
    }
    if (state == STEP_FAIL)
    {
        return "[FAIL]";
    }
    return "[SKIP]";
}

static void printSummaryRow(const char *label, StepState state)
{
    Serial.print("  ");
    Serial.print(label);
    Serial.print(": ");
    Serial.println(stepIcon(state));
}

static void printProvisionSummary(const ProvisionSummary &summary, const char *result)
{
    Serial.println();
    Serial.println("=========== PROVISION SUMMARY ===========");
    printSummaryRow("WIFI", summary.wifi);
    printSummaryRow("API FETCH", summary.api);
    printSummaryRow("KEY CHANGE", summary.keyChange);
    printSummaryRow("NDEF WRITE", summary.ndefWrite);
    printSummaryRow("SDM CONFIG", summary.sdmConfig);
    printSummaryRow("READ CHECK", summary.readCheck);
    printSummaryRow("API BACKUP", summary.backup);
    Serial.print("  RESULT: ");
    Serial.println(result);
    Serial.println("=========================================");
}

static String uidToHexString(const uint8_t *uid, uint8_t uidLen)
{
    String out;
    out.reserve(uidLen * 2);
    for (uint8_t i = 0; i < uidLen; ++i)
    {
        if (uid[i] < 0x10)
        {
            out += "0";
        }
        out += String(uid[i], HEX);
    }
    out.toUpperCase();
    return out;
}

static int hexNibble(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

static bool parseHex16(const char *hex, uint8_t out[16])
{
    if (!hex)
    {
        return false;
    }

    char normalized[33];
    int n = 0;
    for (size_t i = 0; hex[i] != '\0' && n < 32; ++i)
    {
        if (hexNibble(hex[i]) >= 0)
        {
            normalized[n++] = hex[i];
        }
    }

    if (n != 32)
    {
        return false;
    }
    normalized[32] = '\0';

    for (int i = 0; i < 16; ++i)
    {
        int hi = hexNibble(normalized[i * 2]);
        int lo = hexNibble(normalized[i * 2 + 1]);
        if (hi < 0 || lo < 0)
        {
            return false;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static String bytesToHexString(const uint8_t *buf, size_t len)
{
    String out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i)
    {
        if (buf[i] < 0x10)
        {
            out += "0";
        }
        out += String(buf[i], HEX);
    }
    out.toUpperCase();
    return out;
}

static String buildKeyReference(const String &uidHex)
{
    uint8_t ref[8] = {0};
    for (size_t i = 0; i < 16; ++i)
    {
        ref[i % 8] ^= KEY0_NEW[i];
        ref[i % 8] ^= KEY1_NEW[i];
        ref[i % 8] ^= KEY2_NEW[i];
        ref[i % 8] ^= KEY3_NEW[i];
    }
    for (size_t i = 0; i < uidHex.length(); ++i)
    {
        ref[i % 8] ^= (uint8_t)uidHex[i];
    }
    return bytesToHexString(ref, sizeof(ref));
}

static bool isApiConfigured()
{
    return (strlen(API_BASE_URL) > 0) && (strlen(PROVISION_KEYS_PATH) > 0);
}

static bool isWifiConfigured()
{
    return strlen(WIFI_SSID) > 0;
}

static bool ensureWiFiConnected()
{
    if (WiFi.status() == WL_CONNECTED)
    {
        return true;
    }

    if (!isWifiConfigured())
    {
        return false;
    }

    Serial.print("WiFi connecting: ");
    Serial.println(WIFI_SSID);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

    for (int i = 0; i < 20 && WiFi.status() != WL_CONNECTED; ++i)
    {
        delay(500);
        Serial.print('.');
    }
    Serial.println();

    if (WiFi.status() == WL_CONNECTED)
    {
        Serial.print("WiFi OK: ");
        Serial.println(WiFi.localIP());
        return true;
    }

    Serial.println("WiFi failed.");
    return false;
}

static bool fetchKeysFromApi(const String &uidHex)
{
    if (!isApiConfigured())
    {
        Serial.println("API not configured, keep local keys.");
        return false;
    }
    if (strlen(DEVICE_API_KEY) == 0)
    {
        Serial.println("API key is empty. Set DEVICE_API_KEY to enable API authentication.");
        return false;
    }
    if (!ensureWiFiConnected())
    {
        return false;
    }

    HTTPClient http;
    const String endpoint = String(API_BASE_URL) + String(PROVISION_KEYS_PATH);
    if (!http.begin(endpoint))
    {
        Serial.println("API open endpoint failed.");
        return false;
    }

    DynamicJsonDocument req(256);
    req["uid"] = uidHex;
    String reqBody;
    serializeJson(req, reqBody);

    http.addHeader("Content-Type", "application/json");
    if (strlen(DEVICE_API_KEY) > 0)
    {
        http.addHeader("X-API-Key", DEVICE_API_KEY);
    }
    http.setTimeout(API_TIMEOUT_MS);

    const int status = http.POST(reqBody);
    if (status != 200)
    {
        Serial.print("API fetch failed HTTP ");
        Serial.println(status);
        String errResp = http.getString();
        if (errResp.length() > 0)
        {
            Serial.println(errResp);
        }
        http.end();
        return false;
    }

    const String resp = http.getString();
    http.end();

    DynamicJsonDocument doc(2048);
    DeserializationError err = deserializeJson(doc, resp);
    if (err)
    {
        Serial.print("API JSON parse failed: ");
        Serial.println(err.c_str());
        return false;
    }

    JsonVariantConst root = doc.as<JsonVariantConst>();
    JsonVariantConst data = doc["data"];
    JsonVariantConst src = data.isNull() ? root : data;

    const char *k0 = src["key0_hex"];
    const char *k1 = src["key1_hex"];
    const char *k2 = src["key2_hex"];
    const char *k3 = src["key3_hex"];
    const char *urlTemplate = src["dynamic_url_template"];

    if (!k0 || !k1 || !k2 || !k3)
    {
        Serial.println("API response missing key0_hex..key3_hex");
        return false;
    }

    if (!parseHex16(k0, KEY0_NEW) ||
        !parseHex16(k1, KEY1_NEW) ||
        !parseHex16(k2, KEY2_NEW) ||
        !parseHex16(k3, KEY3_NEW))
    {
        Serial.println("API keys format invalid.");
        return false;
    }

    if (urlTemplate && strlen(urlTemplate) > 0)
    {
        gDynamicUrlRuntime = String(urlTemplate);
    }
    else
    {
        gDynamicUrlRuntime = DYNAMIC_URL_TEMPLATE;
    }

    Serial.println("API sync OK: loaded 4 keys.");
    return true;
}

static bool saveProvisionedKeysToApi(const String &uidHex)
{
    if (!SAVE_KEYS_TO_API_AFTER_PROVISION)
    {
        return true;
    }
    if (!isApiConfigured())
    {
        Serial.println("Skip API backup: API not configured.");
        return !SAVE_KEYS_TO_API_REQUIRED;
    }
    if (strlen(DEVICE_API_KEY) == 0)
    {
        Serial.println("Skip API backup: API key is empty.");
        return !SAVE_KEYS_TO_API_REQUIRED;
    }
    if (!ensureWiFiConnected())
    {
        Serial.println("API backup failed: WiFi unavailable.");
        return !SAVE_KEYS_TO_API_REQUIRED;
    }

    HTTPClient http;
    const String endpoint = String(API_BASE_URL) + String(PROVISION_SAVE_KEYS_PATH);
    if (!http.begin(endpoint))
    {
        Serial.println("API backup failed: open endpoint failed.");
        return !SAVE_KEYS_TO_API_REQUIRED;
    }

    DynamicJsonDocument req(1024);
    req["uid"] = uidHex;
    req["key0_hex"] = bytesToHexString(KEY0_NEW, sizeof(KEY0_NEW));
    req["key1_hex"] = bytesToHexString(KEY1_NEW, sizeof(KEY1_NEW));
    req["key2_hex"] = bytesToHexString(KEY2_NEW, sizeof(KEY2_NEW));
    req["key3_hex"] = bytesToHexString(KEY3_NEW, sizeof(KEY3_NEW));
    req["key_ref"] = buildKeyReference(uidHex);
    req["source"] = "esp32_provision";
    req["fw_tag"] = FW_DEBUG_TAG;

    String reqBody;
    serializeJson(req, reqBody);

    http.addHeader("Content-Type", "application/json");
    if (strlen(DEVICE_API_KEY) > 0)
    {
        http.addHeader("X-API-Key", DEVICE_API_KEY);
    }
    http.setTimeout(API_TIMEOUT_MS);

    const int status = http.POST(reqBody);
    if (status != 200 && status != 201)
    {
        Serial.print("API backup failed HTTP ");
        Serial.println(status);
        String errResp = http.getString();
        if (errResp.length() > 0)
        {
            Serial.println(errResp);
        }
        http.end();
        return !SAVE_KEYS_TO_API_REQUIRED;
    }

    http.end();
    Serial.println("API backup OK.");
    return true;
}

static bool locateTag(uint8_t *uid, uint8_t *uidLength)
{
    if (!nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, uidLength))
    {
        return false;
    }

    if (!((*uidLength == 4) || (*uidLength == 7)))
    {
        Serial.println("UID length unsupported for this flow.");
        return false;
    }

    if (!nfc.ntag424_isNTAG424())
    {
        Serial.println("Tag is not NTAG424.");
        return false;
    }

    return true;
}

static bool authenticateForPolicyKey(uint8_t keyNo, bool useNewKeys,
                                     const char *reason)
{
    const uint8_t *key = getKeyByNo(keyNo, useNewKeys);
    if (!key)
    {
        Serial.println("Invalid keyNo in policy mapping.");
        return false;
    }

    Serial.print("Authenticate key");
    Serial.print(keyNo);
    Serial.print(" for ");
    Serial.println(reason);

    const uint8_t authCmdList[2] = {0x71, 0x77};
    for (uint8_t round = 0; round < AUTH_RETRY_ROUNDS; ++round)
    {
        for (size_t i = 0; i < 2; ++i)
        {
            if (nfc.ntag424_Authenticate((uint8_t *)key, keyNo, authCmdList[i]) == 1)
            {
                Serial.print("Authenticate OK with cmd 0x");
                Serial.print(authCmdList[i], HEX);
                Serial.print(" (round ");
                Serial.print((int)(round + 1));
                Serial.println(")");
                return true;
            }
        }

        if (round + 1 < AUTH_RETRY_ROUNDS)
        {
            Serial.print("Auth transient fail, retry round ");
            Serial.println((int)(round + 2));
            delay(AUTH_RETRY_DELAY_MS);
        }
    }

    Serial.println("Authenticate failed.");
    return false;
}

static AuthContext detectAuthContext(bool useNewKeys)
{
    AuthContext ctx = {false, 0, 0};
    const uint8_t authCmdList[2] = {0x71, 0x77};

    for (uint8_t keyNo = 0; keyNo < 4; ++keyNo)
    {
        const uint8_t *key = getKeyByNo(keyNo, useNewKeys);
        if (!key)
        {
            continue;
        }
        for (uint8_t round = 0; round < AUTH_RETRY_ROUNDS; ++round)
        {
            for (size_t i = 0; i < 2; ++i)
            {
                if (nfc.ntag424_Authenticate((uint8_t *)key, keyNo, authCmdList[i]) == 1)
                {
                    ctx.valid = true;
                    ctx.keyNo = keyNo;
                    ctx.cmd = authCmdList[i];
                    Serial.print("Detected auth key");
                    Serial.print(ctx.keyNo);
                    Serial.print(" cmd=0x");
                    Serial.print(ctx.cmd, HEX);
                    Serial.print(" (round ");
                    Serial.print((int)(round + 1));
                    Serial.println(")");
                    return ctx;
                }
            }

            if (round + 1 < AUTH_RETRY_ROUNDS)
            {
                delay(AUTH_RETRY_DELAY_MS);
            }
        }
    }

    Serial.println("Auto-detect auth key failed (key0..3, cmd 0x71/0x77).");
    return ctx;
}

static bool selectWorkingKeyset(bool preferredUseNewKeys,
                                bool &selectedUseNewKeys,
                                AuthContext &selectedAuth)
{
    selectedUseNewKeys = preferredUseNewKeys;
    selectedAuth = detectAuthContext(preferredUseNewKeys);
    if (selectedAuth.valid)
    {
        Serial.print("Using ");
        Serial.print(selectedUseNewKeys ? "NEW" : "OLD");
        Serial.println(" keyset (auto-detect success).");
        return true;
    }

    const bool alternateUseNewKeys = !preferredUseNewKeys;
    Serial.print("Preferred ");
    Serial.print(preferredUseNewKeys ? "NEW" : "OLD");
    Serial.println(" keyset failed. Try alternate keyset...");

    AuthContext alternateAuth = detectAuthContext(alternateUseNewKeys);
    if (alternateAuth.valid)
    {
        selectedUseNewKeys = alternateUseNewKeys;
        selectedAuth = alternateAuth;
        Serial.print("Switched to ");
        Serial.print(selectedUseNewKeys ? "NEW" : "OLD");
        Serial.println(" keyset.");
        return true;
    }

    Serial.println("Both NEW and OLD keysets failed auto-detect.");
    return false;
}

static bool authenticateForPolicyOrFallback(uint8_t policyKeyNo, bool useNewKeys,
                                            const char *reason, const AuthContext &fallback)
{
    if (authenticateForPolicyKey(policyKeyNo, useNewKeys, reason))
    {
        return true;
    }

    if (!fallback.valid || fallback.keyNo == policyKeyNo)
    {
        Serial.println("Authenticate failed.");
        return false;
    }

    Serial.print("Fallback authenticate key");
    Serial.print(fallback.keyNo);
    Serial.print(" for ");
    Serial.println(reason);

    const uint8_t *fallbackKey = getKeyByNo(fallback.keyNo, useNewKeys);
    if (!fallbackKey)
    {
        return false;
    }

    if (nfc.ntag424_Authenticate((uint8_t *)fallbackKey, fallback.keyNo, fallback.cmd) == 1)
    {
        Serial.println("Fallback authenticate OK.");
        return true;
    }

    Serial.println("Fallback authenticate failed.");
    return false;
}

static bool runChangeKeys()
{
    Serial.println("Changing keys (OLD -> NEW)...");
    bool ok = true;

    ok &= nfc.ntag424_ChangeKey((uint8_t *)KEY1_OLD, (uint8_t *)KEY1_NEW, 1);
    ok &= nfc.ntag424_ChangeKey((uint8_t *)KEY2_OLD, (uint8_t *)KEY2_NEW, 2);
    ok &= nfc.ntag424_ChangeKey((uint8_t *)KEY3_OLD, (uint8_t *)KEY3_NEW, 3);
    ok &= nfc.ntag424_ChangeKey((uint8_t *)KEY0_OLD, (uint8_t *)KEY0_NEW, 0);

    Serial.println(ok ? "ChangeKey sequence OK." : "ChangeKey sequence failed.");
    return ok;
}

static size_t buildNdefUriRecord(const char *url, uint8_t uriIdentifier,
                                 uint8_t *out, size_t outMax)
{
    // Type 4 NDEF file: [NLEN(2 bytes)] [NDEF message]
    const size_t urlLen = strlen(url);
    const size_t payloadLen = 1 + urlLen; // 1 byte URI prefix + URL string
    const size_t ndefMsgLen = 5 + urlLen; // SR URI record header + payload
    const size_t totalLen = 2 + ndefMsgLen;

    if (totalLen > outMax || ndefMsgLen > 0xFF)
    {
        return 0;
    }

    out[0] = (uint8_t)((ndefMsgLen >> 8) & 0xFF);
    out[1] = (uint8_t)(ndefMsgLen & 0xFF);

    out[2] = 0xD1; // MB=1, ME=1, SR=1, TNF=Well Known
    out[3] = 0x01; // Type Length = 1
    out[4] = (uint8_t)payloadLen;
    out[5] = 0x55; // 'U' URI RTD
    out[6] = uriIdentifier;
    memcpy(out + 7, url, urlLen);

    return totalLen;
}

static uint32_t ndefUriPayloadOffset()
{
    // NDEF layout built by buildNdefUriRecord:
    // [NLEN0][NLEN1][0xD1][TYPELEN][PAYLOADLEN][0x55][URI_ID][URL...]
    // URL text starts at offset 7.
    return 7;
}

static int findSubstrOffset(const char *haystack, const char *needle)
{
    const char *p = strstr(haystack, needle);
    if (!p)
    {
        return -1;
    }
    return (int)(p - haystack);
}

static void put24le(uint8_t *dst, uint32_t value)
{
    dst[0] = (uint8_t)(value & 0xFF);
    dst[1] = (uint8_t)((value >> 8) & 0xFF);
    dst[2] = (uint8_t)((value >> 16) & 0xFF);
}

static bool isApduStatusSuccess(const uint8_t *buf, size_t len)
{
    if (len < 2)
    {
        return false;
    }
    // NTAG424 native response status word is typically 91 00 when successful.
    return (buf[len - 2] == 0x91 && buf[len - 1] == 0x00) ||
           (buf[len - 2] == 0x90 && buf[len - 1] == 0x00);
}

static uint8_t makeAccessByte(uint8_t highNibble, uint8_t lowNibble)
{
    return (uint8_t)(((highNibble & 0x0F) << 4) | (lowNibble & 0x0F));
}

struct ParsedFileSettings
{
    bool valid;
    bool statusOk;
    uint8_t fileType;
    uint8_t fileOption;
    uint8_t ar1;
    uint8_t ar2;
};

static ParsedFileSettings parseFileSettingsBasic(const uint8_t *fs, size_t fsLen)
{
    ParsedFileSettings p = {false, false, 0, 0, 0, 0};
    if (!fs || fsLen < 6)
    {
        return p;
    }

    p.statusOk = isApduStatusSuccess(fs, fsLen);
    p.fileType = fs[0];
    p.fileOption = fs[1];
    p.ar1 = fs[2];
    p.ar2 = fs[3];
    p.valid = true;
    return p;
}

static void printParsedFileSettings(const ParsedFileSettings &p, const char *tag)
{
    Serial.print(tag);
    Serial.print(" fileType=0x");
    Serial.print(p.fileType, HEX);
    Serial.print(" fileOption=0x");
    Serial.print(p.fileOption, HEX);
    Serial.print(" ar1=0x");
    Serial.print(p.ar1, HEX);
    Serial.print(" ar2=0x");
    Serial.print(p.ar2, HEX);
    Serial.print(" SDM=");
    Serial.println((p.fileOption & 0x40) ? "ON" : "OFF");
}

static void dumpFileSettingsRaw(const char *title)
{
    uint8_t fs[64] = {0};
    const uint8_t fsLen = nfc.ntag424_GetFileSettings(
        NDEF_FILE_NO, fs, NTAG424_COMM_MODE_MAC);
    Serial.print(title);
    Serial.print(" len=");
    Serial.println(fsLen);
    if (fsLen > 0)
    {
        printHexLine("GetFileSettings: ", fs, fsLen);
        if (!isApduStatusSuccess(fs, fsLen))
        {
            Serial.println("GetFileSettings status is NOT success.");
        }
        ParsedFileSettings parsed = parseFileSettingsBasic(fs, fsLen);
        if (parsed.valid)
        {
            printParsedFileSettings(parsed, "Parsed");
        }
    }
}

struct NdefWriteAccessPolicy
{
    bool resolved;
    bool requiresAuth;
    uint8_t keyNo;
    uint8_t rawWriteNibble;
};

static NdefWriteAccessPolicy resolveNdefWritePolicy(bool useNewKeys,
                                                    const AuthContext &fallback)
{
    NdefWriteAccessPolicy out = {
        false,
        NDEF_WRITE_REQUIRES_AUTH,
        POLICY_NDEF_WRITE_KEYNO,
        0xFF};

    if (!authenticateForPolicyOrFallback(POLICY_FILE_SETTINGS_KEYNO, useNewKeys,
                                         "read NDEF write access", fallback))
    {
        Serial.println("Cannot read NDEF write access. Use configured key policy.");
        return out;
    }

    uint8_t fs[64] = {0};
    const uint8_t fsLen = nfc.ntag424_GetFileSettings(
        NDEF_FILE_NO, fs, NTAG424_COMM_MODE_MAC);
    if (!isApduStatusSuccess(fs, fsLen))
    {
        Serial.println("GetFileSettings failed. Use configured key policy.");
        if (fsLen > 0)
        {
            printHexLine("GetFileSettings (NDEF policy): ", fs, fsLen);
        }
        return out;
    }

    const ParsedFileSettings parsed = parseFileSettingsBasic(fs, fsLen);
    if (!parsed.valid)
    {
        Serial.println("GetFileSettings parse failed. Use configured key policy.");
        return out;
    }

    const uint8_t writeNibble = (uint8_t)(parsed.ar2 & 0x0F);
    out.rawWriteNibble = writeNibble;

    if (writeNibble <= MAX_CONFIGURED_KEY_NO)
    {
        out.keyNo = writeNibble;
        out.requiresAuth = true;
        out.resolved = true;
        Serial.print("NDEF write policy from card: auth with key");
        Serial.println(out.keyNo);
        return out;
    }

    if (writeNibble == ACCESS_CONDITION_FREE)
    {
        out.requiresAuth = false;
        out.resolved = true;
        Serial.println("NDEF write policy from card: FREE (W=0xE), skip auth.");
        return out;
    }

    if (writeNibble == ACCESS_CONDITION_NEVER)
    {
        out.requiresAuth = false;
        out.resolved = true;
        Serial.println("NDEF write policy from card: NEVER (W=0xF), write blocked by policy.");
        return out;
    }

    Serial.print("NDEF write nibble unsupported: 0x");
    Serial.println(writeNibble, HEX);
    Serial.println("Use configured key policy.");
    return out;
}

static size_t buildSdmFileSettingsForUrl(const char *url, uint8_t *out,
                                         size_t outMax)
{
    // Expected placeholders inside URL:
    // uid=00000000000000 (14 hex), ctr=000000 (6 hex), cmac=0000000000000000 (16 hex)
    const int uidPos = findSubstrOffset(url, "uid=");
    const int ctrPos = findSubstrOffset(url, "ctr=");
    const int cmacPos = findSubstrOffset(url, "cmac=");
    if (uidPos < 0 || ctrPos < 0 || cmacPos < 0)
    {
        return 0;
    }

    const uint32_t base = ndefUriPayloadOffset();
    const uint32_t uidOffset = base + (uint32_t)(uidPos + 4);
    const uint32_t ctrOffset = base + (uint32_t)(ctrPos + 4);
    const uint32_t cmacOffset = base + (uint32_t)(cmacPos + 5);
    const uint32_t cmacInputOffset = uidOffset;

    // This layout targets ASCII SDM with UID + ReadCounter mirroring + CMAC output.
    // Byte meaning follows NTAG424 ChangeFileSettings SDM layout.
    if (outMax < 18)
    {
        return 0;
    }

    size_t i = 0;
    out[i++] = 0x40; // FileOption: SDM enabled, plain communication
    out[i++] = makeAccessByte(POLICY_AR_RW, POLICY_AR_CAR);
    out[i++] = makeAccessByte(POLICY_AR_R, POLICY_AR_W);

    out[i++] = POLICY_SDM_OPTIONS;
    out[i++] = POLICY_SDM_AR_B1;
    out[i++] = POLICY_SDM_AR_B2;

    put24le(&out[i], uidOffset);
    i += 3;

    put24le(&out[i], ctrOffset);
    i += 3;

    put24le(&out[i], cmacInputOffset);
    i += 3;

    put24le(&out[i], cmacOffset);
    i += 3;

    return i;
}

static bool ensureIsoNdefFileSelected()
{
    static uint8_t ndefAppDfn[7] = {0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01};

    if (!nfc.ntag424_ISOSelectFileByDFN(ndefAppDfn))
    {
        Serial.println("ISOSelectFileByDFN failed.");
        return false;
    }

    if (!nfc.ntag424_ISOSelectFileById(0xE104))
    {
        Serial.println("ISOSelectFileById(E104) failed.");
        return false;
    }

    return true;
}

static bool isoUpdateBinaryChunked(uint8_t offset, const uint8_t *data, size_t len)
{
    uint8_t cla[1] = {NTAG424_COM_ISOCLA};
    uint8_t ins[1] = {NTAG424_CMD_ISOUPDATEBINARY};
    uint8_t p1[1] = {0x84};
    uint8_t p2[1] = {0x00};
    uint8_t cmdHeader[1] = {0x00};
    uint8_t result[16] = {0};
    const uint8_t maxChunk = ISO_WRITE_CHUNK_SIZE;

    if (!ensureIsoNdefFileSelected())
    {
        Serial.println("Cannot select NDEF file before ISOUpdateBinary.");
        return false;
    }

    size_t written = 0;
    while (written < len)
    {
        size_t remaining = len - written;
        uint8_t chunk = (remaining > maxChunk) ? maxChunk : (uint8_t)remaining;
        p2[0] = (uint8_t)(offset + (uint8_t)written);

        bool chunkOk = false;
        const uint8_t p1Candidates[2] = {0x84, 0x00};
        for (size_t c = 0; c < 2; ++c)
        {
            p1[0] = p1Candidates[c];
            memset(result, 0, sizeof(result));
            uint8_t respLen = nfc.ntag424_apdu_send(
                cla,
                ins,
                p1,
                p2,
                cmdHeader,
                0,
                (uint8_t *)(data + written),
                chunk,
                0,
                NTAG424_COMM_MODE_PLAIN,
                result,
                sizeof(result));

            if (respLen >= 2 && result[0] == 0x90 && result[1] == 0x00)
            {
                chunkOk = true;
                break;
            }

            if (c == 0)
            {
                // Re-select file then retry with alternate P1 value.
                ensureIsoNdefFileSelected();
            }
        }

        if (!chunkOk)
        {
            Serial.print("ISOUpdateBinary failed at offset ");
            Serial.print((int)(offset + (uint8_t)written));
            Serial.print(" SW=");
            if (result[0] < 0x10)
            {
                Serial.print('0');
            }
            Serial.print(result[0], HEX);
            Serial.print(' ');
            if (result[1] < 0x10)
            {
                Serial.print('0');
            }
            Serial.println(result[1], HEX);
            return false;
        }

        written += chunk;
    }

    return true;
}

static bool isoReadBinaryAtOffset(uint8_t offset, uint8_t *out, uint8_t len)
{
    uint8_t cla[1] = {NTAG424_COM_ISOCLA};
    uint8_t ins[1] = {NTAG424_CMD_ISOREADBINARY};
    uint8_t p1[1] = {0x00};
    uint8_t p2[1] = {offset};
    uint8_t cmdHeader[1] = {0x00};
    uint8_t cmdData[1] = {0x00};
    uint8_t result[64] = {0};

    if (!ensureIsoNdefFileSelected())
    {
        Serial.println("Cannot select NDEF file before ISOReadBinary.");
        return false;
    }

    uint8_t respLen = nfc.ntag424_apdu_send(
        cla,
        ins,
        p1,
        p2,
        cmdHeader,
        0,
        cmdData,
        0,
        len,
        NTAG424_COMM_MODE_PLAIN,
        result,
        sizeof(result));

    if (respLen < 2)
    {
        Serial.println("ISOReadBinary response too short.");
        return false;
    }

    if (!(result[respLen - 2] == 0x90 && result[respLen - 1] == 0x00))
    {
        Serial.print("ISOReadBinary failed SW=");
        if (result[respLen - 2] < 0x10)
        {
            Serial.print('0');
        }
        Serial.print(result[respLen - 2], HEX);
        Serial.print(' ');
        if (result[respLen - 1] < 0x10)
        {
            Serial.print('0');
        }
        Serial.println(result[respLen - 1], HEX);
        return false;
    }

    if ((respLen - 2) < len)
    {
        Serial.println("ISOReadBinary returned less data than requested.");
        return false;
    }

    memcpy(out, result, len);
    return true;
}

static bool writeDynamicUrlNdef(const char *url)
{
    uint8_t ndef[320] = {0};
    const size_t ndefLen = buildNdefUriRecord(url, URI_IDENTIFIER, ndef, sizeof(ndef));
    if (ndefLen == 0)
    {
        Serial.println("Failed to build NDEF payload.");
        return false;
    }

    Serial.print("Writing NDEF bytes: ");
    Serial.println((int)ndefLen);

    // Type 4 update flow: clear NLEN, write payload (without NLEN), then set NLEN.
    const uint8_t finalNlen[2] = {ndef[0], ndef[1]};
    const uint8_t nlenZero[2] = {0x00, 0x00};
    if (!isoUpdateBinaryChunked(0x00, nlenZero, sizeof(nlenZero)))
    {
        Serial.println("Failed to clear NLEN before NDEF update.");

        if (!ALLOW_NDEF_PAYLOAD_ONLY_FALLBACK)
        {
            return false;
        }

        Serial.println("Trying payload-only fallback (offset 2) because NLEN write is blocked.");
        uint8_t currentNlen[2] = {0x00, 0x00};
        if (!isoReadBinaryAtOffset(0x00, currentNlen, sizeof(currentNlen)))
        {
            Serial.println("Cannot read current NLEN for payload-only fallback.");
            return false;
        }

        if (!(currentNlen[0] == finalNlen[0] && currentNlen[1] == finalNlen[1]))
        {
            Serial.print("Payload-only fallback rejected: current NLEN differs. current=");
            if (currentNlen[0] < 0x10)
            {
                Serial.print('0');
            }
            Serial.print(currentNlen[0], HEX);
            Serial.print(' ');
            if (currentNlen[1] < 0x10)
            {
                Serial.print('0');
            }
            Serial.print(currentNlen[1], HEX);
            Serial.print(" expected=");
            if (finalNlen[0] < 0x10)
            {
                Serial.print('0');
            }
            Serial.print(finalNlen[0], HEX);
            Serial.print(' ');
            if (finalNlen[1] < 0x10)
            {
                Serial.print('0');
            }
            Serial.println(finalNlen[1], HEX);
            return false;
        }

        if (ndefLen > 2)
        {
            if (!isoUpdateBinaryChunked(0x02, ndef + 2, ndefLen - 2))
            {
                Serial.println("Payload-only fallback failed while writing NDEF payload.");
                return false;
            }
        }

        Serial.println("Payload-only fallback succeeded.");
        return true;
    }

    if (ndefLen > 2)
    {
        if (!isoUpdateBinaryChunked(0x02, ndef + 2, ndefLen - 2))
        {
            Serial.println("Failed to write NDEF payload bytes.");
            return false;
        }
    }

    if (!isoUpdateBinaryChunked(0x00, finalNlen, sizeof(finalNlen)))
    {
        Serial.println("Failed to set final NLEN.");
        return false;
    }

    uint8_t nlenVerify[2] = {0x00, 0x00};
    if (!isoReadBinaryAtOffset(0x00, nlenVerify, sizeof(nlenVerify)))
    {
        Serial.println("Failed to read back NLEN for verification.");
        if (STRICT_NDEF_READBACK_VERIFY)
        {
            return false;
        }

        Serial.println("Continue without strict readback verify.");
        return true;
    }

    if (!(nlenVerify[0] == finalNlen[0] && nlenVerify[1] == finalNlen[1]))
    {
        Serial.print("NLEN verify mismatch. expected=");
        if (finalNlen[0] < 0x10)
        {
            Serial.print('0');
        }
        Serial.print(finalNlen[0], HEX);
        Serial.print(' ');
        if (finalNlen[1] < 0x10)
        {
            Serial.print('0');
        }
        Serial.print(finalNlen[1], HEX);
        Serial.print(" got=");
        if (nlenVerify[0] < 0x10)
        {
            Serial.print('0');
        }
        Serial.print(nlenVerify[0], HEX);
        Serial.print(' ');
        if (nlenVerify[1] < 0x10)
        {
            Serial.print('0');
        }
        Serial.println(nlenVerify[1], HEX);
        if (STRICT_NDEF_READBACK_VERIFY)
        {
            return false;
        }

        Serial.println("Continue despite NLEN mismatch (non-strict verify mode).");
        return true;
    }

    return true;
}

static bool verifySdmBitAfterChange(uint8_t verifyKeyNo, bool useNewKeys,
                                    const AuthContext &fallback)
{
    // After ChangeFileSettings the session may be invalid; always re-auth.
    if (!authenticateForPolicyOrFallback(verifyKeyNo, useNewKeys,
                                         "verify GetFileSettings", fallback))
    {
        Serial.println("Re-auth before verify failed.");
        return false;
    }

    // GetFileSettings typically returns at least 9 bytes in this flow.
    uint8_t respProbe[64] = {0};
    const uint8_t verifyLen = nfc.ntag424_GetFileSettings(
        NDEF_FILE_NO, respProbe, NTAG424_COMM_MODE_MAC);
    Serial.print("Verify GetFileSettings len: ");
    Serial.println(verifyLen);
    if (verifyLen > 0)
    {
        printHexLine("Verify GetFileSettings: ", respProbe, verifyLen);
    }

    const ParsedFileSettings afterParsed = parseFileSettingsBasic(respProbe, verifyLen);
    const bool statusOk = isApduStatusSuccess(respProbe, verifyLen);
    if (afterParsed.valid)
    {
        printParsedFileSettings(afterParsed, "Parsed verify");
    }

    if (!statusOk)
    {
        Serial.println("ChangeFileSettings verify failed (status != 91 00).");
        return false;
    }

    if (!afterParsed.valid || ((afterParsed.fileOption & 0x40) == 0))
    {
        Serial.println("SDM bit verify failed: FileOption bit6 is OFF (URL will stay static 0000).");
        return false;
    }

    return true;
}

static bool enableSdmForDynamicUrl(const char *url,
                                   uint8_t verifyKeyNo,
                                   bool useNewKeys,
                                   const AuthContext &fallback)
{
    uint8_t currentFs[64] = {0};
    const uint8_t currentFsLen = nfc.ntag424_GetFileSettings(
        NDEF_FILE_NO, currentFs, NTAG424_COMM_MODE_MAC);

    uint8_t currentFileOption = 0x00;
    uint8_t currentAr1 = makeAccessByte(POLICY_AR_RW, POLICY_AR_CAR);
    uint8_t currentAr2 = makeAccessByte(POLICY_AR_R, POLICY_AR_W);

    // Typical decoded layout from GetFileSettings:
    // [FileType][FileOption][AR1][AR2][FileSize(3)] ... [SW1][SW2]
    ParsedFileSettings beforeParsed = parseFileSettingsBasic(currentFs, currentFsLen);
    if (beforeParsed.valid && beforeParsed.statusOk)
    {
        currentFileOption = beforeParsed.fileOption;
        currentAr1 = beforeParsed.ar1;
        currentAr2 = beforeParsed.ar2;
    }

    uint8_t fileSettings[24] = {0};
    const size_t fsLen = buildSdmFileSettingsForUrl(url, fileSettings, sizeof(fileSettings));
    if (fsLen == 0)
    {
        Serial.println("Failed to build SDM file settings (check URL placeholders).");
        return false;
    }

    // Keep comm mode bits and only force SDM bit. Reserved bits are kept clear.
    fileSettings[0] = (uint8_t)((currentFileOption & 0x03) | 0x40);
    fileSettings[1] = currentAr1;
    fileSettings[2] = currentAr2;

    if (DUMP_FILE_SETTINGS)
    {
        dumpFileSettingsRaw("Before ChangeFileSettings");
    }

    struct Candidate
    {
        uint8_t payload[24];
        uint8_t payloadLen;
        uint8_t commMode;
        const char *name;
    };

    uint8_t baselineNoSdm[3] = {currentFileOption, currentAr1, currentAr2};

    // Proven working payload from AN12196 / NT4H2421Gx mapping.
    // SDMOptions=C1, SDMAccessRights=F1E1, UIDOffset, CtrOffset,
    // SDMMACInputOffset=SDMMACOffset.
    uint8_t spec2B_F1E1_InputEqMac[18] = {
        (uint8_t)(0x40 | (currentFileOption & 0x03)), currentAr1, currentAr2,
        POLICY_SDM_OPTIONS, POLICY_SDM_AR_B1, POLICY_SDM_AR_B2,
        fileSettings[6], fileSettings[7], fileSettings[8],
        fileSettings[9], fileSettings[10], fileSettings[11],
        fileSettings[15], fileSettings[16], fileSettings[17],
        fileSettings[15], fileSettings[16], fileSettings[17]};

    Candidate runtimeCandidates[2] = {
        {{0}, 0, NTAG424_COMM_MODE_FULL, nullptr},
        {{0}, 0, NTAG424_COMM_MODE_FULL, nullptr}};
    size_t runtimeCandidateCount = 0;

    if (DEBUG_TRY_BASELINE_VARIANT)
    {
        memcpy(runtimeCandidates[runtimeCandidateCount].payload, baselineNoSdm, sizeof(baselineNoSdm));
        runtimeCandidates[runtimeCandidateCount].payloadLen = (uint8_t)sizeof(baselineNoSdm);
        runtimeCandidates[runtimeCandidateCount].commMode = NTAG424_COMM_MODE_FULL;
        runtimeCandidates[runtimeCandidateCount].name = "baseline no-SDM (diagnostic) + FULL";
        ++runtimeCandidateCount;
    }

    memcpy(runtimeCandidates[runtimeCandidateCount].payload, spec2B_F1E1_InputEqMac,
           sizeof(spec2B_F1E1_InputEqMac));
    runtimeCandidates[runtimeCandidateCount].payloadLen =
        (uint8_t)sizeof(spec2B_F1E1_InputEqMac);
    runtimeCandidates[runtimeCandidateCount].commMode = NTAG424_COMM_MODE_FULL;
    runtimeCandidates[runtimeCandidateCount].name =
        "spec 2B F1E1 UID+CTR+CMAC (MACInput=MACOffset) + FULL";
    ++runtimeCandidateCount;

    bool ok = false;
    for (size_t c = 0; c < runtimeCandidateCount; ++c)
    {

        Serial.print("Trying ChangeFileSettings variant: ");
        Serial.println(runtimeCandidates[c].name);
        printHexLine("FileSettings SDM: ", runtimeCandidates[c].payload,
                     runtimeCandidates[c].payloadLen);

        const uint8_t respLen = nfc.ntag424_ChangeFileSettings(
            NDEF_FILE_NO,
            runtimeCandidates[c].payload,
            runtimeCandidates[c].payloadLen,
            runtimeCandidates[c].commMode);

        Serial.print("ChangeFileSettings response len: ");
        Serial.println(respLen);

        if (verifySdmBitAfterChange(verifyKeyNo, useNewKeys, fallback))
        {
            ok = true;
            break;
        }
    }

    if (!ok)
    {
        Serial.println("All ChangeFileSettings variants failed to enable SDM.");
        if (DUMP_FILE_SETTINGS)
        {
            dumpFileSettingsRaw("After ChangeFileSettings");
        }
        return false;
    }

    if (DUMP_FILE_SETTINGS)
    {
        dumpFileSettingsRaw("After ChangeFileSettings");
    }

    return true;
}

static bool verifyReadbackWithProvisionedKeys(bool useNewKeys)
{
    Serial.print("Post-provision read check with ");
    Serial.print(useNewKeys ? "NEW" : "OLD");
    Serial.println(" keyset...");

    AuthContext fallback = detectAuthContext(useNewKeys);
    if (!fallback.valid)
    {
        Serial.println("Read check failed: cannot authenticate with active keyset.");
        return false;
    }

    if (!authenticateForPolicyOrFallback(POLICY_FILE_SETTINGS_KEYNO, useNewKeys,
                                         "post-provision read check", fallback))
    {
        Serial.println("Read check failed: auth for GetFileSettings failed.");
        return false;
    }

    uint8_t fs[64] = {0};
    const uint8_t fsLen = nfc.ntag424_GetFileSettings(
        NDEF_FILE_NO, fs, NTAG424_COMM_MODE_MAC);
    if (!isApduStatusSuccess(fs, fsLen))
    {
        Serial.println("Read check failed: GetFileSettings status not success.");
        if (fsLen > 0)
        {
            printHexLine("Read check GetFileSettings: ", fs, fsLen);
        }
        return false;
    }
    printHexLine("Read check GetFileSettings: ", fs, fsLen);

    uint8_t nlen[2] = {0x00, 0x00};
    if (!isoReadBinaryAtOffset(0x00, nlen, sizeof(nlen)))
    {
        Serial.println("Read check note: ISOReadBinary NLEN not available on this setup.");
        Serial.println("Fallback verify by authenticated GetFileSettings (MAC) again...");

        if (!authenticateForPolicyOrFallback(POLICY_FILE_SETTINGS_KEYNO, useNewKeys,
                                             "post-provision read check (fallback re-auth)", fallback))
        {
            Serial.println("Read check failed: fallback re-auth failed.");
            return false;
        }

        uint8_t fsProbe[64] = {0};
        const uint8_t fsProbeLen = nfc.ntag424_GetFileSettings(
            NDEF_FILE_NO, fsProbe, NTAG424_COMM_MODE_MAC);
        if (!isApduStatusSuccess(fsProbe, fsProbeLen))
        {
            Serial.println("Read check failed: fallback GetFileSettings status not success.");
            if (fsProbeLen > 0)
            {
                printHexLine("Read check GetFileSettings fallback: ", fsProbe, fsProbeLen);
            }
            return false;
        }

        printHexLine("Read check GetFileSettings fallback: ", fsProbe, fsProbeLen);
        if (READ_CHECK_REQUIRE_NDEF_NLEN)
        {
            Serial.println("Read check failed: NLEN read required by config.");
            return false;
        }

        Serial.println("Read check PASS: keyset valid (fallback path, NLEN optional).");
        return true;
    }
    printHexLine("Read check NLEN: ", nlen, sizeof(nlen));

    Serial.println("Read check PASS: keyset can read chip data.");
    return true;
}

void setup()
{
    Serial.begin(115200);
    while (!Serial)
    {
        delay(10);
    }

    Serial.println();
    Serial.println("=== ESP32 PN532 NTAG424 Provisioning ===");
    Serial.print("Firmware tag: ");
    Serial.println(FW_DEBUG_TAG);
    Serial.print("WiFi configured: ");
    Serial.println(isWifiConfigured() ? "YES" : "NO");
    Serial.print("API base configured: ");
    Serial.println((strlen(API_BASE_URL) > 0) ? "YES" : "NO");
    Serial.print("API key configured: ");
    Serial.println((strlen(DEVICE_API_KEY) > 0) ? "YES" : "NO");

    nfc.begin();
    uint32_t versiondata = nfc.getFirmwareVersion();
    if (!versiondata)
    {
        Serial.println("PN532 not found.");
        while (true)
        {
            delay(1000);
        }
    }

    Serial.print("PN5");
    Serial.println((versiondata >> 24) & 0xFF, HEX);
    Serial.print("Firmware: ");
    Serial.print((versiondata >> 16) & 0xFF, DEC);
    Serial.print('.');
    Serial.println((versiondata >> 8) & 0xFF, DEC);

    nfc.SAMConfig();

    if (isWifiConfigured())
    {
        ensureWiFiConnected();
    }

    Serial.println("Tap NTAG424 to start...");
}

void loop()
{
    uint8_t uid[7] = {0};
    uint8_t uidLength = 0;
    ProvisionSummary summary = {STEP_SKIP, STEP_SKIP, STEP_SKIP, STEP_SKIP, STEP_SKIP, STEP_SKIP, STEP_SKIP};

    if (!locateTag(uid, &uidLength))
    {
        delay(300);
        return;
    }

    printHexLine("Card UID: ", uid, uidLength);
    const String uidHex = uidToHexString(uid, uidLength);
    Serial.print("Card UID HEX: ");
    Serial.println(uidHex);

    if (isWifiConfigured())
    {
        summary.wifi = ensureWiFiConnected() ? STEP_PASS : STEP_FAIL;
    }

    const bool apiOk = fetchKeysFromApi(uidHex);
    if (!isApiConfigured())
    {
        summary.api = STEP_SKIP;
    }
    else
    {
        summary.api = apiOk ? STEP_PASS : STEP_FAIL;
    }

    if (isApiConfigured() && REQUIRE_API_KEYS_WHEN_CONFIGURED && !apiOk)
    {
        if (LOG_SHOW_ALL_KEYS_EVERY_RUN)
        {
            printTargetKeysSnapshot("Current target keys (API required but sync failed)");
        }
        printProvisionSummary(summary, "FAILED (API key sync)");
        delay(2000);
        return;
    }

    if (allTargetKeysAreZero())
    {
        summary.keyChange = STEP_FAIL;
        Serial.println("Target keys are all zeros. Stop provisioning to avoid invalid config.");
        printProvisionSummary(summary, "FAILED (keys not configured)");
        delay(2000);
        return;
    }

    if (LOG_SHOW_ALL_KEYS_EVERY_RUN)
    {
        if (apiOk)
        {
            printTargetKeysSnapshot("Current target keys in use (source: API)");
        }
        else
        {
            printTargetKeysSnapshot("Current target keys in use (source: local fallback)");
        }
    }

    // Prefer NEW keyset only when API keys are available, but fall back to OLD if auth fails.
    bool usingNewKeys = (!RUN_CHANGE_KEY && apiOk);
    AuthContext detectedAuth = {false, 0, 0};

    if (AUTO_DETECT_AUTH_KEY)
    {
        selectWorkingKeyset(usingNewKeys, usingNewKeys, detectedAuth);
    }

    if (RUN_CHANGE_KEY)
    {
        const bool alreadyUsingNewKeys =
            AUTO_DETECT_AUTH_KEY && detectedAuth.valid && usingNewKeys;

        if (alreadyUsingNewKeys)
        {
            summary.keyChange = STEP_SKIP;
            Serial.println("Skip key change: card already authenticates with NEW keys.");
        }
        else
        {
            if (!authenticateForPolicyOrFallback(POLICY_ADMIN_KEYNO, false, "key change", detectedAuth))
            {
                summary.keyChange = STEP_FAIL;
                printProvisionSummary(summary, "FAILED (auth for key change)");
                delay(1500);
                return;
            }
            if (!runChangeKeys())
            {
                summary.keyChange = STEP_FAIL;
                Serial.println("Stop due to key change error.");
                printProvisionSummary(summary, "FAILED (ChangeKey)");
                delay(2000);
                return;
            }
            summary.keyChange = STEP_PASS;
            usingNewKeys = true;
        }
    }
    else
    {
        summary.keyChange = STEP_SKIP;
    }

    if (RUN_WRITE_DYNAMIC_URL)
    {
        uint8_t ndefWriteKeyNo = POLICY_NDEF_WRITE_KEYNO;
        bool ndefWriteRequiresAuth = NDEF_WRITE_REQUIRES_AUTH;
        const NdefWriteAccessPolicy ndefAccess =
            resolveNdefWritePolicy(usingNewKeys, detectedAuth);

        if (ndefAccess.resolved && ndefAccess.rawWriteNibble == ACCESS_CONDITION_NEVER)
        {
            summary.ndefWrite = STEP_FAIL;
            Serial.println("NDEF write policy is NEVER (W=0xF). Stop write.");
            printProvisionSummary(summary, "FAILED (NDEF write policy NEVER)");
            delay(1500);
            return;
        }

        if (ndefAccess.resolved)
        {
            ndefWriteKeyNo = ndefAccess.keyNo;
            ndefWriteRequiresAuth = ndefAccess.requiresAuth;
        }

        bool ndefAuthed = true;
        if (ndefWriteRequiresAuth)
        {
            ndefAuthed = authenticateForPolicyOrFallback(ndefWriteKeyNo, usingNewKeys,
                                                         "NDEF update", detectedAuth);
            if (!ndefAuthed)
            {
                if (ALLOW_NDEF_WRITE_NO_AUTH_FALLBACK)
                {
                    Serial.println("NDEF auth failed. Try unauthenticated write fallback...");
                }
                else
                {
                    summary.ndefWrite = STEP_FAIL;
                    printProvisionSummary(summary, "FAILED (auth for NDEF write)");
                    delay(1500);
                    return;
                }
            }
        }

        if (!ndefWriteRequiresAuth)
        {
            Serial.println("NDEF update auth skipped by runtime access policy.");
        }

        if (!writeDynamicUrlNdef(gDynamicUrlRuntime.c_str()))
        {
            summary.ndefWrite = STEP_FAIL;
            Serial.println("Write dynamic URL failed.");
            printProvisionSummary(summary, "FAILED (NDEF write)");
            delay(2000);
            return;
        }

        summary.ndefWrite = STEP_PASS;
        if (ndefWriteRequiresAuth && !ndefAuthed)
        {
            Serial.println("Write dynamic URL OK (unauthenticated fallback path).");
        }
        else
        {
            Serial.println("Write dynamic URL OK.");
        }
    }
    else
    {
        summary.ndefWrite = STEP_SKIP;
    }

    if (RUN_ENABLE_SDM)
    {
        if (!authenticateForPolicyOrFallback(POLICY_FILE_SETTINGS_KEYNO, usingNewKeys,
                                             "ChangeFileSettings", detectedAuth))
        {
            summary.sdmConfig = STEP_FAIL;
            printProvisionSummary(summary, "FAILED (auth for SDM)");
            delay(1500);
            return;
        }
        if (!enableSdmForDynamicUrl(gDynamicUrlRuntime.c_str(),
                                    POLICY_FILE_SETTINGS_KEYNO,
                                    usingNewKeys,
                                    detectedAuth))
        {
            summary.sdmConfig = STEP_FAIL;
            Serial.println("Enable SDM failed.");
            printProvisionSummary(summary, "FAILED (SDM config)");
            delay(2000);
            return;
        }
        summary.sdmConfig = STEP_PASS;
        Serial.println("Enable SDM OK.");
    }
    else
    {
        summary.sdmConfig = STEP_SKIP;
    }

    if (RUN_POST_PROVISION_READ_CHECK)
    {
        if (!verifyReadbackWithProvisionedKeys(usingNewKeys))
        {
            summary.readCheck = STEP_FAIL;
            printProvisionSummary(summary, "FAILED (read check with provisioned keys)");
            delay(2000);
            return;
        }
        summary.readCheck = STEP_PASS;
    }
    else
    {
        summary.readCheck = STEP_SKIP;
    }

    const bool backupOk = saveProvisionedKeysToApi(uidHex);
    summary.backup = backupOk ? STEP_PASS : STEP_FAIL;
    if (!backupOk)
    {
        printProvisionSummary(summary, "FAILED (API backup)");
        delay(2000);
        return;
    }

    Serial.println("Provision flow done. Remove and tap again for a new run.");
    printProvisionSummary(summary, "SUCCESS");
    delay(3000);
}