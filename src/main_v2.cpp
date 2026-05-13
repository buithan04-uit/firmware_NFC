#include <Arduino.h>
#include <Adafruit_PN532_NTAG424.h>
#include <ArduinoJson.h>

// ================= CẤU HÌNH HỆ THỐNG =================
const char *sunVerifyBaseUrl = "http://ntag.local/verify";

// SPI Pins (Hardware SPI cho ESP32)
#define PN532_SCK 18
#define PN532_MISO 19
#define PN532_MOSI 23
#define PN532_SS 5
Adafruit_PN532 nfc(PN532_SS);

// Key mặc định Mifare Classic
uint8_t keyA[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// ================= SCAN TRACKING =================
unsigned long scanCounter = 0;
String lastUID = "";
bool cardPresent = false;
bool alreadyScanned = false;

// Forward declarations for functions used before their definitions
void runSunParserSelfTest();
void runFullTestForCard(uint8_t *uid, uint8_t uidLen);
void runProvisionForCard(uint8_t *uid, uint8_t uidLen);

// ================= DEVELOPMENT SAFETY PROFILE =================
enum SecurityProfile
{
    PROFILE_DEV = 0,
    PROFILE_STAGING = 1,
    PROFILE_PROD = 2
};

SecurityProfile activeProfile = PROFILE_DEV;
bool armDangerousOps = false;
unsigned long armTimestamp = 0;
const unsigned long armWindowMs = 30000;
bool fullTestMode = false;
bool provisionPending = false;
bool provisionDryRun = true;

enum ProvisionProfile
{
    PROV_DEV_OPEN = 0,
    PROV_STAGING_BALANCED = 1,
    PROV_PROD_LOCKED = 2
};

ProvisionProfile activeProvisionProfile = PROV_DEV_OPEN;

String provProfileToString(ProvisionProfile p)
{
    if (p == PROV_DEV_OPEN)
        return "DEV_OPEN";
    if (p == PROV_STAGING_BALANCED)
        return "STAGING_BALANCED";
    return "PROD_LOCKED";
}

String profileToString(SecurityProfile p)
{
    if (p == PROFILE_DEV)
        return "DEV";
    if (p == PROFILE_STAGING)
        return "STAGING";
    return "PROD";
}

bool isDangerousOpsAllowed()
{
    if (!armDangerousOps)
        return false;
    return (millis() - armTimestamp <= armWindowMs);
}

void printSafetyStatus()
{
    Serial.println("\n🔐 Safety Profile: " + profileToString(activeProfile));
    Serial.println(String("🔒 Dangerous Ops Armed: ") + (isDangerousOpsAllowed() ? "YES" : "NO"));
    Serial.println("   - Key change: BLOCKED in firmware test mode");
    Serial.println("   - Permanent lock: BLOCKED in firmware test mode");
    Serial.println("   - NDEF read / SUN parse: ENABLED");
}

void printSerialMenu()
{
    Serial.println("\n⌨️  Commands:");
    Serial.println("  h : help");
    Serial.println("  p : print safety profile");
    Serial.println("  1 : set profile DEV");
    Serial.println("  2 : set profile STAGING");
    Serial.println("  3 : set profile PROD");
    Serial.println("  t : run SUN parser self-test");
    Serial.println("  f : toggle FULL TEST mode (all checks on each scanned card)");
    Serial.println("  v : print provisioning status");
    Serial.println("  g : arm provisioning on next NTAG424 card");
    Serial.println("  r : toggle provisioning dry-run");
    Serial.println("  7 : provisioning profile DEV_OPEN");
    Serial.println("  8 : provisioning profile STAGING_BALANCED");
    Serial.println("  9 : provisioning profile PROD_LOCKED");
    Serial.println("  a : arm dangerous ops for 30s (simulated only)");
    Serial.println("  x : execute dangerous op dry-run");
}

void printProvisionStatus()
{
    Serial.println("\n🛠️  Provisioning Status:");
    Serial.println("   profile: " + provProfileToString(activeProvisionProfile));
    Serial.println(String("   dry-run: ") + (provisionDryRun ? "ON" : "OFF"));
    Serial.println(String("   pending: ") + (provisionPending ? "YES" : "NO"));
    Serial.println("   note: Real write operations are blocked unless dry-run OFF and profile != DEV_OPEN");
}

void setProfile(SecurityProfile p)
{
    activeProfile = p;
    armDangerousOps = false;
    Serial.println("✅ Profile set to " + profileToString(activeProfile));
    printSafetyStatus();
}

void runDangerousOpDryRun()
{
    Serial.println("\n🧨 Dangerous Operation Dry-Run");
    if (!isDangerousOpsAllowed())
    {
        Serial.println("❌ BLOCKED: Not armed or arm window expired.");
        Serial.println("💡 Run command 'a' then 'x' within 30s.");
        return;
    }

    if (activeProfile == PROFILE_DEV)
    {
        Serial.println("❌ BLOCKED: DEV profile never executes key/lock operations.");
        return;
    }

    Serial.println("⚠️  DRY-RUN ONLY: This firmware still does NOT write key/lock changes.");
    Serial.println("✅ Checkpoint passed: profile and arm guardrails are working.");
}

void handleSerialCommand()
{
    if (!Serial.available())
        return;

    char cmd = (char)Serial.read();

    if (cmd == 'h')
    {
        printSerialMenu();
        return;
    }
    if (cmd == 'p')
    {
        printSafetyStatus();
        return;
    }
    if (cmd == '1')
    {
        setProfile(PROFILE_DEV);
        return;
    }
    if (cmd == '2')
    {
        setProfile(PROFILE_STAGING);
        return;
    }
    if (cmd == '3')
    {
        setProfile(PROFILE_PROD);
        return;
    }
    if (cmd == 't')
    {
        runSunParserSelfTest();
        return;
    }
    if (cmd == 'f')
    {
        fullTestMode = !fullTestMode;
        Serial.println(String("🧪 FULL TEST mode: ") + (fullTestMode ? "ON" : "OFF"));
        return;
    }
    if (cmd == 'v')
    {
        printProvisionStatus();
        return;
    }
    if (cmd == 'g')
    {
        provisionPending = true;
        Serial.println("🛠️  Provisioning armed. Next detected NTAG424 card will run provisioning flow.");
        return;
    }
    if (cmd == 'r')
    {
        provisionDryRun = !provisionDryRun;
        Serial.println(String("🧪 Provision dry-run: ") + (provisionDryRun ? "ON" : "OFF"));
        printProvisionStatus();
        return;
    }
    if (cmd == '7')
    {
        activeProvisionProfile = PROV_DEV_OPEN;
        Serial.println("✅ Provision profile set: DEV_OPEN");
        printProvisionStatus();
        return;
    }
    if (cmd == '8')
    {
        activeProvisionProfile = PROV_STAGING_BALANCED;
        Serial.println("✅ Provision profile set: STAGING_BALANCED");
        printProvisionStatus();
        return;
    }
    if (cmd == '9')
    {
        activeProvisionProfile = PROV_PROD_LOCKED;
        Serial.println("✅ Provision profile set: PROD_LOCKED");
        printProvisionStatus();
        return;
    }
    if (cmd == 'a')
    {
        armDangerousOps = true;
        armTimestamp = millis();
        Serial.println("⚠️  Dangerous ops armed for 30 seconds (simulated mode).");
        return;
    }
    if (cmd == 'x')
    {
        runDangerousOpDryRun();
        return;
    }
}

// ================= PN532 SOFT CLEAR =================
void clearPN532Cache()
{
    delay(100);
}

String uidToHex(const uint8_t *uid, uint8_t uidLen)
{
    String uidStr = "";
    for (uint8_t i = 0; i < uidLen; i++)
    {
        if (uid[i] < 0x10)
            uidStr += "0";
        uidStr += String(uid[i], HEX);
    }
    uidStr.toUpperCase();
    return uidStr;
}

String bytesToHex(const uint8_t *data, uint16_t len)
{
    String out = "";
    for (uint16_t i = 0; i < len; i++)
    {
        if (data[i] < 0x10)
            out += "0";
        out += String(data[i], HEX);
    }
    out.toUpperCase();
    return out;
}

String mapUriPrefix(uint8_t code)
{
    if (code == 0x00)
        return "";
    if (code == 0x01)
        return "http://www.";
    if (code == 0x02)
        return "https://www.";
    if (code == 0x03)
        return "http://";
    if (code == 0x04)
        return "https://";
    return "";
}

String getQueryParam(const String &url, const String &key)
{
    int q = url.indexOf('?');
    if (q < 0)
        return "";

    String query = url.substring(q + 1);
    String token = key + "=";
    int start = query.indexOf(token);
    if (start < 0)
        return "";

    start += token.length();
    int end = query.indexOf('&', start);
    if (end < 0)
        end = query.length();

    return query.substring(start, end);
}

String buildSunVerifyLink(const String &uid, const String &piccData, const String &cmac, const String &ctr)
{
    String link = String(sunVerifyBaseUrl) + "?uid=" + uid;
    if (piccData.length() > 0)
        link += "&picc_data=" + piccData;
    if (cmac.length() > 0)
        link += "&cmac=" + cmac;
    if (ctr.length() > 0)
        link += "&ctr=" + ctr;
    link += "&src=esp32";
    return link;
}

void appendSunFieldsFromUrl(JsonObject metadata, const String &uid, const String &url)
{
    String piccData = getQueryParam(url, "picc_data");
    if (piccData.length() == 0)
        piccData = getQueryParam(url, "PICCData");

    String cmac = getQueryParam(url, "cmac");
    if (cmac.length() == 0)
        cmac = getQueryParam(url, "CMAC");

    String ctr = getQueryParam(url, "ctr");
    if (ctr.length() == 0)
        ctr = getQueryParam(url, "counter");

    metadata["sunHasPICCData"] = (piccData.length() > 0) ? "true" : "false";
    metadata["sunHasCMAC"] = (cmac.length() > 0) ? "true" : "false";
    metadata["sunHasCounter"] = (ctr.length() > 0) ? "true" : "false";

    if (piccData.length() > 0)
        metadata["sunPICCData"] = piccData;
    if (cmac.length() > 0)
        metadata["sunCMAC"] = cmac;
    if (ctr.length() > 0)
        metadata["sunCounter"] = ctr;

    metadata["sunCmacValidation"] = "VERIFY_WITH_SHARED_KEY";
    metadata["sunVerifyUrl"] = buildSunVerifyLink(uid, piccData, cmac, ctr);
    metadata["dynamicLink"] = String("https://ntag.local/scan?") +
                              "uid=" + uid +
                              "&cmac=" + cmac +
                              "&ctr=" + ctr;
}

void runSunParserSelfTest()
{
    const String sampleUrl = "https://demo.local/s?picc_data=A1B2C3D4E5F6A7B8&cmac=1122334455667788&ctr=0000002A";

    StaticJsonDocument<640> doc;
    JsonObject metadata = doc.to<JsonObject>();
    appendSunFieldsFromUrl(metadata, "DEMO_UID", sampleUrl);
    metadata["sampleSunUrl"] = sampleUrl;
    metadata["selfTest"] = "SUN_URL_PARSER";

    String out;
    serializeJsonPretty(doc, out);
    Serial.println("\n🧪 SUN Parser Self-Test:");
    Serial.println(out);
}

// ================= PN532 ISO-DEP/APDU HELPERS =================
bool sendIsoDepApdu(const uint8_t *apdu, uint8_t apduLen, uint8_t *response, uint8_t &responseLen)
{
    uint8_t rxLen = responseLen;
    if (!nfc.inDataExchange((uint8_t *)apdu, apduLen, response, &rxLen))
    {
        return false;
    }

    responseLen = rxLen;
    return true;
}

bool selectNdefType4Application()
{
    const uint8_t apduSelectNdefApp[] = {
        0x00, 0xA4, 0x04, 0x00, 0x07,
        0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01,
        0x00};

    uint8_t resp[32];
    uint8_t respLen = sizeof(resp);
    if (!sendIsoDepApdu(apduSelectNdefApp, sizeof(apduSelectNdefApp), resp, respLen))
    {
        return false;
    }

    if (respLen < 2)
        return false;

    return (resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00);
}

bool probeIsoDepByRats(String &atsHex)
{
    const uint8_t rats[] = {0xE0, 0x50};
    uint8_t resp[32] = {0};
    uint8_t respLen = sizeof(resp);

    if (!nfc.inDataExchange((uint8_t *)rats, sizeof(rats), resp, &respLen))
        return false;
    if (respLen == 0)
        return false;

    atsHex = bytesToHex(resp, respLen);
    return true;
}

bool probeDesfireFamilyGetVersion(uint8_t &statusCode)
{
    const uint8_t apduGetVersion[] = {0x90, 0x60, 0x00, 0x00, 0x00};
    uint8_t resp[32] = {0};
    uint8_t respLen = sizeof(resp);

    if (!sendIsoDepApdu(apduGetVersion, sizeof(apduGetVersion), resp, respLen))
        return false;
    if (respLen < 2)
        return false;

    uint8_t sw1 = resp[respLen - 2];
    uint8_t sw2 = resp[respLen - 1];
    statusCode = sw2;

    return (sw1 == 0x91 && (sw2 == 0xAF || sw2 == 0x00));
}

bool detectNtag424Heuristic(String &chipType, String &detectionPath)
{
    uint8_t page4[4] = {0};
    if (!nfc.ntag2xx_ReadPage(4, page4))
        return false;

    if (page4[2] == 0x83 && page4[3] == 0x00)
    {
        chipType = "NTAG424";
        detectionPath = "HEURISTIC_PAGE4_XX83_00";
        return true;
    }

    return false;
}

String mapType2SizeToChipType(uint8_t sizeByte)
{
    if (sizeByte == 0x12)
        return "NTAG213";
    if (sizeByte == 0x3E)
        return "NTAG215";
    if (sizeByte == 0x6D)
        return "NTAG216";
    return "";
}

bool detectType2ByCC(String &chipType)
{
    uint8_t page3[4] = {0};
    if (!nfc.ntag2xx_ReadPage(3, page3))
        return false;

    if (page3[0] == 0xE1 && page3[1] == 0x10)
    {
        String mapped = mapType2SizeToChipType(page3[2]);
        if (mapped.length() > 0)
        {
            chipType = mapped;
            return true;
        }
    }

    return false;
}

bool detectType2ByGetVersion(String &chipType)
{
    const uint8_t cmd[] = {0x60};
    uint8_t resp[16] = {0};
    uint8_t respLen = sizeof(resp);

    if (!nfc.inDataExchange((uint8_t *)cmd, sizeof(cmd), resp, &respLen))
        return false;
    if (respLen < 8)
        return false;

    String mapped = mapType2SizeToChipType(resp[6]);
    if (mapped.length() == 0)
        return false;

    chipType = mapped;
    return true;
}

bool detectTagType7Byte(String &chipType, String &detectionPath)
{
    if (detectType2ByCC(chipType))
    {
        detectionPath = "TYPE2_CC";
        return true;
    }

    if (detectType2ByGetVersion(chipType))
    {
        detectionPath = "TYPE2_GET_VERSION";
        return true;
    }

    String atsHex = "";
    if (probeIsoDepByRats(atsHex))
    {
        uint8_t desfireStatus = 0;
        if (probeDesfireFamilyGetVersion(desfireStatus))
        {
            chipType = "NTAG424";
            detectionPath = "TYPE4_RATS_DESFIRE_GET_VERSION";
            return true;
        }

        if (selectNdefType4Application())
        {
            chipType = "NTAG424";
            detectionPath = "TYPE4_RATS_NDEF_SELECT";
            return true;
        }

        chipType = "ISO14443_4A_GENERIC";
        detectionPath = "TYPE4_RATS_ONLY";
        return true;
    }

    if (detectNtag424Heuristic(chipType, detectionPath))
    {
        return true;
    }

    chipType = "ISO14443A_UNKNOWN";
    detectionPath = "UNDETERMINED";
    return false;
}

bool selectType4File(uint16_t fileId)
{
    uint8_t apdu[] = {0x00, 0xA4, 0x00, 0x0C, 0x02,
                      (uint8_t)(fileId >> 8), (uint8_t)(fileId & 0xFF)};
    uint8_t resp[24];
    uint8_t respLen = sizeof(resp);

    if (!sendIsoDepApdu(apdu, sizeof(apdu), resp, respLen))
        return false;
    if (respLen < 2)
        return false;

    return (resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00);
}

bool readType4Binary(uint16_t offset, uint8_t length, uint8_t *out, uint8_t &outLen)
{
    uint8_t apdu[] = {0x00, 0xB0, (uint8_t)(offset >> 8), (uint8_t)(offset & 0xFF), length};
    uint8_t resp[250] = {0};
    uint8_t respLen = sizeof(resp);

    if (!sendIsoDepApdu(apdu, sizeof(apdu), resp, respLen))
        return false;
    if (respLen < 2)
        return false;
    if (resp[respLen - 2] != 0x90 || resp[respLen - 1] != 0x00)
        return false;

    uint8_t dataLen = respLen - 2;
    for (uint8_t i = 0; i < dataLen; i++)
        out[i] = resp[i];
    outLen = dataLen;
    return true;
}

bool readType4NdefUrl(String &ndefUrl, String &diag)
{
    ndefUrl = "";
    diag = "";

    if (!selectNdefType4Application())
    {
        diag = "NDEF_APP_SELECT_FAILED";
        return false;
    }

    if (!selectType4File(0xE103))
    {
        diag = "CC_SELECT_FAILED";
        return false;
    }

    uint8_t ccData[32] = {0};
    uint8_t ccLen = 0;
    if (!readType4Binary(0x0000, 0x0F, ccData, ccLen) || ccLen < 15)
    {
        diag = "CC_READ_FAILED";
        return false;
    }

    uint16_t ndefFileId = ((uint16_t)ccData[9] << 8) | ccData[10];
    if (!selectType4File(ndefFileId))
    {
        diag = "NDEF_FILE_SELECT_FAILED";
        return false;
    }

    uint8_t lenData[8] = {0};
    uint8_t lenDataLen = 0;
    if (!readType4Binary(0x0000, 0x02, lenData, lenDataLen) || lenDataLen < 2)
    {
        diag = "NDEF_LENGTH_READ_FAILED";
        return false;
    }

    uint16_t ndefLen = ((uint16_t)lenData[0] << 8) | lenData[1];
    if (ndefLen < 5)
    {
        diag = "NDEF_EMPTY_OR_TOO_SHORT";
        return false;
    }

    uint16_t readLen = ndefLen;
    if (readLen > 220)
        readLen = 220;

    uint8_t ndefRaw[224] = {0};
    uint8_t ndefRawLen = 0;
    if (!readType4Binary(0x0002, (uint8_t)readLen, ndefRaw, ndefRawLen))
    {
        diag = "NDEF_PAYLOAD_READ_FAILED";
        return false;
    }

    // URI Record (well-known type U): D1 01 xx 55 <prefix> <uri...>
    if (ndefRawLen >= 5 && ndefRaw[0] == 0xD1 && ndefRaw[2] >= 2 && ndefRaw[3] == 0x55)
    {
        uint8_t payloadLen = ndefRaw[2];
        if (payloadLen + 3 <= ndefRawLen)
        {
            uint8_t prefixCode = ndefRaw[4];
            String url = mapUriPrefix(prefixCode);
            for (uint8_t i = 5; i < (uint8_t)(4 + payloadLen); i++)
            {
                url += (char)ndefRaw[i];
            }
            ndefUrl = url;
            diag = "NDEF_URI_OK";
            return true;
        }
    }

    diag = "NDEF_NOT_URI_RECORD";
    return false;
}

bool runProvisionApdu(const char *stepName, const uint8_t *apdu, uint8_t apduLen, bool requireIso7816Ok, JsonObject result)
{
    if (provisionDryRun)
    {
        result["mode"] = "DRY_RUN";
        result["apdu"] = bytesToHex(apdu, apduLen);
        result["status"] = "SIMULATED_PASS";
        return true;
    }

    uint8_t resp[96] = {0};
    uint8_t respLen = sizeof(resp);
    if (!sendIsoDepApdu(apdu, apduLen, resp, respLen))
    {
        result["mode"] = "REAL";
        result["status"] = "TX_FAIL";
        return false;
    }

    result["mode"] = "REAL";
    result["response"] = bytesToHex(resp, respLen);
    if (requireIso7816Ok)
    {
        if (respLen >= 2 && resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00)
        {
            result["status"] = "PASS";
            return true;
        }
        result["status"] = "SW_NOT_9000";
        return false;
    }

    result["status"] = "PASS";
    return true;
}

void runProvisionForCard(uint8_t *uid, uint8_t uidLen)
{
    String uidStr = uidToHex(uid, uidLen);

    StaticJsonDocument<4096> doc;
    JsonObject root = doc.to<JsonObject>();
    root["uid"] = uidStr;
    root["flow"] = "NTAG424_PROVISIONING";
    root["profile"] = provProfileToString(activeProvisionProfile);
    root["dryRun"] = provisionDryRun ? "true" : "false";

    String preDetectedType = "";
    String preDetectionPath = "";
    bool preDetected = false;
    if (uidLen == 7)
    {
        preDetected = detectTagType7Byte(preDetectedType, preDetectionPath);
    }
    root["preDetected"] = preDetected ? "true" : "false";
    root["preDetectedType"] = preDetectedType;
    root["preDetectionPath"] = preDetectionPath;
    if (!preDetected || preDetectedType == "ISO14443A_UNKNOWN")
    {
        root["warning"] = "Proceeding provisioning with unconfirmed card type (UID length heuristic)";
    }

    JsonObject steps = root["steps"].to<JsonObject>();
    int passCount = 0;
    int failCount = 0;

    // Step 0: Guardrails
    JsonObject s0 = steps["S0_GUARDRAILS"].to<JsonObject>();
    bool guardOk = true;
    if (!provisionDryRun && activeProvisionProfile == PROV_DEV_OPEN)
    {
        guardOk = false;
        s0["status"] = "BLOCKED";
        s0["reason"] = "Real writes are blocked in DEV_OPEN profile";
    }
    else
    {
        s0["status"] = "PASS";
    }
    if (guardOk)
        passCount++;
    else
        failCount++;

    // Step 1: Select NDEF Type 4 app
    JsonObject s1 = steps["S1_SELECT_NDEF_APP"].to<JsonObject>();
    const uint8_t apduSelectNdefApp[] = {
        0x00, 0xA4, 0x04, 0x00, 0x07,
        0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01,
        0x00};
    bool s1ok = runProvisionApdu("S1_SELECT_NDEF_APP", apduSelectNdefApp, sizeof(apduSelectNdefApp), true, s1);
    if (s1ok)
        passCount++;
    else
        failCount++;

    // Step 2: Select CC file E103 (or prepare to create in personalization tool)
    JsonObject s2 = steps["S2_SELECT_CC_E103"].to<JsonObject>();
    const uint8_t apduSelectCC[] = {0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03};
    bool s2ok = runProvisionApdu("S2_SELECT_CC_E103", apduSelectCC, sizeof(apduSelectCC), true, s2);
    if (s2ok)
        passCount++;
    else
        failCount++;

    // Step 3: Read CC header for diagnostics
    JsonObject s3 = steps["S3_READ_CC_HEADER"].to<JsonObject>();
    const uint8_t apduReadCC[] = {0x00, 0xB0, 0x00, 0x00, 0x0F};
    bool s3ok = runProvisionApdu("S3_READ_CC_HEADER", apduReadCC, sizeof(apduReadCC), true, s3);
    if (s3ok)
        passCount++;
    else
        failCount++;

    // Step 4: SUN config step placeholder (real project-specific APDU set)
    JsonObject s4 = steps["S4_CONFIG_SUN"].to<JsonObject>();
    s4["status"] = provisionDryRun ? "SIMULATED_PASS" : "MANUAL_REQUIRED";
    s4["note"] = "Configure SDM/SUN offsets, CMAC and counter policy using your approved APDU set";
    passCount++;

    // Step 5: Access rights profile
    JsonObject s5 = steps["S5_SET_ACCESS_RIGHTS"].to<JsonObject>();
    s5["status"] = provisionDryRun ? "SIMULATED_PASS" : "MANUAL_REQUIRED";
    s5["profile"] = provProfileToString(activeProvisionProfile);
    s5["note"] = "DEV_OPEN keeps read access permissive; STAGING/PROD must require authenticated access";
    passCount++;

    // Step 6: Key management policy
    JsonObject s6 = steps["S6_KEYS_POLICY"].to<JsonObject>();
    s6["status"] = "CHECKLIST";
    s6["note"] = "Rotate keys only after verification, never in first personalization run";
    passCount++;

    root["passCount"] = String(passCount);
    root["failCount"] = String(failCount);
    root["summary"] = (failCount == 0) ? "PROVISION_FLOW_OK_OR_SIMULATED" : "PROVISION_BLOCKED_OR_FAILED";
    root["nextAction"] = (failCount == 0) ? "Run FULL TEST and validate SUN URL behavior" : "Fix failed step and retry";

    String out;
    serializeJsonPretty(doc, out);
    Serial.println("\n🛠️  NTAG424 PROVISION REPORT:");
    Serial.println(out);
}

// ================= MODULE 0: COUNTER UTILITIES =================
int32_t readNTAGCounter()
{
    uint8_t page41[4];
    if (nfc.ntag2xx_ReadPage(0x29, page41))
    {
        int32_t counter = page41[0] | (page41[1] << 8) | (page41[2] << 16);
        Serial.printf("📊 NTAG Counter: %d (0x%02X%02X%02X)\n",
                      counter, page41[2], page41[1], page41[0]);
        return counter;
    }
    Serial.println("❌ Cannot read NTAG counter!");
    return -1;
}

// ================= MODULE 1: GIAO TIẾP SERVER =================
void sendToBackend(String uid, String chipType, JsonObject metadataObj)
{
    StaticJsonDocument<3072> doc;

    doc["uid"] = uid;
    doc["type"] = chipType;
    doc["name"] = "ESP32 Auto-Scan #" + String(scanCounter);

    // ⚠️ SỬA: Convert tất cả values thành string
    JsonObject metadata = doc["metadata"].to<JsonObject>();

    for (JsonPair kv : metadataObj)
    {
        // Convert mọi giá trị thành string
        if (kv.value().is<int>())
        {
            metadata[kv.key()] = String(kv.value().as<int>()); // ← SỬA
        }
        else if (kv.value().is<long>())
        {
            metadata[kv.key()] = String(kv.value().as<long>()); // ← SỬA
        }
        else if (kv.value().is<unsigned long>())
        {
            metadata[kv.key()] = String(kv.value().as<unsigned long>()); // ← SỬA
        }
        else
        {
            metadata[kv.key()] = kv.value().as<String>(); // Already string
        }
    }

    // Thêm thông tin ESP32 (đã convert sang string)
    metadata["scanNumber"] = String(scanCounter); // ← SỬA
    metadata["esp32Ip"] = "OFFLINE_MODE";
    metadata["timestamp"] = String(millis()); // ← SỬA
    metadata["transport"] = "SERIAL_ONLY";
    metadata["profile"] = profileToString(activeProfile);
    metadata["dangerousOpsArmed"] = isDangerousOpsAllowed() ? "true" : "false";

    String jsonString;
    serializeJsonPretty(doc, jsonString);

    Serial.println("\n📦 Local Feature Report (No Backend):");
    Serial.println(jsonString);
}

// ================= MODULE 2: XỬ LÝ MIFARE CLASSIC =================
void handleMifareClassic(uint8_t *uid, uint8_t uidLen)
{
    Serial.println("⚡ Handler: MIFARE CLASSIC...");
    String chipType = "MIFARE_CLASSIC"; // ← Enum value từ backend

    // ⚠️ THAY ĐỔI: Dùng JsonObject thay vì JsonDocument
    StaticJsonDocument<512> tempDoc;
    JsonObject metadata = tempDoc.to<JsonObject>();

    // 1. Xác thực Block 4
    if (nfc.mifareclassic_AuthenticateBlock(uid, uidLen, 4, 0, keyA))
    {
        Serial.println("🔑 Auth KeyA: OK");

        // 2. Đọc Block 4
        uint8_t data[16];
        if (nfc.mifareclassic_ReadDataBlock(4, data))
        {
            String hexData = "";
            bool isEmpty = true;
            for (int i = 0; i < 16; i++)
            {
                if (data[i] < 0x10)
                    hexData += "0";
                hexData += String(data[i], HEX);
                if (data[i] != 0)
                    isEmpty = false;
            }
            hexData.toUpperCase();

            metadata["readData"] = hexData; // ← camelCase
            Serial.println("📖 Block 4: " + hexData);

            // 3. Ghi nếu trống
            if (isEmpty)
            {
                Serial.println("📝 Block trống -> Ghi dữ liệu...");
                uint8_t sampleData[16] = {'H', 'P', 'T', '-', 'A', 'S', 'S', 'E', 'T', 0, 0, 0, 0, 0, 0, 0};
                if (nfc.mifareclassic_WriteDataBlock(4, sampleData))
                {
                    metadata["scanStatus"] = "WRITE_SUCCESS"; // ← camelCase
                    metadata["message"] = "Initialized New Asset";
                    Serial.println("✅ Ghi thành công!");
                }
                else
                {
                    metadata["scanStatus"] = "WRITE_FAILED";
                    Serial.println("❌ Ghi thất bại!");
                }
            }
            else
            {
                metadata["scanStatus"] = "READ_SUCCESS";
                metadata["message"] = "Existing Asset Found";
            }
        }
        else
        {
            metadata["scanStatus"] = "READ_ERROR";
            Serial.println("❌ Đọc Block 4 thất bại!");
            clearPN532Cache();
        }
    }
    else
    {
        Serial.println("❌ Auth KeyA: FAILED");
        metadata["scanStatus"] = "AUTH_FAILED";
        metadata["message"] = "Wrong Key or Locked Sector";
        clearPN532Cache();
    }

    sendToBackend(uidToHex(uid, uidLen), chipType, metadata);
}

// ================= MODULE 3: XỬ LÝ NTAG/ULTRALIGHT =================
void handleNTAG(uint8_t *uid, uint8_t uidLen, String detectedType = "")
{
    Serial.println("⚡ Handler: NTAG / ULTRALIGHT...");

    String chipType = detectedType.length() > 0 ? detectedType : "MIFARE_ULTRALIGHT";
    uint8_t page3[4];
    if (nfc.ntag2xx_ReadPage(3, page3))
    {
        String mapped = mapType2SizeToChipType(page3[2]);
        if (mapped.length() > 0)
            chipType = mapped;
        Serial.println("📖 CC Byte: 0x" + String(page3[2], HEX) + " -> " + chipType);
    }

    StaticJsonDocument<768> tempDoc;
    JsonObject metadata = tempDoc.to<JsonObject>();

    // 2. Đọc Page 4
    uint8_t data[4];
    if (nfc.ntag2xx_ReadPage(4, data))
    {
        String hexData = "";
        bool isEmpty = true;
        for (int i = 0; i < 4; i++)
        {
            if (data[i] < 0x10)
                hexData += "0";
            hexData += String(data[i], HEX);
            if (data[i] != 0)
                isEmpty = false;
        }
        hexData.toUpperCase();

        metadata["readData"] = hexData;
        Serial.println("📖 Page 4: " + hexData);

        // 3. Ghi nếu trống
        if (isEmpty)
        {
            Serial.println("📝 Page trống -> Ghi dữ liệu...");
            uint8_t sampleData[4] = {'H', 'P', 'T', '1'};
            if (nfc.ntag2xx_WritePage(4, sampleData))
            {
                metadata["scanStatus"] = "WRITE_SUCCESS";
                metadata["message"] = "Initialized New Tag";
                Serial.println("✅ Ghi thành công!");
            }
            else
            {
                metadata["scanStatus"] = "WRITE_FAILED";
                Serial.println("❌ Ghi thất bại!");
            }
        }
        else
        {
            metadata["scanStatus"] = "READ_SUCCESS";
            metadata["message"] = "Tag Already Initialized";
        }
    }
    else
    {
        metadata["scanStatus"] = "READ_ERROR";
        metadata["message"] = "Cannot read Page 4";
        Serial.println("❌ Không đọc được Page 4!");
        clearPN532Cache();
    }

    Serial.println("\n🔢 Reading NFC_CNT counter...");
    int32_t counter = readNTAGCounter();
    if (counter >= 0)
    {
        metadata["counter"] = String(counter);
        metadata["counterType"] = "NFC_CNT";
        metadata["counterInfo"] = "Auto-increments on each read (read-only)";
    }
    else
    {
        metadata["counter"] = "ERROR";
        metadata["counterType"] = "NFC_CNT";
    }

    sendToBackend(uidToHex(uid, uidLen), chipType, metadata);
}

// ================= MODULE 4: NTAG424 / SUN =================
void handleNTAG424(uint8_t *uid, uint8_t uidLen)
{
    Serial.println("⚡ Handler: NTAG424 (TYPE 4 / SUN)...");

    StaticJsonDocument<1536> tempDoc;
    JsonObject metadata = tempDoc.to<JsonObject>();
    String uidStr = uidToHex(uid, uidLen);

    metadata["protocol"] = "ISO_DEP";
    metadata["tagFamily"] = "NTAG424";
    metadata["featureSet"] = "SUN,CMAC,COUNTER,DYNAMIC_LINK";

    // Diagnostic probes to verify each feature path.
    String atsHex = "";
    bool ratsOk = probeIsoDepByRats(atsHex);
    uint8_t desfireStatus = 0;
    bool desfireGetVersionOk = probeDesfireFamilyGetVersion(desfireStatus);
    bool ndefAppSelectOk = selectNdefType4Application();
    uint8_t page4[4] = {0};
    bool page4Ok = nfc.ntag2xx_ReadPage(4, page4);

    metadata["diag_ratsOk"] = ratsOk ? "true" : "false";
    if (ratsOk)
        metadata["diag_atsHex"] = atsHex;
    metadata["diag_desfireGetVersionOk"] = desfireGetVersionOk ? "true" : "false";
    metadata["diag_desfireStatus"] = String(desfireStatus, HEX);
    metadata["diag_ndefAppSelectOk"] = ndefAppSelectOk ? "true" : "false";
    metadata["diag_page4ReadOk"] = page4Ok ? "true" : "false";
    if (page4Ok)
        metadata["diag_page4Hex"] = bytesToHex(page4, 4);

    bool likelyFactoryBlank = false;
    if (!ratsOk && !desfireGetVersionOk && !ndefAppSelectOk && page4Ok && page4[0] == 0x67 && page4[2] == 0x83 && page4[3] == 0x00)
    {
        likelyFactoryBlank = true;
    }

    String ndefUrl;
    String ndefDiag;
    bool ndefOk = readType4NdefUrl(ndefUrl, ndefDiag);

    if (!ndefOk)
    {
        metadata["scanStatus"] = "NTAG424_READ_PARTIAL";
        metadata["message"] = "Detected NTAG424 but cannot read SUN NDEF URL";
        metadata["ndefDiag"] = ndefDiag;
        metadata["sunMode"] = "UNKNOWN_OR_PROTECTED";
        metadata["sunVerification"] = "NEED_KEYS_AND_FILE_ACCESS";
        metadata["dynamicLink"] = String("https://ntag.local/scan?uid=") + uidStr;

        if (likelyFactoryBlank)
        {
            metadata["factoryBlankLikely"] = "true";
            metadata["provisioningState"] = "NOT_PERSONALIZED";
            metadata["nextAction"] = "Provision Type4 NDEF + SUN config before SUN read";
            Serial.println("🆕 This NTAG424 looks factory blank (not personalized yet).");
            Serial.println("💡 Next: provision NDEF Type 4 and SUN settings, then re-test.");
        }

        sendToBackend(uidStr, "NTAG424", metadata);
        return;
    }

    metadata["scanStatus"] = "NTAG424_SUN_URL_READ";
    metadata["sunNdefUrl"] = ndefUrl;

    appendSunFieldsFromUrl(metadata, uidStr, ndefUrl);

    sendToBackend(uidStr, "NTAG424", metadata);
}

void handleType4Generic(uint8_t *uid, uint8_t uidLen, const String &detectionPath)
{
    Serial.println("⚠️  Handler: ISO14443-4A GENERIC...");

    StaticJsonDocument<384> tempDoc;
    JsonObject metadata = tempDoc.to<JsonObject>();
    metadata["scanStatus"] = "TYPE4_DETECTED_GENERIC";
    metadata["message"] = "ISO-DEP card detected but not confirmed as NTAG424";
    metadata["detectionPath"] = detectionPath;
    sendToBackend(uidToHex(uid, uidLen), "ISO14443_4A_GENERIC", metadata);
}

void handleUnknown7ByteCard(uint8_t *uid, uint8_t uidLen, const String &detectionPath)
{
    Serial.println("⚠️  Handler: UNKNOWN ISO14443A (7-byte UID)...");

    StaticJsonDocument<384> tempDoc;
    JsonObject metadata = tempDoc.to<JsonObject>();
    metadata["scanStatus"] = "TYPE_DETECTION_FAILED";
    metadata["message"] = "Cannot determine exact chip family";
    metadata["detectionPath"] = detectionPath;
    metadata["uidLength"] = String(uidLen);
    sendToBackend(uidToHex(uid, uidLen), "ISO14443A_UNKNOWN", metadata);
}

void runFullTestForCard(uint8_t *uid, uint8_t uidLen)
{
    StaticJsonDocument<3072> doc;
    JsonObject report = doc.to<JsonObject>();

    String uidStr = uidToHex(uid, uidLen);
    report["uid"] = uidStr;
    report["uidLength"] = String(uidLen);
    report["profile"] = profileToString(activeProfile);
    report["mode"] = "FULL_TEST";

    int passCount = 0;
    int failCount = 0;

    // Detection test
    String detectedType = "";
    String detectionPath = "";
    bool detected = false;
    if (uidLen == 7)
    {
        detected = detectTagType7Byte(detectedType, detectionPath);
    }
    else if (uidLen == 4)
    {
        detected = true;
        detectedType = "MIFARE_CLASSIC";
        detectionPath = "UID_LEN_4";
    }

    report["detected"] = detected ? "true" : "false";
    report["detectedType"] = detectedType;
    report["detectionPath"] = detectionPath;
    if (detected)
        passCount++;
    else
        failCount++;

    JsonObject checks = report["checks"].to<JsonObject>();

    if (uidLen == 7)
    {
        // Type 2 checks
        String type2FromCC = "";
        bool type2CcOk = detectType2ByCC(type2FromCC);
        checks["type2_cc"] = type2CcOk ? "PASS" : "FAIL";
        if (type2CcOk)
            checks["type2_cc_type"] = type2FromCC;

        String type2FromVersion = "";
        bool type2VersionOk = detectType2ByGetVersion(type2FromVersion);
        checks["type2_get_version"] = type2VersionOk ? "PASS" : "FAIL";
        if (type2VersionOk)
            checks["type2_get_version_type"] = type2FromVersion;

        uint8_t page4[4] = {0};
        bool page4Ok = nfc.ntag2xx_ReadPage(4, page4);
        checks["type2_read_page4"] = page4Ok ? "PASS" : "FAIL";
        if (page4Ok)
            checks["type2_page4_hex"] = bytesToHex(page4, 4);

        int32_t cnt = readNTAGCounter();
        bool cntOk = cnt >= 0;
        checks["type2_counter"] = cntOk ? "PASS" : "FAIL";
        if (cntOk)
            checks["type2_counter_value"] = String(cnt);

        // Type 4 checks
        String atsHex = "";
        bool ratsOk = probeIsoDepByRats(atsHex);
        checks["type4_rats"] = ratsOk ? "PASS" : "FAIL";
        if (ratsOk)
            checks["type4_ats_hex"] = atsHex;

        uint8_t desfireStatus = 0;
        bool desfireOk = probeDesfireFamilyGetVersion(desfireStatus);
        checks["type4_desfire_get_version"] = desfireOk ? "PASS" : "FAIL";
        checks["type4_desfire_status"] = String(desfireStatus, HEX);

        bool ndefSelectOk = selectNdefType4Application();
        checks["type4_ndef_app_select"] = ndefSelectOk ? "PASS" : "FAIL";

        String ndefUrl = "";
        String ndefDiag = "";
        bool ndefReadOk = readType4NdefUrl(ndefUrl, ndefDiag);
        checks["type4_ndef_url_read"] = ndefReadOk ? "PASS" : "FAIL";
        checks["type4_ndef_diag"] = ndefDiag;

        if (ndefReadOk)
        {
            checks["type4_ndef_url"] = ndefUrl;
            JsonObject sun = checks["sun_parse"].to<JsonObject>();
            appendSunFieldsFromUrl(sun, uidStr, ndefUrl);
            passCount++;
        }
        else
        {
            failCount++;
        }

        if (ratsOk || desfireOk || ndefSelectOk)
            passCount++;
        else
            failCount++;
    }

    report["passCount"] = String(passCount);
    report["failCount"] = String(failCount);
    report["summary"] = (failCount == 0) ? "ALL_CHECKS_PASS" : "PARTIAL_PASS";

    String out;
    serializeJsonPretty(doc, out);
    Serial.println("\n🧪 FULL TEST REPORT:");
    Serial.println(out);
}

// ================= SETUP & MAIN LOOP =================
void setup()
{
    Serial.begin(115200);
    delay(1000);

    Serial.println("\n╔════════════════════════════════════════╗");
    Serial.println("║   NFC READER - FLASK BACKEND v1        ║");
    Serial.println("║          SPI MODE - UPDATED            ║");
    Serial.println("╚════════════════════════════════════════╝");

    // Khởi tạo PN532
    nfc.begin();

    uint32_t versiondata = nfc.getFirmwareVersion();
    if (!versiondata)
    {
        Serial.println("❌ PN532 Not Found!");
        while (1)
            delay(100);
    }

    Serial.print("✅ PN532: v");
    Serial.print((versiondata >> 24) & 0xFF, DEC);
    Serial.print('.');
    Serial.println((versiondata >> 16) & 0xFF, DEC);

    nfc.SAMConfig();
    Serial.println("✅ PN532 Ready");

    Serial.println("🧪 Offline Mode: SUN/CMAC/Counter/Link (no backend)");
    printSerialMenu();
    printSafetyStatus();
    printProvisionStatus();
    runSunParserSelfTest();
    Serial.println("════════════════════════════════════════\n");
}

void loop()
{
    handleSerialCommand();

    uint8_t success;
    uint8_t uid[7] = {0};
    uint8_t uidLength;

    success = nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLength, 100);

    if (success)
    {
        String uidStr = "";
        for (uint8_t i = 0; i < uidLength; i++)
        {
            if (uid[i] < 0x10)
                uidStr += "0";
            uidStr += String(uid[i], HEX);
        }
        uidStr.toUpperCase();

        bool isNewCard = (uidStr != lastUID);

        if (isNewCard || !alreadyScanned)
        {
            scanCounter++;
            lastUID = uidStr;
            alreadyScanned = true;

            Serial.println("\n╔════════════════════════════════════════╗");
            Serial.println("║         📡 CARD DETECTED               ║");
            Serial.println("╠════════════════════════════════════════╣");
            Serial.printf("║ Scan #%-4lu  %s                ║\n", scanCounter, isNewCard ? "🆕 NEW" : "🔄 RE-SCAN");
            Serial.printf("║ UID:        %-26s ║\n", uidStr.c_str());
            Serial.printf("║ UID Length: %-2d bytes                    ║\n", uidLength);
            Serial.println("╚════════════════════════════════════════╝");

            // Router
            if (uidLength == 4)
            {
                handleMifareClassic(uid, uidLength);
            }
            else if (uidLength == 7)
            {
                String detectedType = "";
                String detectionPath = "";
                bool detected = detectTagType7Byte(detectedType, detectionPath);

                Serial.println("🔎 Detection Path: " + detectionPath + " -> " + detectedType);

                if (provisionPending)
                {
                    provisionPending = false;
                    if (detectedType != "NTAG424")
                    {
                        Serial.println("⚠️  Provisioning is armed but card type is not confidently NTAG424.");
                        Serial.println("⚠️  Running provisioning flow in guarded mode for UID-7 card.");
                    }
                    runProvisionForCard(uid, uidLength);
                }

                if (fullTestMode)
                {
                    runFullTestForCard(uid, uidLength);
                    Serial.println("════════════════════════════════════════\n");
                    delay(150);
                    cardPresent = true;
                    return;
                }

                if (detectedType == "NTAG424")
                {
                    handleNTAG424(uid, uidLength);
                }
                else if (detectedType == "ISO14443_4A_GENERIC")
                {
                    handleType4Generic(uid, uidLength, detectionPath);
                }
                else if (detected)
                {
                    handleNTAG(uid, uidLength, detectedType);
                }
                else
                {
                    handleUnknown7ByteCard(uid, uidLength, detectionPath);
                }
            }
            else
            {
                Serial.println("⚠️  Unknown Card Type");
            }

            Serial.println("════════════════════════════════════════\n");
            delay(150);
        }

        cardPresent = true;
    }
    else
    {
        if (cardPresent)
        {
            delay(500);

            uint8_t recheckUid[7];
            uint8_t recheckLen;
            if (!nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, recheckUid, &recheckLen, 50))
            {
                Serial.println("ℹ️  Card removed - Ready");
                cardPresent = false;
                alreadyScanned = false;
            }
            else
            {
                cardPresent = true;
            }
        }
        else
        {
            delay(50);
        }
    }
}