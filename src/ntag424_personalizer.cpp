#include "ntag424_personalizer.h"

Ntag424Personalizer::Ntag424Personalizer(Adafruit_PN532 &reader)
    : _nfc(reader)
{
}

bool Ntag424Personalizer::enterIsoDepMode()
{
    const uint8_t rats[] = {0xE0, 0x50};
    uint8_t ats[32] = {0};
    uint8_t atsLen = sizeof(ats);

    if (!_nfc.inDataExchange((uint8_t *)rats, sizeof(rats), ats, &atsLen))
    {
        Serial.println("  ⚠️  [NTAG424 Personalizer] ISO-DEP activation (RATS) failed");
        return false;
    }

    Serial.printf("  ℹ️  [NTAG424 Personalizer] ISO-DEP activated (ATS len=%u)\n", atsLen);
    return true;
}

bool Ntag424Personalizer::sendApdu(const uint8_t *apdu, uint8_t apduLen, uint8_t *resp, uint8_t &respLen)
{
    // Retry APDU transport to reduce transient PN532 exchange failures.
    for (int attempt = 0; attempt < 3; attempt++)
    {
        uint8_t rxLen = respLen;
        if (_nfc.inDataExchange((uint8_t *)apdu, apduLen, resp, &rxLen))
        {
            respLen = rxLen;
            return true;
        }

        if (attempt == 0)
            enterIsoDepMode();

        delay(8);
    }
    return false;
}

bool Ntag424Personalizer::isSuccessSw(const uint8_t *resp, uint8_t respLen) const
{
    return respLen >= 2 && resp[respLen - 2] == 0x90 && resp[respLen - 1] == 0x00;
}

void Ntag424Personalizer::printStage(const char *title) const
{
    Serial.println();
    Serial.println("  ─────────────────────────────────────");
    Serial.printf("  [NTAG424 Personalizer] %s\n", title);
    Serial.println("  ─────────────────────────────────────");
}

void Ntag424Personalizer::printApduTemplate(const char *name, const uint8_t *apdu, size_t len) const
{
    Serial.printf("  • %s: ", name);
    for (size_t i = 0; i < len; i++)
    {
        if (apdu[i] < 0x10)
            Serial.print("0");
        Serial.print(apdu[i], HEX);
        if (i + 1 < len)
            Serial.print(" ");
    }
    Serial.println();
}

bool Ntag424Personalizer::selectNdefApp()
{
    const uint8_t selectNdef[] = {
        0x00, 0xA4, 0x04, 0x00, 0x07,
        0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01,
        0x00};

    uint8_t resp[48] = {0};
    uint8_t respLen = sizeof(resp);

    if (!sendApdu(selectNdef, sizeof(selectNdef), resp, respLen))
        return false;

    return isSuccessSw(resp, respLen);
}

bool Ntag424Personalizer::readCcProbe()
{
    const uint8_t selectCc[] = {0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03};
    uint8_t resp[32] = {0};
    uint8_t respLen = sizeof(resp);

    if (!sendApdu(selectCc, sizeof(selectCc), resp, respLen) || !isSuccessSw(resp, respLen))
        return false;

    const uint8_t readCc[] = {0x00, 0xB0, 0x00, 0x00, 0x0F};
    respLen = sizeof(resp);
    if (!sendApdu(readCc, sizeof(readCc), resp, respLen) || !isSuccessSw(resp, respLen))
        return false;

    return respLen >= 17;
}

void Ntag424Personalizer::printProfessionalChecklist(const String &uid, const String &urlTemplate) const
{
    printStage("Professional APDU Checklist (EV2 secure steps)");

    Serial.println("  This tag still requires EV2 secure personalization.");
    Serial.println("  Execute these steps in your APDU-capable NTAG424 tool:");
    Serial.println("  1) AuthenticateEV2First with transport key");
    Serial.println("  2) Create/select application for NDEF + SDM");
    Serial.println("  3) Create CC file and NDEF file");
    Serial.println("  4) ChangeFileSettings: enable SDM + mirror offsets (u/c/s)");
    Serial.println("  5) ChangeKey (Key0 admin, Key1 SUN MAC)");
    Serial.println("  6) Write NDEF URI template and set public read access");

    Serial.println();
    Serial.println("  Context to copy into your tool:");
    Serial.printf("  - UID: %s\n", uid.c_str());
    Serial.printf("  - URL Template: %s\n", urlTemplate.c_str());

    // APDU templates that are safe to run without secure messaging.
    const uint8_t selectNdef[] = {
        0x00, 0xA4, 0x04, 0x00, 0x07,
        0xD2, 0x76, 0x00, 0x00, 0x85, 0x01, 0x01,
        0x00};
    const uint8_t selectCc[] = {0x00, 0xA4, 0x00, 0x0C, 0x02, 0xE1, 0x03};
    const uint8_t readCc[] = {0x00, 0xB0, 0x00, 0x00, 0x0F};

    printApduTemplate("Select NDEF App", selectNdef, sizeof(selectNdef));
    printApduTemplate("Select CC File", selectCc, sizeof(selectCc));
    printApduTemplate("Read CC Header", readCc, sizeof(readCc));
}

Ntag424PersonalizationReport Ntag424Personalizer::runProfessionalFlow(
    const String &uid,
    const String &key0Hex,
    const String &key1Hex,
    const String &urlTemplate)
{
    Ntag424PersonalizationReport report = {};
    report.transportOk = true;
    report.ndefAppVisible = false;
    report.ccFileReadable = false;
    report.secureStepsExecuted = false;
    report.completed = false;

    printStage("Phase 1 - Probe Type 4 NDEF availability");
    report.ndefAppVisible = selectNdefApp();

    if (!report.ndefAppVisible)
    {
        report.message = "NDEF app not visible";
        Serial.println("  ❌ NDEF app not visible on this NTAG424 state");
        Serial.println("  ℹ️  This is expected for blank/unpersonalized cards");
        printProfessionalChecklist(uid, urlTemplate);
        return report;
    }

    report.ccFileReadable = readCcProbe();
    if (!report.ccFileReadable)
    {
        report.message = "CC file not readable";
        Serial.println("  ❌ NDEF app is visible but CC file is not readable");
        printProfessionalChecklist(uid, urlTemplate);
        return report;
    }

    printStage("Phase 2 - Secure EV2 personalization");
    Serial.println("  ⚠️  Secure EV2 command flow is scaffolded but not auto-executed yet.");
    Serial.println("  ⚠️  Reason: requires authenticated session ENC/MAC wrapping.");
    Serial.println("  ✅ Keys and URL already fetched from backend for this card.");
    Serial.printf("  - Key0 len: %d hex chars\n", key0Hex.length());
    Serial.printf("  - Key1 len: %d hex chars\n", key1Hex.length());

    printProfessionalChecklist(uid, urlTemplate);

    report.secureStepsExecuted = false;
    report.completed = false;
    report.message = "Awaiting EV2 secure step implementation";
    return report;
}
