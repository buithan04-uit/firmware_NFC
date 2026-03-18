#ifndef NTAG424_PERSONALIZER_H
#define NTAG424_PERSONALIZER_H

#include <Arduino.h>
#include <Adafruit_PN532_NTAG424.h>

struct Ntag424PersonalizationReport
{
    bool transportOk;
    bool ndefAppVisible;
    bool ccFileReadable;
    bool secureStepsExecuted;
    bool completed;
    String message;
};

class Ntag424Personalizer
{
public:
    explicit Ntag424Personalizer(Adafruit_PN532 &reader);

    Ntag424PersonalizationReport runProfessionalFlow(
        const String &uid,
        const String &key0Hex,
        const String &key1Hex,
        const String &urlTemplate);

private:
    Adafruit_PN532 &_nfc;

    bool enterIsoDepMode();
    bool sendApdu(const uint8_t *apdu, uint8_t apduLen, uint8_t *resp, uint8_t &respLen);
    bool isSuccessSw(const uint8_t *resp, uint8_t respLen) const;
    bool selectNdefApp();
    bool readCcProbe();

    void printStage(const char *title) const;
    void printApduTemplate(const char *name, const uint8_t *apdu, size_t len) const;
    void printProfessionalChecklist(const String &uid, const String &urlTemplate) const;
};

#endif
