#include <Arduino.h>
#include <Adafruit_PN532.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

// ================= CẤU HÌNH HỆ THỐNG =================
const char *ssid = "C";
const char *password = "18102001";

// ⚠️ CẬP NHẬT: Endpoint mới theo Flask API v1
const char *serverUrl = "http://10.102.244.107:5002/api/v1/nfc-chips";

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

// ================= PN532 SOFT CLEAR =================
void clearPN532Cache()
{
    delay(100);
}

// ================= MODULE 1: GIAO TIẾP SERVER =================
void sendToBackend(String uid, String chipType, JsonObject metadataObj)
{
    if (WiFi.status() != WL_CONNECTED)
    {
        Serial.println("❌ WiFi Disconnected!");
        return;
    }

    HTTPClient http;
    http.begin(serverUrl);
    http.addHeader("Content-Type", "application/json");

    JsonDocument doc;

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
    metadata["esp32Ip"] = WiFi.localIP().toString();
    metadata["timestamp"] = String(millis()); // ← SỬA

    String jsonString;
    serializeJsonPretty(doc, jsonString);

    Serial.println("\n🌐 Sending to Backend:");
    Serial.println(jsonString);

    int httpCode = http.POST(jsonString);

    if (httpCode > 0)
    {
        String response = http.getString();
        Serial.printf("✅ Server Response (%d):\n", httpCode);

        JsonDocument resDoc;
        DeserializationError err = deserializeJson(resDoc, response);
        if (!err)
        {
            String out;
            serializeJsonPretty(resDoc, out);
            Serial.println("📨 Backend Response:");
            Serial.println(out);

            if (httpCode == 409)
            {
                Serial.println("⚠️  Chip already exists (duplicate UID)");
            }
            else if (httpCode == 400 || httpCode == 422)
            {
                Serial.println("⚠️  Validation error - check data format");
            }
            else if (httpCode == 201)
            {
                Serial.println("✅ Chip registered successfully!");
            }
        }
        else
        {
            Serial.println("❌ JSON parse failed!");
            Serial.println(response);
        }
    }
    else
    {
        Serial.printf("❌ HTTP Error: %d\n", httpCode);
    }
    http.end();
}

// ================= MODULE 2: XỬ LÝ MIFARE CLASSIC =================
void handleMifareClassic(uint8_t *uid, uint8_t uidLen)
{
    Serial.println("⚡ Handler: MIFARE CLASSIC...");
    String chipType = "MIFARE_CLASSIC"; // ← Enum value từ backend

    // ⚠️ THAY ĐỔI: Dùng JsonObject thay vì JsonDocument
    JsonDocument tempDoc;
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

    // Tạo UID string
    String uidStr = "";
    for (int i = 0; i < uidLen; i++)
    {
        if (uid[i] < 0x10)
            uidStr += "0";
        uidStr += String(uid[i], HEX);
    }
    uidStr.toUpperCase();

    // Gửi lên backend
    sendToBackend(uidStr, chipType, metadata);
}

// ================= MODULE 3: XỬ LÝ NTAG/ULTRALIGHT =================
void handleNTAG(uint8_t *uid, uint8_t uidLen)
{
    Serial.println("⚡ Handler: NTAG / ULTRALIGHT...");

    // 1. Detect loại NTAG chi tiết
    String chipType = "MIFARE_ULTRALIGHT"; // ← Default
    uint8_t page3[4];
    if (nfc.ntag2xx_ReadPage(3, page3))
    {
        if (page3[2] == 0x12)
            chipType = "NTAG213";
        else if (page3[2] == 0x3E)
            chipType = "NTAG215";
        else if (page3[2] == 0x6D)
            chipType = "NTAG216";
        Serial.println("📖 CC Byte: 0x" + String(page3[2], HEX) + " -> " + chipType);
    }

    JsonDocument tempDoc;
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

    // Tạo UID string
    String uidStr = "";
    for (int i = 0; i < uidLen; i++)
    {
        if (uid[i] < 0x10)
            uidStr += "0";
        uidStr += String(uid[i], HEX);
    }
    uidStr.toUpperCase();

    sendToBackend(uidStr, chipType, metadata);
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

    // Kết nối WiFi
    WiFi.begin(ssid, password);
    Serial.print("🔄 WiFi Connecting");
    while (WiFi.status() != WL_CONNECTED)
    {
        delay(500);
        Serial.print(".");
    }
    Serial.println("\n✅ WiFi: " + WiFi.localIP().toString());
    Serial.println("🌐 API: " + String(serverUrl));
    Serial.println("════════════════════════════════════════\n");
}

void loop()
{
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
                handleNTAG(uid, uidLength);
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