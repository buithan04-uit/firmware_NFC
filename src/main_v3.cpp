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

// ================= MODULE 0: COUNTER UTILITIES =================
// Đọc NTAG Counter (NFC_CNT) - 24-bit read-only counter
int32_t readNTAGCounter()
{
    uint8_t page41[4]; // Page 0x29 (41 decimal)
    uint8_t page42[4]; // Page 0x2A (42 decimal)

    // NTAG counter layout:
    // Page 0x29: [CNT0, CNT1, CNT2, Verify]
    // Page 0x2A: [CNT0_copy, CNT1_copy, CNT2_copy, RFU]

    if (nfc.ntag2xx_ReadPage(0x29, page41))
    {
        // Extract 24-bit counter (little-endian)
        int32_t counter = page41[0] | (page41[1] << 8) | (page41[2] << 16);

        Serial.printf("📊 NTAG Counter: %d (0x%02X%02X%02X)\n",
                      counter, page41[2], page41[1], page41[0]);
        return counter;
    }
    else
    {
        Serial.println("❌ Cannot read NTAG counter!");
        return -1; // Error indicator
    }
}

// Đọc MIFARE Classic Value Block (32-bit signed integer)
int32_t readMifareValueBlock(uint8_t *uid, uint8_t uidLen, uint8_t blockNum)
{
    // Value Block format (16 bytes):
    // [Value(4), ~Value(4), Value(4), Addr, ~Addr, Addr, ~Addr]

    if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLen, blockNum, 0, keyA))
    {
        Serial.printf("❌ Cannot auth block %d for Value Block\n", blockNum);
        return -2147483648; // Return INT32_MIN on error
    }

    uint8_t data[16];
    if (nfc.mifareclassic_ReadDataBlock(blockNum, data))
    {
        // Extract 32-bit signed value (little-endian)
        int32_t value = data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24);

        // Verify Value Block integrity
        int32_t valueInv = data[4] | (data[5] << 8) | (data[6] << 16) | (data[7] << 24);
        int32_t valueCopy = data[8] | (data[9] << 8) | (data[10] << 16) | (data[11] << 24);

        if (value == valueCopy && value == ~valueInv)
        {
            Serial.printf("📊 MIFARE Value Block %d: %d\n", blockNum, value);
            return value;
        }
        else
        {
            Serial.printf("⚠️  Block %d is not a valid Value Block!\n", blockNum);
            Serial.println("💡 Use normal data block or initialize as Value Block first");
            return -2147483647; // Return INT32_MIN+1 for invalid format
        }
    }
    else
    {
        Serial.printf("❌ Cannot read block %d\n", blockNum);
        return -2147483648;
    }
}

// Khởi tạo MIFARE Classic Value Block (format block với counter = 0)
bool initMifareValueBlock(uint8_t *uid, uint8_t uidLen, uint8_t blockNum, int32_t initialValue)
{
    // Value Block format (16 bytes):
    // [Value(4), ~Value(4), Value(4), Addr, ~Addr, Addr, ~Addr]

    if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLen, blockNum, 0, keyA))
    {
        Serial.printf("❌ Cannot auth block %d for init\n", blockNum);
        return false;
    }

    uint8_t data[16];

    // Bytes 0-3: Value (little-endian)
    data[0] = initialValue & 0xFF;
    data[1] = (initialValue >> 8) & 0xFF;
    data[2] = (initialValue >> 16) & 0xFF;
    data[3] = (initialValue >> 24) & 0xFF;

    // Bytes 4-7: ~Value (bitwise NOT)
    int32_t invValue = ~initialValue;
    data[4] = invValue & 0xFF;
    data[5] = (invValue >> 8) & 0xFF;
    data[6] = (invValue >> 16) & 0xFF;
    data[7] = (invValue >> 24) & 0xFF;

    // Bytes 8-11: Value copy
    data[8] = data[0];
    data[9] = data[1];
    data[10] = data[2];
    data[11] = data[3];

    // Bytes 12-15: Address and ~Address (use block number)
    data[12] = blockNum;
    data[13] = ~blockNum;
    data[14] = blockNum;
    data[15] = ~blockNum;

    if (nfc.mifareclassic_WriteDataBlock(blockNum, data))
    {
        Serial.printf("✅ Block %d initialized as Value Block (counter = %d)\n", blockNum, initialValue);
        return true;
    }
    else
    {
        Serial.printf("❌ Failed to write Value Block to block %d\n", blockNum);
        return false;
    }
}

// Tăng giá trị MIFARE Classic Value Block
bool incrementMifareValueBlock(uint8_t *uid, uint8_t uidLen, uint8_t blockNum, int32_t delta)
{
    if (!nfc.mifareclassic_AuthenticateBlock(uid, uidLen, blockNum, 0, keyA))
    {
        Serial.printf("❌ Cannot auth block %d for increment\n", blockNum);
        return false;
    }

    // Đọc giá trị hiện tại
    int32_t currentValue = readMifareValueBlock(uid, uidLen, blockNum);
    if (currentValue <= -2147483647)
    {
        Serial.println("❌ Cannot read current value for increment");
        return false;
    }

    // Tính giá trị mới
    int32_t newValue = currentValue + delta;

    // Ghi lại Value Block với giá trị mới
    return initMifareValueBlock(uid, uidLen, blockNum, newValue);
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

    // 4. Đọc/Khởi tạo/Tăng Value Block Counter (Block 5)
    Serial.println("\n🔢 Reading counter from Value Block...");
    int32_t counter = readMifareValueBlock(uid, uidLen, 5);

    if (counter >= 0)
    {
        // Value Block đã tồn tại -> Tăng counter lên 1
        Serial.printf("✅ Current counter: %d -> Incrementing...\n", counter);
        if (incrementMifareValueBlock(uid, uidLen, 5, 1))
        {
            metadata["counter"] = String(counter + 1);
            metadata["counterType"] = "VALUE_BLOCK";
            metadata["counterBlock"] = "5";
            metadata["counterAction"] = "INCREMENTED";
            Serial.printf("✅ Counter updated: %d -> %d\n", counter, counter + 1);
        }
        else
        {
            metadata["counter"] = String(counter);
            metadata["counterType"] = "VALUE_BLOCK";
            metadata["counterAction"] = "INCREMENT_FAILED";
        }
    }
    else if (counter == -2147483647)
    {
        // Block 5 chưa phải Value Block -> Khởi tạo với counter = 0
        Serial.println("📝 Block 5 not initialized -> Formatting as Value Block...");
        if (initMifareValueBlock(uid, uidLen, 5, 0))
        {
            metadata["counter"] = "0";
            metadata["counterType"] = "VALUE_BLOCK";
            metadata["counterBlock"] = "5";
            metadata["counterAction"] = "INITIALIZED";
            Serial.println("✅ Value Block created with counter = 0");
        }
        else
        {
            metadata["counter"] = "INIT_FAILED";
            metadata["counterType"] = "VALUE_BLOCK";
            metadata["message"] = "Cannot initialize Value Block";
        }
    }
    else
    {
        // Lỗi đọc block
        metadata["counter"] = "ERROR";
        metadata["counterType"] = "VALUE_BLOCK";
        metadata["message"] = "Cannot read block 5";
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

    // 4. Đọc NFC Counter (NFC_CNT) - chỉ NTAG có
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
        metadata["message"] = "Cannot read NFC counter";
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