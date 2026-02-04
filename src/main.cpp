#include <Arduino.h>
#include <Adafruit_PN532.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <ArduinoJson.h>

// ================= CẤU HÌNH HỆ THỐNG =================
const char *ssid = "C";
const char *password = "18102001";
const char *serverUrl = "http://10.102.244.107:5000/api/esp32/scan";

// SPI Pins (Hardware SPI cho ESP32)
#define PN532_SCK 18
#define PN532_MISO 19
#define PN532_MOSI 23
#define PN532_SS 5
Adafruit_PN532 nfc(PN532_SS); // SPI mode

// Key mặc định Mifare Classic (Factory Default)
uint8_t keyA[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// ================= SCAN TRACKING =================
unsigned long scanCounter = 0; // Tổng số lần quét
String lastUID = "";           // UID cuối cùng để detect thẻ mới
bool cardPresent = false;      // Cờ theo dõi thẻ còn ở trên module không
bool alreadyScanned = false;   // Cờ đánh dấu đã quét thẻ này chưa

// ================= PN532 SOFT CLEAR =================
void clearPN532Cache()
{
  // Soft clear - chỉ delay để clear cache, không reset
  delay(100);
}

// ================= MODULE 1: GIAO TIẾP SERVER =================
void sendToBackend(String uid, String type, String status, JsonDocument &payloadDoc)
{
  if (WiFi.status() != WL_CONNECTED)
  {
    Serial.println("❌ WiFi Disconnected!");
    return;
  }

  HTTPClient http;
  http.begin(serverUrl);
  http.addHeader("Content-Type", "application/json");

  // Đóng gói JSON chuẩn format Backend yêu cầu
  JsonDocument doc;
  doc["uid"] = uid;
  doc["card_type"] = type;       // Backend expect "card_type" not "type"
  doc["card_data"] = payloadDoc; // Backend expect "card_data" not "block_data"
  doc["timestamp"] = millis();
  doc["scan_number"] = scanCounter; // Số thứ tự lần quét
  doc["esp32_ip"] = WiFi.localIP().toString();

  String jsonString;
  serializeJsonPretty(doc, jsonString);

  Serial.println("\n🌐 Sending Payload:");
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
      Serial.println("📨 Server Response:");
      Serial.println(out); // ← JSON y nguyên cấu trúc, nhưng hiển thị tiếng Việt đúng
    }
    else
    {
      Serial.println("❌ JSON parse failed!");
      Serial.println(response); // fallback in raw
    }
  }
  else
  {
    Serial.printf("❌ HTTP Error: %d\n", httpCode);
  }
  http.end();
}

// ================= MODULE 2: XỬ LÝ MIFARE CLASSIC (UID 4 BYTE) =================
//
// Cấu trúc: Chia thành Sector & Block. Bắt buộc phải xác thực Key trước khi đọc/ghi.
void handleMifareClassic(uint8_t *uid, uint8_t uidLen)
{
  Serial.println("⚡ Đang chạy Handler: MIFARE CLASSIC...");
  String type = "MIFARE_CLASSIC_1K";
  JsonDocument dataDoc;

  // 1. Xác thực Block 4 (Sector 1)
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
      dataDoc["read_data"] = hexData;
      Serial.println("📖 Block 4 Data: " + hexData);

      // 3. Logic Ghi (Nếu thẻ trắng)
      if (isEmpty)
      {
        Serial.println("📝 Block trống -> Ghi dữ liệu định danh HPT...");
        uint8_t sampleData[16] = {'H', 'P', 'T', '-', 'A', 'S', 'S', 'E', 'T', 0, 0, 0, 0, 0, 0, 0};
        if (nfc.mifareclassic_WriteDataBlock(4, sampleData))
        {
          dataDoc["status"] = "WRITE_SUCCESS";
          dataDoc["message"] = "Initialized New Asset";
          Serial.println("✅ Ghi thành công!");
        }
        else
        {
          dataDoc["status"] = "WRITE_FAILED";
          Serial.println("❌ Ghi thất bại!");
        }
      }
      else
      {
        dataDoc["status"] = "READ_SUCCESS";
        dataDoc["message"] = "Existing Asset Found";
      }
    }
    else
    {
      dataDoc["status"] = "READ_ERROR";
      Serial.println("❌ Đọc Block 4 thất bại!");
      clearPN532Cache();
    }
  }
  else
  {
    Serial.println("❌ Auth KeyA: FAILED");
    dataDoc["status"] = "AUTH_FAILED";
    dataDoc["message"] = "Wrong Key or Locked Sector";
    clearPN532Cache();
  }

  // Gửi kết quả
  String uidStr = "";
  for (int i = 0; i < uidLen; i++)
  {
    if (uid[i] < 0x10)
      uidStr += "0";
    uidStr += String(uid[i], HEX);
  }
  uidStr.toUpperCase();
  sendToBackend(uidStr, type, "SCANNED", dataDoc);
}

// ================= MODULE 3: XỬ LÝ NTAG/ULTRALIGHT (UID 7 BYTE) =================
//
// Cấu trúc: Chia thành Page (4 bytes). Không cần Key để đọc (trừ khi set password).
void handleNTAG(uint8_t *uid, uint8_t uidLen)
{
  Serial.println("⚡ Đang chạy Handler: NTAG / ULTRALIGHT...");

  // 1. Định danh chi tiết loại NTAG
  String type = "MIFARE_ULTRALIGHT";
  uint8_t page3[4];
  if (nfc.ntag2xx_ReadPage(3, page3))
  {
    if (page3[2] == 0x12)
      type = "NTAG213";
    else if (page3[2] == 0x3E)
      type = "NTAG215";
    else if (page3[2] == 0x6D)
      type = "NTAG216";
    Serial.println("📖 CC Byte: 0x" + String(page3[2], HEX) + " -> " + type);
  }

  JsonDocument dataDoc;

  // 2. Đọc Page 4 (User Memory đầu tiên)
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
    dataDoc["read_data"] = hexData;
    Serial.println("📖 Page 4 Data: " + hexData);

    // 3. Logic Ghi (Nếu Page trống)
    if (isEmpty)
    {
      Serial.println("📝 Page trống -> Ghi dữ liệu định danh HPT...");
      uint8_t sampleData[4] = {'H', 'P', 'T', '1'};
      if (nfc.ntag2xx_WritePage(4, sampleData))
      {
        dataDoc["status"] = "WRITE_SUCCESS";
        dataDoc["message"] = "Initialized New Tag";
        Serial.println("✅ Ghi thành công!");
      }
      else
      {
        dataDoc["status"] = "WRITE_FAILED";
        Serial.println("❌ Ghi thất bại!");
      }
    }
    else
    {
      dataDoc["status"] = "READ_SUCCESS";
    }
  }
  else
  {
    dataDoc["status"] = "READ_ERROR";
    dataDoc["message"] = "Cannot read Page 4";
    Serial.println("❌ Không đọc được Page 4!");
    clearPN532Cache();
  }

  // Gửi kết quả
  String uidStr = "";
  for (int i = 0; i < uidLen; i++)
  {
    if (uid[i] < 0x10)
      uidStr += "0";
    uidStr += String(uid[i], HEX);
  }
  uidStr.toUpperCase();
  sendToBackend(uidStr, type, "SCANNED", dataDoc);
}

// ================= MAIN LOOP & SETUP =================
void setup()
{
  Serial.begin(115200);
  delay(1000);

  Serial.println("\n╔════════════════════════════════════════╗");
  Serial.println("║   HPT PHYGITAL SYSTEM - NFC READER     ║");
  Serial.println("║          SPI MODE - OPTIMIZED          ║");
  Serial.println("╚════════════════════════════════════════╝");

  // Khởi tạo PN532 SPI
  nfc.begin();

  uint32_t versiondata = nfc.getFirmwareVersion();
  if (!versiondata)
  {
    Serial.println("❌ PN532 Not Found! Check SPI connections.");
    while (1)
      delay(100);
  }

  Serial.print("✅ PN532 Found: Chip v");
  Serial.print((versiondata >> 24) & 0xFF, DEC);
  Serial.print('.');
  Serial.println((versiondata >> 16) & 0xFF, DEC);

  nfc.SAMConfig();

  Serial.println("✅ PN532 Ready (SPI Mode - Optimized)");

  // Kết nối WiFi
  WiFi.begin(ssid, password);
  Serial.print("🔄 Connecting to WiFi");
  while (WiFi.status() != WL_CONNECTED)
  {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\n✅ WiFi Connected: " + WiFi.localIP().toString());
  Serial.println("🌐 Backend: " + String(serverUrl));
  Serial.println("════════════════════════════════════════\n");
}

void loop()
{
  uint8_t success;
  uint8_t uid[7] = {0};
  uint8_t uidLength;

  // Quét thẻ liên tục
  success = nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, uid, &uidLength, 100);

  if (success)
  {
    // Tạo UID string
    String uidStr = "";
    for (uint8_t i = 0; i < uidLength; i++)
    {
      if (uid[i] < 0x10)
        uidStr += "0";
      uidStr += String(uid[i], HEX);
    }
    uidStr.toUpperCase();

    // Detect thẻ mới
    bool isNewCard = (uidStr != lastUID);

    // Chỉ xử lý nếu:
    // 1. Là thẻ mới (chưa từng thấy)
    // 2. Hoặc thẻ cũ nhưng đã nhấc ra rồi quay lại (alreadyScanned = false)
    if (isNewCard || !alreadyScanned)
    {
      scanCounter++;
      lastUID = uidStr;
      alreadyScanned = true; // Đánh dấu đã quét thẻ này

      // Hiển thị thông tin thẻ
      Serial.println("\n╔════════════════════════════════════════╗");
      Serial.println("║         📡 CARD DETECTED               ║");
      Serial.println("╠════════════════════════════════════════╣");
      Serial.printf("║ Scan #%-4lu  %s                ║\n", scanCounter, isNewCard ? "🆕 NEW" : "🔄 RE-SCAN");
      Serial.printf("║ UID:        %-26s ║\n", uidStr.c_str());
      Serial.printf("║ UID Length: %-2d bytes                    ║\n", uidLength);
      Serial.println("╚════════════════════════════════════════╝");

      // ROUTER: Điều hướng dựa trên loại thẻ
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
        Serial.println("⚠️ Unknown Card Type (UID not 4 or 7 bytes)");
      }

      Serial.println("════════════════════════════════════════\n");

      delay(150); // Delay để ổn định SPI communication
    }

    cardPresent = true; // Thẻ vẫn còn trên module
  }
  else
  {
    // Không detect được thẻ -> Thẻ đã rời khỏi
    if (cardPresent)
    {
      delay(500); // Delay 500ms trước khi hiển thị "Card removed" để tránh nhảy

      // Kiểm tra lại xem thẻ có thực sự rời đi không
      uint8_t recheckUid[7];
      uint8_t recheckLen;
      if (!nfc.readPassiveTargetID(PN532_MIFARE_ISO14443A, recheckUid, &recheckLen, 50))
      {
        // Thẻ thực sự đã rời đi
        Serial.println("ℹ️ Card removed - Ready for next scan");
        cardPresent = false;
        alreadyScanned = false; // Reset cờ, cho phép quét lại
      }
      else
      {
        // Thẻ vẫn còn, giữ nguyên trạng thái
        cardPresent = true;
      }
    }
    else
    {
      delay(50); // Idle delay khi không có thẻ
    }
  }
}
