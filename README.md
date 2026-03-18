# 📡 ESP32 NFC Chip Provisioning System

Hệ thống cấu hình chip NFC chuyên nghiệp để tạo trải nghiệm Phygital - khi tap điện thoại vào chip sẽ tự động redirect đến web application với authentication flow.

---

## 🎯 Tính năng chính

### ✅ Đa loại chip

- **MIFARE Classic 1K** (4-byte UID)
  - Xác thực KeyA
  - Đọc/ghi Block 4
  - Value Block counter tự động tăng
- **NTAG213/215/216** (7-byte UID)
  - Tự động nhận diện loại NTAG
  - Đọc/ghi Page 4
  - NFC_CNT counter (24-bit read-only)

### 🔢 Counter System

- **MIFARE Classic**: Value Block (32-bit signed integer)
  - Tự động khởi tạo nếu chưa format
  - Tăng +1 mỗi lần quét
  - Hỗ trợ increment/decrement
- **NTAG**: NFC_CNT (24-bit counter)
  - Tự động tăng mỗi lần đọc
  - Read-only, không thể reset

### 🚫 Anti-Spam Mechanism

- Chỉ quét 1 lần cho mỗi lần đặt thẻ
- Card presence detection với debounce (500ms)
- Tự động reset khi rút thẻ

### 🌐 Backend Integration

- HTTP POST tới Flask API v1
- JSON payload với metadata đầy đủ
- Xử lý status codes: 201, 400, 409, 422
- Auto-retry và error handling

---

## 🛠️ Phần cứng

### Yêu cầu

- **ESP32 DevKit** (hoặc tương đương)
- **PN532 NFC Module** (SPI mode)
- **Cáp USB** (upload + power)
- **Thẻ NFC**: MIFARE Classic 1K hoặc NTAG213/215/216

### Sơ đồ kết nối

```
ESP32          PN532 Module
─────────────  ─────────────
GPIO 18   ->   SCK
GPIO 19   ->   MISO
GPIO 23   ->   MOSI
GPIO 5    ->   SS (Chip Select)
3.3V      ->   VCC
GND       ->   GND
```

> ⚠️ **Lưu ý**: PN532 phải cấu hình SPI mode (DIP switches: OFF, OFF)

---

## 📦 Cài đặt

### 1. Clone project

```bash
git clone <repository-url>
cd RFID
```

### 2. Cài đặt PlatformIO

- **VS Code**: Cài extension [PlatformIO IDE](https://platformio.org/install/ide?install=vscode)
- **CLI**: `pip install platformio`

### 3. Cài dependencies

```bash
pio lib install
```

Thư viện sử dụng:

- `Adafruit PN532` v1.3.3
- `ArduinoJson` v7.2.1
- `MFRC522` v1.4.10

---

## ⚙️ Cấu hình

### WiFi Settings

Chỉnh sửa trong `src/main_v3.cpp`:

```cpp
const char *ssid = "YOUR_WIFI_SSID";
const char *password = "YOUR_PASSWORD";
```

### Backend API Endpoint

```cpp
const char *serverUrl = "http://YOUR_SERVER_IP:5002/api/v1/nfc-chips";
```

### MIFARE Classic Key

Mặc định sử dụng KeyA factory default:

```cpp
uint8_t keyA[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
```

---

## 🚀 Sử dụng

### Build & Upload

#### Option 1: Sử dụng version cụ thể

```bash
# Version 1: SPI + Anti-spam (main.cpp)
pio run -e esp32_v1_current --target upload

# Version 2: Backend integration (main_v2.cpp)
pio run -e esp32_v2_backup --target upload

# Version 3: Counter support (main_v3.cpp) ⭐ RECOMMENDED
pio run -e esp32_v3_test --target upload
```

#### Option 2: PlatformIO IDE

1. Mở VS Code
2. Click PlatformIO icon (thanh bên trái)
3. Chọn environment: `esp32_v3_test`
4. Click `Upload`

### Serial Monitor

```bash
pio device monitor -b 115200
```

---

## 📊 Output Format

### Console Output

```
╔════════════════════════════════════════╗
║         📡 CARD DETECTED               ║
╠════════════════════════════════════════╣
║ Scan #5     🔄 RE-SCAN                ║
║ UID:        42387006                   ║
║ UID Length: 4  bytes                    ║
╚════════════════════════════════════════╝
⚡ Handler: MIFARE CLASSIC...
🔑 Auth KeyA: OK
📖 Block 4: 4850542D415353455400000000000000

🔢 Reading counter from Value Block...
📊 MIFARE Value Block 5: 4
✅ Current counter: 4 -> Incrementing...
✅ Counter updated: 4 -> 5

🌐 Sending to Backend:
{
  "uid": "42387006",
  "type": "MIFARE_CLASSIC",
  "name": "ESP32 Auto-Scan #5",
  "metadata": {
    "readData": "4850542D415353455400000000000000",
    "scanStatus": "READ_SUCCESS",
    "counter": "5",
    "counterType": "VALUE_BLOCK",
    "counterAction": "INCREMENTED",
    "scanNumber": "5",
    "esp32Ip": "192.168.137.238",
    "timestamp": "76536"
  }
}
✅ Server Response (201): Chip registered successfully!
```

### Backend JSON Schema

```json
{
  "uid": "string",
  "type": "MIFARE_CLASSIC | NTAG213 | NTAG215 | NTAG216",
  "name": "string",
  "metadata": {
    "readData": "string (hex)",
    "scanStatus": "string",
    "counter": "string (numeric)",
    "counterType": "VALUE_BLOCK | NFC_CNT",
    "counterBlock": "string",
    "counterAction": "INITIALIZED | INCREMENTED | INCREMENT_FAILED",
    "scanNumber": "string (numeric)",
    "esp32Ip": "string (IP)",
    "timestamp": "string (millis)"
  }
}
```

---

## 📁 Cấu trúc dự án

```
RFID/
├── src/
│   ├── main.cpp          # V1: SPI + Anti-spam
│   ├── main_v2.cpp       # V2: Backend integration
│   └── main_v3.cpp       # V3: Counter support ⭐
├── include/
│   └── README
├── lib/
│   └── README
├── test/
│   └── README
├── platformio.ini        # Multi-environment config
└── README.md            # This file
```

---

## 🔧 Troubleshooting

### ❌ PN532 Not Found

- **Kiểm tra kết nối**: Dây nối đúng chân?
- **SPI Mode**: DIP switches trên PN532 = OFF, OFF
- **Power**: PN532 cần 3.3V, không dùng 5V
- **Reboot**: Reset ESP32 sau khi cắm PN532

### ❌ AUTH_FAILED

- **Key sai**: Thẻ đã đổi key, thử KeyB hoặc key khác
- **Thẻ bị khóa**: Sector Access Bits không cho phép đọc
- **Cache lỗi**: PN532 bị stuck, cần hard reset

### ❌ HTTP Error -1 (Connection Refused)

- **Backend offline**: Server Flask chưa chạy
- **Network khác nhau**: ESP32 và server không cùng subnet
- **Firewall**: Block port 5002
- **Giải pháp**:

  ```bash
  # Kiểm tra backend
  curl http://YOUR_SERVER_IP:5002/api/v1/nfc-chips

  # Nếu lỗi, start Flask server:
  python app.py
  ```

### ⚠️ Block 5 is not a valid Value Block

- **Bình thường**: Lần đầu quét thẻ mới
- **Auto-fix**: Code sẽ tự động format thành Value Block
- **Manual**: Nếu cần reset counter về 0, ghi lại block 5

### 🔄 Counter không tăng

- **Auth failed**: Không xác thực được block 5
- **Cache issue**: Thử rút thẻ và quét lại
- **Corruption**: Value Block bị hỏng format, cần init lại

---

## 🔬 Advanced Features

### Value Block Format (MIFARE Classic)

```
Byte Layout (16 bytes):
[0-3]   Value (32-bit signed, little-endian)
[4-7]   ~Value (bitwise NOT)
[8-11]  Value (copy)
[12-15] Addr | ~Addr | Addr | ~Addr
```

### NTAG Counter (NFC_CNT)

```
Page 0x29: [CNT0, CNT1, CNT2, Verify]
Page 0x2A: [CNT0_copy, CNT1_copy, CNT2_copy, RFU]
- 24-bit counter (little-endian)
- Auto-increments on each read
- Cannot be reset or decremented
```

---

## 🛡️ Security Considerations

### Current Limitations (MIFARE Classic 1K)

- ❌ Không có hardware encryption
- ❌ Key dễ bị crack (Crypto1 đã bị phá)
- ❌ Không hỗ trợ CMAC authentication
- ⚠️ Chỉ phù hợp cho asset tracking nội bộ

### Recommended Upgrade

Nếu cần bảo mật cao, nâng cấp lên **NTAG424 DNA**:

- ✅ Hardware AES-128 encryption
- ✅ CMAC authentication
- ✅ SUN (Secure Unique NFC) messages
- ✅ Chống counterfeit, tamper detection

---

## 🌐 Backend Setup

### Flask API Example

```python
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/api/v1/nfc-chips', methods=['POST'])
def register_chip():
    data = request.json

    # Validate schema
    if not all(k in data for k in ['uid', 'type', 'name', 'metadata']):
        return jsonify({'error': 'Missing required fields'}), 400

    # Save to database
    # ... your logic here ...

    return jsonify({
        'message': 'Chip registered',
        'uid': data['uid']
    }), 201

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5002, debug=True)
```

---

## 📝 Changelog

### v3.0 (Current) - Counter Support

- ✅ Thêm Value Block counter cho MIFARE Classic
- ✅ Thêm NFC_CNT counter cho NTAG
- ✅ Auto-initialize và auto-increment
- ✅ Counter metadata trong backend payload

### v2.0 - Backend Integration

- ✅ Flask API v1 compatibility
- ✅ Metadata string conversion
- ✅ HTTP status code handling
- ✅ JSON schema validation

### v1.0 - SPI + Anti-spam

- ✅ Migration từ UART sang SPI
- ✅ Anti-spam mechanism
- ✅ Card presence detection
- ✅ Soft reset thay vì hard reset

---

## 📞 Support

**Issues**: [GitHub Issues](https://github.com/your-repo/issues)  
**Email**: your-email@example.com

---

## 📄 License

MIT License - Free for personal and commercial use

---

## 🙏 Credits

- **PN532 Library**: [Adafruit PN532](https://github.com/adafruit/Adafruit_PN532)
- **JSON Processing**: [ArduinoJson](https://arduinojson.org/)
- **Hardware**: ESP32 by Espressif Systems

---

**Made with ❤️ for IoT Asset Tracking**
