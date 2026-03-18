/**
 * ESP32 Multi-Chip Provisioner Configuration
 *
 * Supports both NTAG (SUN verify flow) and MIFARE Classic (scan flow).
 */

#ifndef CONFIG_H
#define CONFIG_H

// ================= WIFI CONFIGURATION =================
static const char *WIFI_SSID = "C";
static const char *WIFI_PASSWORD = "18102001";

// ================= WEB APP CONFIGURATION =================
// Your Next.js frontend domain (can be ngrok, or your production domain)
// Examples:
//   ngrok:      "your-name.ngrok-free.app"
//   production: "nfc.yoursite.com"
static const char *WEB_DOMAIN = "unuseable-brysen-kittenishly.ngrok-free.dev";

// Backend API base URL used by ESP32 for registration/provision calls.
// Keep this on a stable endpoint reachable by ESP32 (recommended: local LAN IP).
// Example: "http://192.168.137.1:5002"
static const char *API_BASE_URL = "http://192.168.137.1:5002";

// Provisioning endpoint (must return key0_hex, key1_hex, sun_url_template)
static const char *PROVISION_KEYS_PATH = "/api/v1/verify/provision-keys";
static const char *PROVISION_REGISTER_PATH = "/api/v1/verify/provision";
static const char *CHIP_REGISTER_PATH = "/api/v1/nfc-chips";
static const char *DEVICE_API_KEY = "1TcZkAk0aLr24dr6BcxSbRryzUYiJeDBD4-PQfJDQwk";

// Enable provisioning handshake before writing URL
#define NFC_USE_SERVER_PROVISION 1

// NTAG424 professional personalization workflow.
// Set to 1 to run the phase-gated personalizer scaffold when Type 4 app is missing.
#define ENABLE_NTAG424_PERSONALIZER 1

// Some personalization tools expose NDEF EF directly with File ID E104.
// Use this fallback when selecting NFC Forum AID is not available.
#define NTAG424_FALLBACK_NDEF_FILE_ID 0xE104
#define NTAG424_FALLBACK_MAX_NDEF_SIZE 256

// Registration defaults for blank card enrollment
static const char *DEFAULT_NTAG_CHIP_TYPE = "NTAG424_DNA";
static const char *DEFAULT_MIFARE_CHIP_TYPE = "MIFARE_CLASSIC";
static const char *DEFAULT_NTAG_NAME_PREFIX = "NTAG Tag";
static const char *DEFAULT_MIFARE_NAME_PREFIX = "MIFARE Tag";

// SUN template placeholders from server
static const char *SUN_UID_TOKEN = "{UID}";
static const char *SUN_CTR_TOKEN = "{CTR}";
static const char *SUN_MAC_TOKEN = "{MAC}";

// Protocol prefix
static const char *WEB_PROTOCOL = "https://";
// Options: "https://www."  "http://www."  "https://"  "http://"

// ================= NGROK CONFIGURATION =================
// Set to 1 if using ngrok tunnel.
// ngrok shows a browser warning page for free accounts;
// adding this param bypasses it automatically.
#define USE_NGROK_BYPASS 1

// ================= HARDWARE CONFIGURATION =================
// PN532 SPI Pins for ESP32
#define PN532_SCK 18
#define PN532_MISO 19
#define PN532_MOSI 23
#define PN532_SS 5

// ================= NFC CONFIGURATION =================
// NTAG424 DNA uses a 7-byte UID.
#define NTAG424_UID_LENGTH 7
#define MIFARE_UID_LENGTH 4

// Default MIFARE Classic Key A (factory default)
static const uint8_t MIFARE_KEY_A[] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// NDEF TLV Types
#define NDEF_MESSAGE_TLV 0x03
#define TERMINATOR_TLV 0xFE

// URI Identifier Codes (NDEF spec)
#define URI_IDENTIFIER_NONE 0x00      // No prepending
#define URI_IDENTIFIER_HTTP_WWW 0x01  // http://www.
#define URI_IDENTIFIER_HTTPS_WWW 0x02 // https://www.
#define URI_IDENTIFIER_HTTP 0x03      // http://
#define URI_IDENTIFIER_HTTPS 0x04     // https://

// ================= TIMING CONFIGURATION =================
#define SCAN_TIMEOUT_MS 100    // NFC scan timeout (ms)
#define CARD_REMOVAL_DELAY 500 // Delay before checking card removal (ms)
#define RECHECK_DELAY 50       // Delay for card presence recheck (ms)
#define POST_WRITE_DELAY 1000  // Delay after successful write (ms)

// ================= DEBUG CONFIGURATION =================
#define DEBUG_MODE true
#define SERIAL_BAUD 115200

#endif // CONFIG_H
