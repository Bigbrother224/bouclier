#pragma once

// ── ESP32-WROVER-B Specific ──
// 8MB PSRAM, 16MB Flash, dual-core Xtensa LX6

// PSRAM Memory Map
#define PSRAM_DEVICE_DB_SIZE       (3 * 1024 * 1024)
#define PSRAM_TRACKING_MATRIX_SIZE (2 * 1024 * 1024)
#define PSRAM_PACKET_BUF_SIZE      (2 * 1024 * 1024)
#define PSRAM_HEAP_RESERVE         (1 * 1024 * 1024)

// Device Database
#define MAX_DEVICES           30000
#define DEVICE_RECORD_SIZE    44
#define MAX_VENDOR_LEN        32
#define TRACKING_RING_SIZE    131072

// Screen - built-in on WROVER-KIT / configurable
// Support: ILI9341 SPI TFT or I2C 16x2 LCD
#define SCREEN_TYPE_TFT       0
#define SCREEN_TYPE_LCD       1

#ifndef SCREEN_TYPE
#define SCREEN_TYPE           SCREEN_TYPE_TFT
#endif

#if SCREEN_TYPE == SCREEN_TYPE_TFT
// ILI9341 SPI (WROVER-KIT V4.1 default)
#define TFT_CS               5
#define TFT_DC               19
#define TFT_RST              18
#define TFT_MOSI             23
#define TFT_MISO             -1
#define TFT_SCLK             18
#define TFT_BL               32
#define TFT_WIDTH            320
#define TFT_HEIGHT           240
#else
// I2C 16x2 LCD fallback
#define LCD_SDA              21
#define LCD_SCL              22
#define LCD_ADDR             0x27
#define LCD_COLS             16
#define LCD_ROWS             2
#endif

// WiFi AP
#define AP_SSID              "Bouclier"
#define AP_PASSWORD          "shield2026"

// Dual-core pinning
#define CORE_DEFENSE         0
#define CORE_RETALIATION     1

// Defense thresholds
#define THREAT_RSSI_CLOSE    -50
#define THREAT_SIGHTINGS     5
#define THREAT_WINDOW_MS     60000
#define ANOMALY_SCORE_TRIGGER 0.75

// Retaliation
#define RETALIATION_CHANNELS {1,6,11}
#define RETALIATION_DURATION_MS 15000
#define BLE_SPAM_PROFILES    10

// System
#define WDT_TIMEOUT          60
#define STATUS_REFRESH_MS    500
#define SCAN_INTERVAL_MS     5000
#define TRACKING_PURGE_MS    900000

// General purpose pins
#define LED_STATUS           2
#define BUTTON_RETALIATE     27
#define BUZZER_PIN           32
