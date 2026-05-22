#pragma once

#include <Arduino.h>
#include <BLEDevice.h>
#include <BLEUtils.h>
#include <BLEScan.h>
#include <BLEAdvertisedDevice.h>
#include "psram_db.h"

// ── BLE Tracker ──
// Leverages PSRAM to maintain a real-time temporal correlation matrix
// of all BLE devices in range, detecting trackers by:
//   - Persistent presence correlation (same devices across locations)
//   - RSSI trend analysis (getting closer over time)
//   - Known tracker advertisement fingerprinting (AirTag, Tile, SmartTag)

class BLETracker : public BLEAdvertisedDeviceCallbacks {
public:
  void begin();
  void update();

  bool isScanning() const { return _scanning; }
  uint32_t getScanCount() const { return _scanCount; }
  uint32_t getTrackerCount() const { return _trackerCount; }

  // Get latest threats
  int getThreats(uint8_t macs[][6], float* scores, int maxOut);

private:
  void onResult(BLEAdvertisedDevice device) override;

  BLEScan* _scanner = nullptr;
  bool _scanning = false;
  uint32_t _scanCount = 0;
  uint32_t _trackerCount = 0;
  uint32_t _lastScanStart = 0;
  uint32_t _lastPurge = 0;

  // AirTag advertisement fingerprint
  bool isAirTag(const BLEAdvertisedDevice& device);
  bool isTile(const BLEAdvertisedDevice& device);
  bool isSmartTag(const BLEAdvertisedDevice& device);

  static const int MANUFACTURER_APPLE = 0x004C;
  static const int MANUFACTURER_TILE  = 0x005D;
  static const int MANUFACTURER_SAMSUNG = 0x0075;
};

extern BLETracker bleTracker;
