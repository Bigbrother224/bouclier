#pragma once

#include <Arduino.h>
#include <esp_spiram.h>
#include <esp_heap_caps.h>

// ── Device Record (stored in PSRAM) ──
#pragma pack(push, 1)
struct DeviceRecord {
  uint8_t  mac[6];
  int8_t   rssi;
  uint32_t firstSeen;
  uint32_t lastSeen;
  uint32_t sightingCount;
  uint16_t flags;
  int8_t   avgRssi;
  uint8_t  channel;
  uint8_t  deviceType;
  char     vendor[12];
  int16_t  rssiHistory[8];
  uint8_t  historyIdx;
};
#pragma pack(pop)

enum DeviceFlags : uint16_t {
  DEVICE_TRACKER        = 1 << 0,
  DEVICE_SUSPICIOUS     = 1 << 1,
  DEVICE_THREAT         = 1 << 2,
  DEVICE_OWNER          = 1 << 3,
  DEVICE_AIR_TAG        = 1 << 4,
  DEVICE_TILE           = 1 << 5,
  DEVICE_SMART_TAG      = 1 << 6,
  DEVICE_ATTACKING      = 1 << 7,
  DEVICE_KNOWN          = 1 << 8,
};

enum DeviceType : uint8_t {
  TYPE_UNKNOWN   = 0,
  TYPE_PHONE     = 1,
  TYPE_TABLET    = 2,
  TYPE_LAPTOP    = 3,
  TYPE_WEARABLE  = 4,
  TYPE_TRACKER   = 5,
  TYPE_SPEAKER   = 6,
  TYPE_OTHER     = 7,
};

// ── Tracking Event (ring buffer in PSRAM) ──
struct TrackingEvent {
  uint8_t  mac[6];
  int8_t   rssi;
  uint8_t  channel;
  uint8_t  deviceType;
  uint32_t timestamp;
  uint16_t flags;
};

// ── PSRAM Database Manager ──
class PSRAMDatabase {
public:
  bool begin();
  bool isHealthy() const { return _healthy; }

  // Device DB
  int      findDevice(const uint8_t* mac);
  int      addDevice(const uint8_t* mac, int8_t rssi, uint8_t ch, const char* vendor = nullptr);
  bool     updateDevice(int idx, int8_t rssi, uint8_t ch);
  DeviceRecord* getDevice(int idx);
  int      deviceCount() const { return _deviceCount; }
  int      getThreatCount() const;
  void     markOwner(const uint8_t* mac);
  void     setFlag(int idx, DeviceFlags flag, bool value);
  bool     isKnownTracker(const uint8_t* mac);

  // Tracking ring buffer
  bool     pushEvent(const uint8_t* mac, int8_t rssi, uint8_t ch, uint8_t type, uint16_t flags);
  int      getRecentEvents(const uint8_t* mac, uint32_t windowMs, TrackingEvent* out, int maxOut);
  uint32_t eventCount() const { return _eventCount; }

  // Analysis
  float    computeThreatScore(int deviceIdx);
  int      findSuspects(float minScore, int* outIndices, int maxOut);
  void     purgeStale(uint32_t maxAgeMs);

  // Stats
  uint32_t getPsramUsage() const;
  void     printStats();

private:
  bool _healthy = false;

  // PSRAM pointers
  DeviceRecord*   _devices = nullptr;
  TrackingEvent*  _ring = nullptr;

  // Counters
  volatile int    _deviceCount = 0;
  volatile uint32_t _eventCount = 0;
  uint32_t        _ringWriteIdx = 0;

  // Vendor detection
  const char* detectVendor(const uint8_t* mac);
  DeviceType  detectDeviceType(const uint8_t* mac, const char* vendor, int8_t rssi);
  bool        isAppleTracker(const uint8_t* mac);
  bool        isTileTracker(const uint8_t* mac);
  bool        isSamsungTracker(const uint8_t* mac);
};

extern PSRAMDatabase db;
