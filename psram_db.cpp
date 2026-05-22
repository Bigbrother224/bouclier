#include "psram_db.h"
#include <esp_psram.h>

PSRAMDatabase db;

static const uint8_t APPLE_OUI[]  = {0xAC, 0xDE, 0x48};
static const uint8_t TILE_OUI[]   = {0xDC, 0x0D, 0x30};
static const uint8_t SAMSUNG_OUI[] = {0x58, 0xE6, 0x89};

bool PSRAMDatabase::begin() {
  if (!esp_psram_is_initialized()) {
    Serial.println("[PSRAM] ERR: PSRAM not initialized!");
    _healthy = false;
    return false;
  }

  size_t psramSize = ESP.getPsramSize();
  Serial.printf("[PSRAM] Total: %u KB\n", psramSize / 1024);

  if (psramSize < 4 * 1024 * 1024) {
    Serial.println("[PSRAM] WARN: Less than 4MB PSRAM, reducing allocations");
  }

  _devices = (DeviceRecord*)ps_malloc(PSRAM_DEVICE_DB_SIZE);
  if (!_devices) {
    Serial.println("[PSRAM] ERR: Failed to allocate device DB");
    _healthy = false;
    return false;
  }
  memset(_devices, 0, PSRAM_DEVICE_DB_SIZE);
  Serial.printf("[PSRAM] Device DB: %u KB (%d slots)\n",
    PSRAM_DEVICE_DB_SIZE / 1024, PSRAM_DEVICE_DB_SIZE / sizeof(DeviceRecord));

  _ring = (TrackingEvent*)ps_malloc(PSRAM_TRACKING_MATRIX_SIZE);
  if (!_ring) {
    Serial.println("[PSRAM] ERR: Failed to allocate tracking ring");
    free(_devices);
    _devices = nullptr;
    _healthy = false;
    return false;
  }
  memset(_ring, 0, PSRAM_TRACKING_MATRIX_SIZE);
  _ringWriteIdx = 0;
  _eventCount = 0;
  _deviceCount = 0;

  _healthy = true;
  Serial.println("[PSRAM] Database ready");
  return true;
}

int PSRAMDatabase::findDevice(const uint8_t* mac) {
  for (int i = 0; i < _deviceCount; i++) {
    if (memcmp(_devices[i].mac, mac, 6) == 0) return i;
  }
  return -1;
}

int PSRAMDatabase::addDevice(const uint8_t* mac, int8_t rssi, uint8_t ch, const char* vendor) {
  if (_deviceCount >= MAX_DEVICES) return -1;

  int idx = _deviceCount++;
  DeviceRecord* d = &_devices[idx];
  memcpy(d->mac, mac, 6);
  d->rssi = rssi;
  d->firstSeen = millis();
  d->lastSeen = millis();
  d->sightingCount = 1;
  d->flags = 0;
  d->avgRssi = rssi;
  d->channel = ch;
  d->historyIdx = 0;
  d->rssiHistory[0] = rssi;

  const char* v = vendor ? vendor : detectVendor(mac);
  if (v) {
    strncpy(d->vendor, v, sizeof(d->vendor) - 1);
    d->vendor[sizeof(d->vendor) - 1] = 0;
  } else {
    d->vendor[0] = 0;
  }

  d->deviceType = detectDeviceType(mac, d->vendor, rssi);

  if (isAppleTracker(mac)) {
    d->flags |= DEVICE_AIR_TAG | DEVICE_TRACKER;
    d->deviceType = TYPE_TRACKER;
  }
  if (isTileTracker(mac)) {
    d->flags |= DEVICE_TILE | DEVICE_TRACKER;
    d->deviceType = TYPE_TRACKER;
  }
  if (isSamsungTracker(mac)) {
    d->flags |= DEVICE_SMART_TAG | DEVICE_TRACKER;
    d->deviceType = TYPE_TRACKER;
  }

  return idx;
}

bool PSRAMDatabase::updateDevice(int idx, int8_t rssi, uint8_t ch) {
  if (idx < 0 || idx >= _deviceCount) return false;

  DeviceRecord* d = &_devices[idx];
  d->lastSeen = millis();
  d->sightingCount++;
  d->channel = ch;

  // Rolling RSSI average
  d->avgRssi = (d->avgRssi * 3 + rssi) / 4;

  // History ring
  d->rssiHistory[d->historyIdx % 8] = rssi;
  d->historyIdx++;

  // Update current RSSI with max (strongest signal)
  if (rssi > d->rssi) d->rssi = rssi;

  return true;
}

DeviceRecord* PSRAMDatabase::getDevice(int idx) {
  if (idx < 0 || idx >= _deviceCount) return nullptr;
  return &_devices[idx];
}

int PSRAMDatabase::getThreatCount() const {
  int count = 0;
  for (int i = 0; i < _deviceCount; i++) {
    if (_devices[i].flags & DEVICE_THREAT) count++;
  }
  return count;
}

void PSRAMDatabase::markOwner(const uint8_t* mac) {
  int idx = findDevice(mac);
  if (idx >= 0) {
    _devices[idx].flags |= DEVICE_OWNER;
  }
}

void PSRAMDatabase::setFlag(int idx, DeviceFlags flag, bool value) {
  if (idx < 0 || idx >= _deviceCount) return;
  if (value) _devices[idx].flags |= flag;
  else _devices[idx].flags &= ~flag;
}

bool PSRAMDatabase::isKnownTracker(const uint8_t* mac) {
  for (int i = 0; i < _deviceCount; i++) {
    if (memcmp(_devices[i].mac, mac, 6) == 0) {
      return (_devices[i].flags & (DEVICE_AIR_TAG | DEVICE_TILE | DEVICE_SMART_TAG)) != 0;
    }
  }
  return false;
}

// ── Tracking Ring Buffer ──

bool PSRAMDatabase::pushEvent(const uint8_t* mac, int8_t rssi, uint8_t ch, uint8_t type, uint16_t flags) {
  if (!_healthy) return false;

  TrackingEvent* ev = &_ring[_ringWriteIdx];
  memcpy(ev->mac, mac, 6);
  ev->rssi = rssi;
  ev->channel = ch;
  ev->deviceType = type;
  ev->timestamp = millis();
  ev->flags = flags;

  _ringWriteIdx = (_ringWriteIdx + 1) % TRACKING_RING_SIZE;
  _eventCount++;
  return true;
}

int PSRAMDatabase::getRecentEvents(const uint8_t* mac, uint32_t windowMs, TrackingEvent* out, int maxOut) {
  if (!_healthy || maxOut <= 0) return 0;

  uint32_t now = millis();
  int count = 0;

  for (uint32_t i = 0; i < TRACKING_RING_SIZE && count < maxOut; i++) {
    uint32_t idx = (_ringWriteIdx + TRACKING_RING_SIZE - 1 - i) % TRACKING_RING_SIZE;
    TrackingEvent* ev = &_ring[idx];
    if (ev->timestamp == 0) continue;
    if (now - ev->timestamp > windowMs) break;
    if (mac && memcmp(ev->mac, mac, 6) == 0) {
      out[count++] = *ev;
    }
  }
  return count;
}

// ── Threat Analysis ──

float PSRAMDatabase::computeThreatScore(int deviceIdx) {
  if (deviceIdx < 0 || deviceIdx >= _deviceCount) return 0.0f;

  DeviceRecord* d = &_devices[deviceIdx];
  if (d->flags & DEVICE_OWNER) return 0.0f;
  if (d->sightingCount < 2) return 0.0f;

  uint32_t now = millis();
  float score = 0.0f;

  // Factor 1: RSSI proximity (0-0.3)
  float rssiScore = constrain((float)(-d->avgRssi - 30) / 60.0f, 0.0f, 1.0f) * 0.3f;
  score += rssiScore;

  // Factor 2: RSSI trend - getting closer? (0-0.3)
  if (d->historyIdx >= 2) {
    int recent = d->rssiHistory[(d->historyIdx - 1) % 8];
    int older = d->rssiHistory[(d->historyIdx - 2) % 8];
    if (recent > older) {
      score += 0.3f * constrain((float)(recent - older) / 20.0f, 0.0f, 1.0f);
    }
  }

  // Factor 3: Sighting frequency anomaly (0-0.2)
  uint32_t elapsed = now - d->firstSeen;
  if (elapsed > 0) {
    float freq = (float)d->sightingCount / (elapsed / 1000.0f);
    if (freq > 3.0f) score += 0.2f;
    else if (freq > 1.0f) score += 0.1f;
  }

  // Factor 4: Known tracker type bonus (0-0.2)
  if (d->flags & (DEVICE_AIR_TAG | DEVICE_TILE | DEVICE_SMART_TAG)) {
    score += 0.2f;
  }

  // Factor 5: Suspicious behavior (0-0.2)
  if (d->flags & DEVICE_SUSPICIOUS) score += 0.2f;

  return constrain(score, 0.0f, 1.0f);
}

int PSRAMDatabase::findSuspects(float minScore, int* outIndices, int maxOut) {
  int count = 0;
  for (int i = 0; i < _deviceCount && count < maxOut; i++) {
    if (computeThreatScore(i) >= minScore) {
      outIndices[count++] = i;
    }
  }
  return count;
}

void PSRAMDatabase::purgeStale(uint32_t maxAgeMs) {
  if (!_healthy) return;
  uint32_t now = millis();
  int kept = 0;

  for (int i = 0; i < _deviceCount; i++) {
    if (now - _devices[i].lastSeen < maxAgeMs || (_devices[i].flags & DEVICE_OWNER)) {
      if (kept != i) _devices[kept] = _devices[i];
      kept++;
    }
  }
  _deviceCount = kept;
}

uint32_t PSRAMDatabase::getPsramUsage() const {
  uint32_t used = 0;
  if (_devices) used += PSRAM_DEVICE_DB_SIZE;
  if (_ring) used += PSRAM_TRACKING_MATRIX_SIZE;
  return used;
}

void PSRAMDatabase::printStats() {
  if (!_healthy) {
    Serial.println("[PSRAM] Database unhealthy");
    return;
  }
  Serial.printf("[PSRAM] Devices: %d, Events: %u, Threats: %d, Usage: %u KB\n",
    _deviceCount, (uint32_t)_eventCount, getThreatCount(), getPsramUsage() / 1024);
}

// ── Vendor Detection ──

static const struct {
  uint8_t prefix[3];
  const char* name;
} VENDOR_DB[] = {
  {{0xAC, 0xDE, 0x48}, "Apple"},
  {{0xDC, 0x0D, 0x30}, "Tile"},
  {{0x58, 0xE6, 0x89}, "Samsung"},
  {{0x04, 0xFE, 0xA1}, "Samsung"},
  {{0xBC, 0xEA, 0xFA}, "Samsung"},
  {{0xF0, 0x2F, 0x74}, "Samsung"},
  {{0x44, 0x69, 0x70}, "Samsung"},
  {{0x34, 0x95, 0xDB}, "Xiaomi"},
  {{0x48, 0xE7, 0xDA}, "Xiaomi"},
  {{0x94, 0xE9, 0x79}, "Xiaomi"},
  {{0x70, 0x8A, 0x09}, "Google"},
  {{0x18, 0x82, 0x11}, "Google"},
  {{0xF4, 0xF5, 0xD8}, "Google"},
  {{0x80, 0xE8, 0x6F}, "Amazon"},
  {{0x74, 0x75, 0x48}, "Amazon"},
  {{0x50, 0xF5, 0xDA}, "Amazon"},
  {{0x68, 0xDB, 0xF5}, "Huawei"},
  {{0x00, 0xE0, 0x4C}, "Realtek"},
  {{0x00, 0x0C, 0x43}, "Liteon"},
  {{0xE0, 0x2B, 0xE6}, "C&M"},
  {{0x00, 0x1E, 0x42}, "Intel"},
  {{0x00, 0x24, 0xD6}, "Intel"},
  {{0xF8, 0xE9, 0x4E}, "Intel"},
  {{0x34, 0x97, 0xF6}, "Intel"},
  {{0x08, 0x00, 0x27}, "Oracle"},
  {{0x00, 0x50, 0x56}, "VMware"},
  {{0x00, 0x0C, 0x29}, "VMware"},
  {{0x00, 0x1C, 0x42}, "Parallels"},
};

const char* PSRAMDatabase::detectVendor(const uint8_t* mac) {
  for (size_t i = 0; i < sizeof(VENDOR_DB) / sizeof(VENDOR_DB[0]); i++) {
    if (memcmp(mac, VENDOR_DB[i].prefix, 3) == 0) {
      return VENDOR_DB[i].name;
    }
  }
  return nullptr;
}

DeviceType PSRAMDatabase::detectDeviceType(const uint8_t* mac, const char* vendor, int8_t rssi) {
  if (!vendor) return TYPE_UNKNOWN;

  if (strcmp(vendor, "Apple") == 0) {
    if (isAppleTracker(mac)) return TYPE_TRACKER;
    return TYPE_PHONE;
  }
  if (strcmp(vendor, "Samsung") == 0) {
    if (isSamsungTracker(mac)) return TYPE_TRACKER;
    return TYPE_PHONE;
  }
  if (strcmp(vendor, "Tile") == 0) return TYPE_TRACKER;
  if (strcmp(vendor, "Xiaomi") == 0 || strcmp(vendor, "Google") == 0) return TYPE_PHONE;
  if (strcmp(vendor, "Intel") == 0) return TYPE_LAPTOP;
  if (strcmp(vendor, "Amazon") == 0) return TYPE_SPEAKER;

  return TYPE_OTHER;
}

bool PSRAMDatabase::isAppleTracker(const uint8_t* mac) {
  // AirTags use Apple's OUI + specific advertisement pattern
  // This is detected at BLE level; here we flag based on OUI
  if (memcmp(mac, APPLE_OUI, 3) == 0) return true;
  return false;
}

bool PSRAMDatabase::isTileTracker(const uint8_t* mac) {
  if (memcmp(mac, TILE_OUI, 3) == 0) return true;
  return false;
}

bool PSRAMDatabase::isSamsungTracker(const uint8_t* mac) {
  if (memcmp(mac, SAMSUNG_OUI, 3) == 0) return true;
  return false;
}
