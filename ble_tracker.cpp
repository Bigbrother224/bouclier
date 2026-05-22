#include "ble_tracker.h"
#include "hardware.h"

BLETracker bleTracker;

// AirTag advertisement data contains 0x1E 0xFF 0x4C 0x00 ...
static const uint8_t AIRTAG_PREFIX[] = {0x1E, 0xFF, 0x4C, 0x00};
static const uint8_t TILE_PREFIX[]   = {0x03, 0x03, 0xD0, 0xFE};

void BLETracker::begin() {
  BLEDevice::init("Bouclier");
  _scanner = BLEDevice::getScan();
  _scanner->setAdvertisedDeviceCallbacks(this, true);
  _scanner->setActiveScan(true);
  _scanner->setInterval(500);
  _scanner->setWindow(450);
  _scanner->setMaxResults(0);

  _lastScanStart = 0;
  _scanCount = 0;
  _trackerCount = 0;
}

void BLETracker::update() {
  uint32_t now = millis();

  if (!_scanning) {
    if (now - _lastScanStart > SCAN_INTERVAL_MS) {
      _scanner->start(3, false);
      _scanning = true;
      _lastScanStart = now;
    }
  }

  if (_scanning && now - _lastScanStart > 3500) {
    _scanner->stop();
    _scanning = false;
    _scanCount++;

    // Recalculate threat counts
    _trackerCount = 0;
    for (int i = 0; i < db.deviceCount(); i++) {
      DeviceRecord* d = db.getDevice(i);
      if (d && (d->flags & (DEVICE_AIR_TAG | DEVICE_TILE | DEVICE_SMART_TAG))) {
        _trackerCount++;
      }
    }
  }

  // Periodic purge of stale devices
  if (now - _lastPurge > TRACKING_PURGE_MS) {
    db.purgeStale(TRACKING_PURGE_MS);
    _lastPurge = now;
  }
}

void BLETracker::onResult(BLEAdvertisedDevice device) {
  uint8_t mac[6];
  memcpy(mac, device.getAddress().getNative(), 6);

  int8_t rssi = device.getRSSI();
  uint16_t flags = 0;
  uint8_t devType = TYPE_UNKNOWN;

  // Check for known trackers by advertisement data
  bool isTracker = false;
  if (isAirTag(device)) {
    flags |= DEVICE_AIR_TAG | DEVICE_TRACKER;
    devType = TYPE_TRACKER;
    isTracker = true;
  } else if (isTile(device)) {
    flags |= DEVICE_TILE | DEVICE_TRACKER;
    devType = TYPE_TRACKER;
    isTracker = true;
  } else if (isSmartTag(device)) {
    flags |= DEVICE_SMART_TAG | DEVICE_TRACKER;
    devType = TYPE_TRACKER;
    isTracker = true;
  }

  int idx = db.findDevice(mac);
  if (idx < 0) {
    idx = db.addDevice(mac, rssi, 0, nullptr);
    if (idx >= 0 && isTracker) db.setFlag(idx, DEVICE_TRACKER, true);
  } else {
    db.updateDevice(idx, rssi, 0);
    if (isTracker) {
      db.setFlag(idx, DEVICE_AIR_TAG, flags & DEVICE_AIR_TAG);
      db.setFlag(idx, DEVICE_TILE, flags & DEVICE_TILE);
      db.setFlag(idx, DEVICE_SMART_TAG, flags & DEVICE_SMART_TAG);
    }
  }

  db.pushEvent(mac, rssi, 0, devType, flags);

  // Real-time anomaly: if RSSI is very close and device is a tracker
  if (rssi > THREAT_RSSI_CLOSE && (flags & DEVICE_TRACKER)) {
    if (idx >= 0) db.setFlag(idx, DEVICE_SUSPICIOUS, true);
  }
}

int BLETracker::getThreats(uint8_t macs[][6], float* scores, int maxOut) {
  int indices[maxOut];
  int count = db.findSuspects(ANOMALY_SCORE_TRIGGER, indices, maxOut);
  for (int i = 0; i < count; i++) {
    DeviceRecord* d = db.getDevice(indices[i]);
    if (d) {
      memcpy(macs[i], d->mac, 6);
      scores[i] = db.computeThreatScore(indices[i]);
    }
  }
  return count;
}

bool BLETracker::isAirTag(const BLEAdvertisedDevice& device) {
  if (!device.haveManufacturerData()) return false;
  std::string data = device.getManufacturerData();
  if (data.length() < 4) return false;

  uint16_t manId = (data[1] << 8) | data[0];
  if (manId != MANUFACTURER_APPLE) return false;

  // AirTags send specific payload patterns
  // Usually 23+ bytes with 0x1E at start of manufacturer data
  uint8_t type = data[2] & 0x7F;
  if (type == 0x01 || type == 0x02 || type == 0x10) {
    // AirTag proximity pairing
    if (data.length() >= 23) return true;
  }

  return false;
}

bool BLETracker::isTile(const BLEAdvertisedDevice& device) {
  if (!device.haveManufacturerData()) return false;
  std::string data = device.getManufacturerData();
  if (data.length() < 4) return false;

  uint16_t manId = (data[1] << 8) | data[0];
  return (manId == MANUFACTURER_TILE);
}

bool BLETracker::isSmartTag(const BLEAdvertisedDevice& device) {
  if (!device.haveManufacturerData()) return false;
  std::string data = device.getManufacturerData();
  if (data.length() < 4) return false;

  uint16_t manId = (data[1] << 8) | data[0];
  return (manId == MANUFACTURER_SAMSUNG);
}
