#pragma once

#include <Arduino.h>
#include "psram_db.h"

// ── Retaliation Engine ──
// Runs on Core 1, independent from defense monitoring on Core 0
// Multi-vector simultaneous attack:
//   WiFi deauth broadcast (multi-channel)
//   BLE advertisement flood (10 profiles)
//   Probe request flood
//   Channel saturation

enum RetaliationMode : uint8_t {
  RETAL_IDLE      = 0,
  RETAL_DEAUTH    = 1,
  RETAL_BLE       = 2,
  RETAL_PROBE     = 3,
  RETAL_FULL      = 4,
};

class RetaliationEngine {
public:
  void begin();

  // Run on Core 1
  static void task(void* param);

  // Triggers
  void triggerFull();
  void triggerDeauth();
  void triggerBLE();
  void triggerStop();

  // Auto-retaliation when threat threshold exceeded
  void enableAutoRetaliation(bool en) { _autoRetaliate = en; }
  void setThreatThreshold(float t) { _autoThreshold = t; }

  // Status
  bool isActive() const { return _active; }
  RetaliationMode getMode() const { return _mode; }
  uint32_t getPacketsSent() const { return _packetsSent; }
  uint32_t getTimeRemaining() const;

private:
  // Core attack functions
  void sendDeauthFrames();
  void sendBLESpam();
  void sendProbeFlood();
  void sweepChannels();

  // State
  volatile bool _active = false;
  volatile RetaliationMode _mode = RETAL_IDLE;
  volatile uint32_t _packetsSent = 0;
  volatile uint32_t _startTime = 0;

  // Auto
  bool _autoRetaliate = false;
  float _autoThreshold = ANOMALY_SCORE_TRIGGER;

  // Deauth
  uint8_t _currentChannel = 1;
  uint32_t _lastChannelChange = 0;
  uint8_t _retChannels[3] = RETALIATION_CHANNELS;
  int _chanIdx = 0;

  // BLE
  int _bleProfileIdx = 0;
  uint32_t _lastBLEProfileChange = 0;

  // Stats
  uint32_t _deauthSent = 0;
  uint32_t _bleSent = 0;
  uint32_t _probeSent = 0;
};

extern RetaliationEngine retaliation;

// ── BLE Spam Profiles ──
struct BLEProfile {
  const char* name;
  uint16_t manufacturer;
  uint8_t data[31];
  uint8_t dataLen;
};

extern const BLEProfile BLE_PROFILES[];
extern const int BLE_PROFILE_COUNT;
