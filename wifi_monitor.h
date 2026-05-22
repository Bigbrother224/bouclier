#pragma once

#include <Arduino.h>
#include "psram_db.h"

// ── WiFi Monitor ──
// Passive monitoring of 802.11 probe requests and beacon frames
// Identifies devices scanning for known networks (tracking vector)
// Detects deauth attacks and evil twin APs

struct ProbeRequest {
  uint8_t  mac[6];
  int8_t   rssi;
  uint8_t  channel;
  uint32_t timestamp;
  char     ssid[34];
};

struct APInfo {
  uint8_t  bssid[6];
  int8_t   rssi;
  uint8_t  channel;
  uint8_t  encryption;
  char     ssid[33];
  bool     isEvilTwin;
};

class WiFiMonitor {
public:
  void begin();
  void update();

  uint32_t getProbeCount() const { return _probeCount; }
  uint32_t getDeauthCount() const { return _deauthCount; }

  // Scan for APs
  int scanAPs(APInfo* out, int maxOut);

  // Anomaly detection
  float getAnomalyScore() const { return _anomalyScore; }
  bool  isDeauthAttackDetected() const { return _deauthSpike; }
  int   getSuspiciousProbes(uint8_t macs[][6], int maxOut);

private:
  // Promiscuous mode callback
  static void promiscuousCallback(void* buf, wifi_promiscuous_pkt_type_t type);

  uint32_t _probeCount = 0;
  uint32_t _deauthCount = 0;
  uint32_t _deauthLastCount = 0;
  uint32_t _lastDeauthCheck = 0;
  float    _anomalyScore = 0.0f;
  bool     _deauthSpike = false;
  uint32_t _lastScan = 0;
  bool     _scanning = false;

  // Probe request ring buffer (static, small - for display)
  static const int PROBE_RING_SIZE = 64;
  ProbeRequest _probeRing[PROBE_RING_SIZE];
  uint32_t _probeRingIdx = 0;

  // Deauth rate tracking
  static const int DEAUTH_WINDOW = 10;
  uint32_t _deauthTimestamps[DEAUTH_WINDOW];
  int _deauthIdx = 0;
};

extern WiFiMonitor wifiMon;
