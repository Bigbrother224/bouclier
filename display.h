#pragma once

#include <Arduino.h>
#include "psram_db.h"

// ── Display Modes ──
enum DisplayMode : uint8_t {
  DISP_RADAR      = 0,  // Radar view - devices around you
  DISP_THREATS    = 1,  // Threat list
  DISP_STATUS     = 2,  // System status
  DISP_RETALIATE  = 3,  // Retaliation control
  DISP_STATS      = 4,  // Statistics
};

class DisplayManager {
public:
  void begin();

#if SCREEN_TYPE == SCREEN_TYPE_TFT
  void beginTFT();
  void updateTFT(DisplayMode mode, uint32_t now);
  void drawRadarView();
  void drawThreatList();
  void drawStatusView();
  void drawRetaliationView();
  void drawStatsView();
#endif

  // Simple status (for LCD fallback or basic info)
  void showStatusLine(const char* line1, const char* line2);
  void showSplash();

  // Shared state
  void setMode(DisplayMode mode) { _mode = mode; }
  DisplayMode getMode() const { return _mode; }
  void cycleMode();

  // Alert
  void flashAlert(const char* msg);
  bool isAlertActive() const { return _alertActive; }

private:
  DisplayMode _mode = DISP_RADAR;
  bool _alertActive = false;
  uint32_t _alertStart = 0;
  char _alertMsg[64];
  uint32_t _lastFrame = 0;
  float _scanAngle = 0.0f;
};

extern DisplayManager display;
