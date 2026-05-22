#pragma once

#include <Arduino.h>
#include "psram_db.h"

enum DisplayMode : uint8_t {
  DISP_RADAR      = 0,
  DISP_THREATS    = 1,
  DISP_STATUS     = 2,
  DISP_RETALIATE  = 3,
  DISP_STATS      = 4,
  DISP_CASINO     = 5,
};

class DisplayManager {
public:
  void begin();
  void updateLCD(uint32_t now);

  void showSplash();
  void showStatusLine(const char* line1, const char* line2);

  void drawRadarLCD(uint32_t now);
  void drawThreatLCD();
  void drawStatusLCD();
  void drawRetalLCD();
  void drawStatsLCD();
  void drawCasinoLCD(uint32_t now);

  void setMode(DisplayMode mode) { _mode = mode; }
  DisplayMode getMode() const { return _mode; }
  void cycleMode();
  void triggerCasino();

  void flashAlert(const char* msg);
  bool isAlertActive() const { return _alertActive; }

private:
  DisplayMode _mode = DISP_RADAR;
  bool _alertActive = false;
  uint32_t _alertStart = 0;
  char _alertMsg[17];

  // Casino state
  uint8_t _reel[3] = {0, 0, 0};
  uint32_t _spinStart = 0;
  int _spinPhase = 0; // 0=spinning, 1=stop1, 2=stop2, 3=stop3, 4=result
  uint32_t _lastSpinTick = 0;
};

extern DisplayManager display;
