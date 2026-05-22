#include "display.h"
#include "hardware.h"
#include "retaliation.h"
#include "ble_tracker.h"
#include "wifi_monitor.h"

#include <Wire.h>

DisplayManager display;

#if SCREEN_TYPE == SCREEN_TYPE_LCD
#include <LiquidCrystal_I2C.h>
static LiquidCrystal_I2C lcd(LCD_ADDR, LCD_COLS, LCD_ROWS);

// Custom characters
static const uint8_t C_SHIELD[8] = {
  0b11111, 0b10001, 0b10001, 0b01010,
  0b01010, 0b00100, 0b01110, 0b00000
};
static const uint8_t C_THREAT[8] = {
  0b00100, 0b01110, 0b01110, 0b11111,
  0b11111, 0b11111, 0b11111, 0b01110
};
static const uint8_t C_RADAR[8] = {
  0b00000, 0b01110, 0b10001, 0b00101,
  0b01001, 0b10001, 0b01110, 0b00000
};
static const uint8_t C_CHERRY[8] = {
  0b00100, 0b01110, 0b01110, 0b11111,
  0b11111, 0b11111, 0b00100, 0b01010
};
static const uint8_t C_SEVEN[8] = {
  0b11111, 0b00010, 0b00100, 0b01000,
  0b10000, 0b10000, 0b10000, 0b11111
};
static const uint8_t C_BAR[8] = {
  0b11111, 0b10001, 0b10001, 0b11111,
  0b10001, 0b10001, 0b10001, 0b11111
};
static const uint8_t C_BELL[8] = {
  0b01110, 0b11111, 0b11111, 0b11111,
  0b01110, 0b01110, 0b00100, 0b01110
};
static const uint8_t C_DIAMOND[8] = {
  0b00100, 0b01110, 0b11111, 0b11111,
  0b11111, 0b01110, 0b00100, 0b00000
};
static const uint8_t C_HEART[8] = {
  0b01010, 0b11111, 0b11111, 0b01110,
  0b01110, 0b00100, 0b00000, 0b00000
};
static const uint8_t C_STAR[8] = {
  0b00100, 0b01110, 0b11111, 0b11111,
  0b00100, 0b01110, 0b10101, 0b00000
};
#endif

void DisplayManager::begin() {
#if SCREEN_TYPE == SCREEN_TYPE_LCD
  Wire.begin(LCD_SDA, LCD_SCL);
  lcd.init();
  lcd.backlight();
  lcd.createChar(0, C_SHIELD);
  lcd.createChar(1, C_THREAT);
  lcd.createChar(2, C_RADAR);
  lcd.createChar(3, C_CHERRY);
  lcd.createChar(4, C_SEVEN);
  lcd.createChar(5, C_BAR);
  lcd.createChar(6, C_BELL);
  lcd.createChar(7, C_DIAMOND);
#endif

  _mode = DISP_RADAR;
  _alertActive = false;
  _spinPhase = 0;
}

#if SCREEN_TYPE == SCREEN_TYPE_LCD

static char _lastLine1[17] = "";
static char _lastLine2[17] = "";
static uint32_t _lastLCDUpdate = 0;

static void lcdPrint(const char* line1, const char* line2) {
  if (strcmp(line1, _lastLine1) == 0 && strcmp(line2, _lastLine2) == 0) return;
  strncpy(_lastLine1, line1, 16); _lastLine1[16] = 0;
  strncpy(_lastLine2, line2, 16); _lastLine2[16] = 0;
  lcd.setCursor(0, 0);
  lcd.print(line1);
  lcd.setCursor(0, 1);
  lcd.print(line2);
}

static void lcdForce(const char* line1, const char* line2) {
  strncpy(_lastLine1, line1, 16); _lastLine1[16] = 0;
  strncpy(_lastLine2, line2, 16); _lastLine2[16] = 0;
  _lastLine1[0] = ~_lastLine1[0]; // force redraw
  lcdPrint(line1, line2);
}

void DisplayManager::updateLCD(uint32_t now) {
  if (now - _lastLCDUpdate < 200) return;
  _lastLCDUpdate = now;

  if (_alertActive) {
    if (now - _alertStart > 2500) {
      _alertActive = false;
    } else {
      char buf[17];
      snprintf(buf, 17, "%-16s", _alertMsg);
      lcdPrint(buf, "  PRESS TO ACT!");
      return;
    }
  }

  switch (_mode) {
    case DISP_RADAR: drawRadarLCD(now); break;
    case DISP_THREATS: drawThreatLCD(); break;
    case DISP_STATUS: drawStatusLCD(); break;
    case DISP_RETALIATE: drawRetalLCD(); break;
    case DISP_STATS: drawStatsLCD(); break;
    case DISP_CASINO: drawCasinoLCD(now); break;
  }
}

void DisplayManager::drawRadarLCD(uint32_t now) {
  char line1[17], line2[17];
  int total = db.deviceCount();
  int threats = db.getThreatCount();
  int trackers = bleTracker.getTrackerCount();
  static int spin = 0;
  spin = (spin + 1) % 4;
  const char spinner[] = {'|', '/', '-', '\\'};

  snprintf(line1, 17, "%c %3d dev %c%2d thr",
    (char)2, total, (char)1, threats);

  if (retaliation.isActive()) {
    snprintf(line2, 17, "%c ATTACK %3ds  ",
      (char)1, retaliation.getTimeRemaining() / 1000);
  } else if (threats > 0) {
    snprintf(line2, 17, "%3d trkrs %c %3d%%",
      trackers, spinner[spin], (int)(wifiMon.getAnomalyScore() * 100));
  } else {
    snprintf(line2, 17, "%c CLEAN%c    %c  ",
      (char)0, spinner[spin], (char)2);
  }
  lcdPrint(line1, line2);
}

void DisplayManager::drawThreatLCD() {
  char line1[17], line2[17];
  int indices[5];
  int count = db.findSuspects(ANOMALY_SCORE_TRIGGER, indices, 5);

  if (count == 0) {
    lcdPrint(" NO THREATS    ", "  ALL CLEAR    ");
    return;
  }

  DeviceRecord* d = db.getDevice(indices[0]);
  if (!d) { lcdPrint(" ERROR         ", "                "); return; }

  float score = db.computeThreatScore(indices[0]);
  snprintf(line1, 17, "%c %02X:%02X:%02X    ",
    (char)1, d->mac[3], d->mac[4], d->mac[5]);
  snprintf(line2, 17, "%s %3d%%%-4s      ",
    d->vendor[0] ? d->vendor : "??",
    (int)(score * 100),
    score > 0.8f ? "HI" : score > 0.6f ? "MD" : "LO");
  lcdPrint(line1, line2);
}

void DisplayManager::drawStatusLCD() {
  char line1[17], line2[17];
  snprintf(line1, 17, "DEV%4d EV%5d  ", db.deviceCount(), (uint32_t)db.eventCount() % 100000);
  snprintf(line2, 17, "ANOM%3d%% %02dh%02dm",
    (int)(wifiMon.getAnomalyScore() * 100),
    (millis() / 3600000) % 24,
    (millis() / 60000) % 60);
  lcdPrint(line1, line2);
}

void DisplayManager::drawRetalLCD() {
  char line1[17], line2[17];
  if (retaliation.isActive()) {
    snprintf(line1, 17, "%c RETALIATION!", (char)1);
    snprintf(line2, 17, "PKTS%5d %3ds  ",
      retaliation.getPacketsSent(),
      retaliation.getTimeRemaining() / 1000);
  } else {
    int threats = db.getThreatCount();
    snprintf(line1, 17, "%c HOLD> ATTACK", (char)0);
    snprintf(line2, 17, " %d THREATS    ", threats);
  }
  lcdPrint(line1, line2);
}

void DisplayManager::drawStatsLCD() {
  char line1[17], line2[17];
  int total = db.deviceCount();
  int trackers = 0;
  for (int i = 0; i < min(total, 100); i++) {
    DeviceRecord* d = db.getDevice(i);
    if (d && (d->flags & DEVICE_TRACKER)) trackers++;
  }
  snprintf(line1, 17, "BLE%5d WIF%5d",
    bleTracker.getScanCount() % 100000,
    wifiMon.getProbeCount() % 100000);
  snprintf(line2, 17, "TRK%4d PSR%5dK",
    trackers, (int)(ESP.getFreePsram() / 1024));
  lcdPrint(line1, line2);
}

// ── CASINO SLOT MACHINE ──
static const uint8_t SYM_COUNT = 5;
static const char* SYM_NAMES[SYM_COUNT] = {
  "\x03", "\x04", "\x05", "\x06", "\x07"
};

void DisplayManager::drawCasinoLCD(uint32_t now) {
  char line1[17], line2[17];

  if (_spinPhase == 0) {
    // Start spinning
    _spinStart = now;
    _spinPhase = 1;
    _reel[0] = 0; _reel[1] = 0; _reel[2] = 0;
    lcdForce("  CASINO MODE   ", "   PRESS SPIN!  ");
    return;
  }

  if (_spinPhase == 1) {
    // All reels spinning
    if (now - _lastSpinTick > 80) {
      _lastSpinTick = now;
      _reel[0] = (_reel[0] + 1) % SYM_COUNT;
      _reel[1] = (_reel[1] + 1) % SYM_COUNT;
      _reel[2] = (_reel[2] + 1) % SYM_COUNT;
    }
    line1[0] = 0; line1[1] = 0;
    line1[2] = ' ';
    line1[3] = SYM_NAMES[_reel[0]][0];
    line1[4] = ' ';
    line1[5] = ' ';
    line1[6] = SYM_NAMES[_reel[1]][0];
    line1[7] = ' ';
    line1[8] = ' ';
    line1[9] = SYM_NAMES[_reel[2]][0];
    line1[10] = 0;
    line1[11] = 0;
    line1[12] = 0;
    line1[13] = 0;
    line1[14] = 0;
    line1[15] = 0;
    snprintf(line2, 17, " SPINNING...   ");

    if (now - _spinStart > 2000) {
      _spinPhase = 2;
      _spinStart = now;
    }
    lcdForce(line1, line2);
    return;
  }

  if (_spinPhase == 2) {
    // Reel 1 stopping
    if (now - _lastSpinTick > 80) {
      _lastSpinTick = now;
      _reel[1] = (_reel[1] + 1) % SYM_COUNT;
      _reel[2] = (_reel[2] + 1) % SYM_COUNT;
    }
    line1[0] = 0; line1[1] = 0;
    line1[2] = ' ';
    line1[3] = SYM_NAMES[_reel[0]][0];
    line1[4] = ' ';
    line1[5] = ' ';
    line1[6] = SYM_NAMES[_reel[1]][0];
    line1[7] = ' ';
    line1[8] = ' ';
    line1[9] = SYM_NAMES[_reel[2]][0];
    line1[10] = 0;
    line1[11] = 0;
    line1[12] = 0;
    line1[13] = 0;
    line1[14] = 0;
    line1[15] = 0;
    snprintf(line2, 17, " \x04\x04\x04  DING!  ");

    if (now - _spinStart > 1200) {
      _spinPhase = 3;
      _spinStart = now;
    }
    lcdForce(line1, line2);
    return;
  }

  if (_spinPhase == 3) {
    // Reel 2 stopping
    if (now - _lastSpinTick > 80) {
      _lastSpinTick = now;
      _reel[2] = (_reel[2] + 1) % SYM_COUNT;
    }
    line1[0] = 0; line1[1] = 0;
    line1[2] = ' ';
    line1[3] = SYM_NAMES[_reel[0]][0];
    line1[4] = ' ';
    line1[5] = ' ';
    line1[6] = SYM_NAMES[_reel[1]][0];
    line1[7] = ' ';
    line1[8] = ' ';
    line1[9] = SYM_NAMES[_reel[2]][0];
    line1[10] = 0;
    line1[11] = 0;
    line1[12] = 0;
    line1[13] = 0;
    line1[14] = 0;
    line1[15] = 0;
    snprintf(line2, 17, "  DING! DING!  ");

    if (now - _spinStart > 1200) {
      _spinPhase = 4;
      _spinStart = now;
    }
    lcdForce(line1, line2);
    return;
  }

  if (_spinPhase == 4) {
    // All stopped - show result
    line1[0] = 0; line1[1] = 0;
    line1[2] = ' ';
    line1[3] = SYM_NAMES[_reel[0]][0];
    line1[4] = ' ';
    line1[5] = ' ';
    line1[6] = SYM_NAMES[_reel[1]][0];
    line1[7] = ' ';
    line1[8] = ' ';
    line1[9] = SYM_NAMES[_reel[2]][0];
    line1[10] = 0;
    line1[11] = 0;
    line1[12] = 0;
    line1[13] = 0;
    line1[14] = 0;
    line1[15] = 0;

    if (_reel[0] == _reel[1] && _reel[1] == _reel[2]) {
      snprintf(line2, 17, " JACKPOT! \x03\x04\x05 ");
    } else if (_reel[0] == _reel[1] || _reel[1] == _reel[2]) {
      snprintf(line2, 17, "  WINNER!     ");
    } else {
      snprintf(line2, 17, "  TRY AGAIN   ");
    }
    lcdForce(line1, line2);

    if (now - _spinStart > 3000) {
      _spinPhase = 0; // restart
    }
    return;
  }
}

void DisplayManager::triggerCasino() {
  _spinPhase = 0;
  _mode = DISP_CASINO;
}

void DisplayManager::showSplash() {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("\x05\x04\x03 BOUCLIER \x03\x04\x05");
  lcd.setCursor(0, 1);
  lcd.print(" \x06 WROVER-B \x06 ");
  delay(2000);
}

#else // TFT mode
void DisplayManager::updateLCD(uint32_t) {}
void DisplayManager::drawRadarLCD(uint32_t) {}
void DisplayManager::drawThreatLCD() {}
void DisplayManager::drawStatusLCD() {}
void DisplayManager::drawRetalLCD() {}
void DisplayManager::drawStatsLCD() {}
void DisplayManager::drawCasinoLCD(uint32_t) {}
void DisplayManager::showSplash() {}
#endif

void DisplayManager::showStatusLine(const char* line1, const char* line2) {
#if SCREEN_TYPE == SCREEN_TYPE_LCD
  lcdPrint(line1, line2);
#endif
  Serial.printf("[DISP] %s | %s\n", line1, line2);
}

void DisplayManager::cycleMode() {
  _mode = (DisplayMode)((_mode + 1) % 6);
  if (_mode == DISP_CASINO) _spinPhase = 0;
}

void DisplayManager::flashAlert(const char* msg) {
  strncpy(_alertMsg, msg, sizeof(_alertMsg) - 1);
  _alertMsg[sizeof(_alertMsg) - 1] = 0;
  _alertActive = true;
  _alertStart = millis();
}
