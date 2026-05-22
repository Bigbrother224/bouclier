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
// Roulette wheel segments (6 phases for scroll animation)
static const uint8_t C_WHEEL0[8] = {
  0b11111, 0b10001, 0b10001, 0b10001,
  0b10001, 0b10001, 0b10001, 0b11111
};
static const uint8_t C_WHEEL1[8] = {
  0b01111, 0b11000, 0b11000, 0b11000,
  0b11000, 0b11000, 0b11000, 0b01111
};
static const uint8_t C_WHEEL2[8] = {
  0b00111, 0b11100, 0b11100, 0b11100,
  0b11100, 0b11100, 0b11100, 0b00111
};
static const uint8_t C_WHEEL3[8] = {
  0b10011, 0b01110, 0b01110, 0b01110,
  0b01110, 0b01110, 0b01110, 0b10011
};
static const uint8_t C_WHEEL4[8] = {
  0b11001, 0b00111, 0b00111, 0b00111,
  0b00111, 0b00111, 0b00111, 0b11001
};
static const uint8_t C_WHEEL5[8] = {
  0b11100, 0b00011, 0b00011, 0b00011,
  0b00011, 0b00011, 0b00011, 0b11100
};
static const uint8_t C_BALL[8] = {
  0b00000, 0b00100, 0b01110, 0b11111,
  0b11111, 0b01110, 0b00100, 0b00000
};
static const uint8_t C_RESULT[8] = {
  0b01110, 0b10001, 0b10001, 0b11111,
  0b11011, 0b11011, 0b10001, 0b01110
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
  lcd.createChar(3, C_WHEEL0);
  lcd.createChar(4, C_WHEEL1);
  lcd.createChar(5, C_WHEEL2);
  lcd.createChar(6, C_WHEEL3);
  lcd.createChar(7, C_WHEEL4);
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

// ── ROULETTE WHEEL ──
static const uint8_t WHEEL_CHARS[6] = {3, 4, 5, 6, 7, 5}; // custom char indices
static const int ROULETTE_NUMBERS[] = {
  0, 32, 15, 19, 4, 21, 2, 25, 17, 34, 6, 27, 13, 36, 11, 30,
  8, 23, 10, 5, 24, 16, 33, 1, 20, 14, 31, 9, 22, 18, 29, 7,
  28, 12, 35, 3, 26
};
static int _rouletteResult = -1;
static int _currentNumber = 0;
static uint32_t _animTick = 0;
static uint8_t _scrollPos = 0;

void DisplayManager::drawCasinoLCD(uint32_t now) {
  char line1[17], line2[17];

  if (_spinPhase == 0) {
    _spinStart = now;
    _spinPhase = 1;
    _scrollPos = 0;
    _currentNumber = 0;
    _rouletteResult = -1;
    _animTick = 0;
    lcdForce(" ROULETTE v1   ", "  LETS SPIN!   ");
    return;
  }

  if (_spinPhase == 1) {
    // Wheel spinning fast - scroll chars + numbers cycling
    if (now - _animTick > 40) {
      _animTick = now;
      _scrollPos = (_scrollPos + 1) % 16;
      _currentNumber = (_currentNumber + 1) % 37;
    }

    // Build wheel line: 16 chars scrolling left
    for (int i = 0; i < 16; i++) {
      int idx = (_scrollPos + i) % 6;
      line1[i] = WHEEL_CHARS[idx];
    }

    char numBuf[6];
    snprintf(numBuf, 6, "%02d", _currentNumber);
    snprintf(line2, 17, "%s -> %s     ",
      numBuf,
      (_currentNumber == 0) ? "00" :
      (_currentNumber % 2 == 0) ? "RED" : "BLK");

    if (now - _spinStart > 3000) {
      _spinPhase = 2;
      _spinStart = now;
      _rouletteResult = esp_random() % 37;
    }
    lcdForce(line1, line2);
    return;
  }

  if (_spinPhase == 2) {
    // Slow down - wheel decelerating, numbers slow down
    uint32_t elapsed = now - _spinStart;
    int delay = 40 + (elapsed / 2000) * 20; // slower over time
    if (delay > 200) delay = 200;

    if (now - _animTick > (uint32_t)delay) {
      _animTick = now;
      _scrollPos = (_scrollPos + 1) % 16;
      _currentNumber = (_currentNumber + 1) % 37;
    }

    for (int i = 0; i < 16; i++) {
      int idx = (_scrollPos + i) % 6;
      line1[i] = WHEEL_CHARS[idx];
    }

    char numBuf[6];
    snprintf(numBuf, 6, "%02d", _currentNumber);
    snprintf(line2, 17, "%s -> %s   ",
      numBuf,
      (_currentNumber == 0) ? "00" :
      (_currentNumber % 2 == 0) ? "RED" : "BLK");

    if (elapsed > 4000) {
      _spinPhase = 3;
      _spinStart = now;
    }
    lcdForce(line1, line2);
    return;
  }

  if (_spinPhase == 3) {
    // Stopped - show result
    int r = _rouletteResult;
    const char* color = (r == 0) ? "GREEN" : (r % 2 == 0) ? " RED " : "BLACK";

    // Wheel stopped: use RESULT char
    for (int i = 0; i < 16; i++) {
      line1[i] = (i % 6 < 5) ? 3 + (i % 6) : 4;
    }
    line1[5] = 7; // ball indicator
    line1[6] = 7;

    snprintf(line2, 17, "%c %d %s       ", (char)7, r, color);
    lcdForce(line1, line2);

    if (now - _spinStart > 4000) {
      _spinPhase = 0;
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
  lcd.write(3); lcd.write(4); lcd.write(5);
  lcd.print(" BOUCLIER ");
  lcd.write(6); lcd.write(7); lcd.write(5);
  lcd.setCursor(0, 1);
  lcd.write(7);
  lcd.print(" WROVER-B ");
  lcd.write(7);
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
