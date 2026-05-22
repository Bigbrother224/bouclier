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

static const uint8_t BATMAN[8] = {
  0b00000, 0b00000, 0b01110, 0b11111,
  0b11111, 0b11111, 0b10001, 0b00000
};
static const uint8_t THREAT[8] = {
  0b00100, 0b01110, 0b01110, 0b11111,
  0b11111, 0b11111, 0b11111, 0b01110
};
static const uint8_t SHIELD[8] = {
  0b11111, 0b10001, 0b10001, 0b01010,
  0b01010, 0b00100, 0b01110, 0b00000
};
static const uint8_t RADAR[8] = {
  0b00000, 0b01110, 0b10001, 0b00101,
  0b01001, 0b10001, 0b01110, 0b00000
};
#endif

void DisplayManager::begin() {
#if SCREEN_TYPE == SCREEN_TYPE_LCD
  Wire.begin(LCD_SDA, LCD_SCL);
  lcd.init();
  lcd.backlight();
  lcd.createChar(0, SHIELD);
  lcd.createChar(1, THREAT);
  lcd.createChar(2, RADAR);
#endif

  _mode = DISP_RADAR;
  _alertActive = false;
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

static void drawProgressBar(int col, int row, int width, float val) {
  int filled = (int)(val * width);
  lcd.setCursor(col, row);
  for (int i = 0; i < width; i++) {
    lcd.write(i < filled ? 0xFF : 0xFE);
  }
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
  }
}

void DisplayManager::drawRadarLCD(uint32_t now) {
  char line1[17], line2[17];

  int total = db.deviceCount();
  int threats = db.getThreatCount();
  int trackers = bleTracker.getTrackerCount();

  // Animated radar spinner
  static int spin = 0;
  spin = (spin + 1) % 4;
  const char spinner[] = {'|', '/', '-', '\\'};

  snprintf(line1, 17, "\x02 %3d dev\x01 %2d thr  ", total, threats);

  if (retaliation.isActive()) {
    snprintf(line2, 17, "\x01 ATTACK %3ds  ", retaliation.getTimeRemaining() / 1000);
  } else if (threats > 0) {
    snprintf(line2, 17, "%3d trckrs %c  %3d%%", trackers, spinner[spin],
      (int)(wifiMon.getAnomalyScore() * 100));
  } else {
    snprintf(line2, 17, "\x0 CLEAN    %c    ", spinner[spin]);
  }

  lcdPrint(line1, line2);
}

void DisplayManager::drawThreatLCD() {
  char line1[17], line2[17];
  int indices[5];
  int count = db.findSuspects(ANOMALY_SCORE_TRIGGER, indices, 5);

  if (count == 0) {
    lcdPrint(" NO THREATS    ", "  ALL CLEAR \x0 ");
    return;
  }

  DeviceRecord* d = db.getDevice(indices[0]);
  if (!d) { lcdPrint(" ERROR         ", "                "); return; }

  float score = db.computeThreatScore(indices[0]);
  snprintf(line1, 17, "\x01 %02X:%02X:%02X    ", d->mac[3], d->mac[4], d->mac[5]);
  snprintf(line2, 17, "%s %3d%%%-4s      ", d->vendor[0] ? d->vendor : "??",
    (int)(score * 100), score > 0.8f ? "HI" : score > 0.6f ? "MD" : "LO");

  lcdPrint(line1, line2);
}

void DisplayManager::drawStatusLCD() {
  char line1[17], line2[17];

  snprintf(line1, 17, "DEV %4d EV %4d  ", db.deviceCount(), (uint32_t)db.eventCount() % 10000);
  snprintf(line2, 17, "ANOM %3d%% %4dh%02d ",
    (int)(wifiMon.getAnomalyScore() * 100),
    (millis() / 3600000) % 24,
    (millis() / 60000) % 60);
  lcdPrint(line1, line2);
}

void DisplayManager::drawRetalLCD() {
  char line1[17], line2[17];

  if (retaliation.isActive()) {
    snprintf(line1, 17, "\x01 RETALIATION! ");
    snprintf(line2, 17, "PKTS %4d %3ds  ",
      retaliation.getPacketsSent(),
      retaliation.getTimeRemaining() / 1000);
  } else {
    int threats = db.getThreatCount();
    snprintf(line1, 17, " HOLD-> ATTACK  ");
    snprintf(line2, 17, " %d THREATS     ", threats);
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

  snprintf(line1, 17, "BLE %4u WIF %4u ",
    bleTracker.getScanCount() % 10000,
    wifiMon.getProbeCount() % 10000);
  snprintf(line2, 17, "TRK %4d PSR %4dK",
    trackers, (int)(ESP.getFreePsram() / 1024));
  lcdPrint(line1, line2);
}

void DisplayManager::showSplash() {
  lcd.clear();
  lcd.setCursor(0, 0);
  lcd.print("\x0 BOUCLIER v1 ");
  lcd.setCursor(0, 1);
  lcd.print(" WROVER-B SHIELD");
  delay(2000);
}

#else // TFT mode
void DisplayManager::updateLCD(uint32_t) {}
void DisplayManager::drawRadarLCD(uint32_t) {}
void DisplayManager::drawThreatLCD() {}
void DisplayManager::drawStatusLCD() {}
void DisplayManager::drawRetalLCD() {}
void DisplayManager::drawStatsLCD() {}
void DisplayManager::showSplash() {}
#endif

void DisplayManager::showStatusLine(const char* line1, const char* line2) {
#if SCREEN_TYPE == SCREEN_TYPE_LCD
  lcdPrint(line1, line2);
#endif
  Serial.printf("[DISP] %s | %s\n", line1, line2);
}

void DisplayManager::cycleMode() {
  _mode = (DisplayMode)((_mode + 1) % 5);
}

void DisplayManager::flashAlert(const char* msg) {
  strncpy(_alertMsg, msg, sizeof(_alertMsg) - 1);
  _alertMsg[sizeof(_alertMsg) - 1] = 0;
  _alertActive = true;
  _alertStart = millis();
}
