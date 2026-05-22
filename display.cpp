#include "display.h"
#include "hardware.h"
#include "retaliation.h"
#include "ble_tracker.h"
#include "wifi_monitor.h"

DisplayManager display;

#if SCREEN_TYPE == SCREEN_TYPE_TFT
#include <TFT_eSPI.h>
static TFT_eSPI tft;
static TFT_eSprite spr(&tft);

// Colors
#define C_BG       0x0000
#define C_TEXT     0xFFFF
#define C_MUTED    0x8410
#define C_ACCENT   0x07FF  // cyan
#define C_RED      0xF800
#define C_GREEN    0x07E0
#define C_ORANGE   0xFD20
#define C_YELLOW   0xFFE0
#define C_DARK     0x2104
#endif

void DisplayManager::begin() {
#if SCREEN_TYPE == SCREEN_TYPE_TFT
  beginTFT();
#else
  Serial.println("[DISP] LCD mode (16x2)");
#endif
  _mode = DISP_RADAR;
  _alertActive = false;
  _scanAngle = 0.0f;
}

#if SCREEN_TYPE == SCREEN_TYPE_TFT
void DisplayManager::beginTFT() {
  tft.begin();
  tft.setRotation(1);
  tft.fillScreen(C_BG);
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(C_ACCENT);
  tft.drawString("BOUCLIER", tft.width() / 2, 80, 4);
  tft.setTextColor(C_MUTED);
  tft.drawString("Shield System v1", tft.width() / 2, 120, 2);
  tft.drawString("PSRAM: " + String(ESP.getPsramSize() / 1024) + " KB", tft.width() / 2, 150, 2);
  delay(1500);
}

void DisplayManager::updateTFT(DisplayMode mode, uint32_t now) {
  if (now - _lastFrame < 100) return;
  _lastFrame = now;

  // Alert overlay
  if (_alertActive) {
    if (now - _alertStart > 3000) {
      _alertActive = false;
    } else {
      tft.fillScreen(C_RED);
      tft.setTextColor(C_TEXT, C_RED);
      tft.setTextDatum(MC_DATUM);
      tft.drawString(_alertMsg, tft.width() / 2, tft.height() / 2 - 10, 2);
      tft.drawString("THREAT DETECTED", tft.width() / 2, tft.height() / 2 + 15, 4);
      return;
    }
  }

  switch (mode) {
    case DISP_RADAR: drawRadarView(); break;
    case DISP_THREATS: drawThreatList(); break;
    case DISP_STATUS: drawStatusView(); break;
    case DISP_RETALIATE: drawRetaliationView(); break;
    case DISP_STATS: drawStatsView(); break;
  }
}

void DisplayManager::drawRadarView() {
  spr.createSprite(TFT_WIDTH, TFT_HEIGHT);
  spr.fillSprite(C_BG);

  int cx = TFT_WIDTH / 2;
  int cy = TFT_HEIGHT / 2;
  int rMax = 100;

  // Grid rings
  spr.drawCircle(cx, cy, rMax, C_DARK);
  spr.drawCircle(cx, cy, rMax * 2 / 3, C_DARK);
  spr.drawCircle(cx, cy, rMax / 3, C_DARK);

  // Scanning line
  _scanAngle += 0.03f;
  if (_scanAngle > TWO_PI) _scanAngle -= TWO_PI;
  int lx = cx + rMax * cos(_scanAngle);
  int ly = cy + rMax * sin(_scanAngle);
  spr.drawLine(cx, cy, lx, ly, C_ACCENT);

  // Plot devices
  int totalDevices = min(db.deviceCount(), 200);
  int threatCount = 0;

  for (int i = 0; i < totalDevices; i++) {
    DeviceRecord* d = db.getDevice(i);
    if (!d) continue;
    if (d->flags & DEVICE_OWNER) continue;

    float score = db.computeThreatScore(i);
    float angle = (float)(d->mac[5] + d->mac[4] * 256) / 65535.0f * TWO_PI;
    float dist = constrain(1.0f - (float)(-d->rssi - 30) / 70.0f, 0.1f, 1.0f);
    int px = cx + rMax * dist * cos(angle);
    int py = cy + rMax * dist * sin(angle);

    uint16_t color;
    if (score > 0.8f) {
      color = C_RED;
      threatCount++;
    } else if (score > 0.5f) {
      color = C_ORANGE;
    } else if (score > 0.2f) {
      color = C_YELLOW;
    } else {
      color = C_GREEN;
    }

    spr.fillCircle(px, py, 3, color);
  }

  // Center marker
  spr.fillCircle(cx, cy, 5, C_ACCENT);
  spr.drawString("YOU", cx, cy + 10, 1);

  // Info overlay
  spr.setTextColor(C_TEXT);
  spr.drawString(String(totalDevices) + " devices", 5, 5, 1);
  spr.setTextColor(C_RED);
  spr.drawString(String(threatCount) + " threats", 5, 16, 1);
  spr.setTextColor(C_ACCENT);
  spr.drawString("RADAR", TFT_WIDTH - 5, 5, 1);

  spr.pushSprite(0, 0);
  spr.deleteSprite();
}

void DisplayManager::drawThreatList() {
  spr.createSprite(TFT_WIDTH, TFT_HEIGHT);
  spr.fillSprite(C_BG);

  spr.setTextColor(C_RED);
  spr.drawString("THREATS", TFT_WIDTH / 2, 10, 2);

  int indices[20];
  int count = db.findSuspects(ANOMALY_SCORE_TRIGGER, indices, 20);

  int y = 30;
  for (int i = 0; i < min(count, 8); i++) {
    DeviceRecord* d = db.getDevice(indices[i]);
    if (!d) continue;
    float score = db.computeThreatScore(indices[i]);

    char line[40];
    int barLen = (int)(score * 40);
    snprintf(line, sizeof(line), "%02X:%02X:%02X  %d%% %s",
      d->mac[3], d->mac[4], d->mac[5],
      (int)(score * 100),
      d->vendor);

    spr.setTextColor(score > 0.8f ? C_RED : C_ORANGE);
    spr.drawString(line, 5, y, 1);
    spr.fillRect(5, y + 10, barLen, 4, score > 0.8f ? C_RED : C_ORANGE);
    y += 22;
  }

  if (count == 0) {
    spr.setTextColor(C_GREEN);
    spr.drawString("No threats detected", TFT_WIDTH / 2, TFT_HEIGHT / 2, 2);
  }

  spr.setTextColor(C_MUTED);
  spr.drawString("MODE: THREATS", TFT_WIDTH / 2, TFT_HEIGHT - 10, 1);
  spr.pushSprite(0, 0);
  spr.deleteSprite();
}

void DisplayManager::drawStatusView() {
  spr.createSprite(TFT_WIDTH, TFT_HEIGHT);
  spr.fillSprite(C_BG);

  spr.setTextColor(C_ACCENT);
  spr.drawString("SYSTEM STATUS", TFT_WIDTH / 2, 5, 2);

  int y = 30;
  auto drawStat = [&](const char* label, const char* value, uint16_t color) {
    spr.setTextColor(C_MUTED);
    spr.drawString(label, 5, y, 1);
    spr.setTextColor(color);
    spr.drawString(value, 120, y, 1);
    y += 14;
  };

  // PSRAM
  char buf[32];
  snprintf(buf, sizeof(buf), "%u / %u KB",
    db.getPsramUsage() / 1024, ESP.getPsramSize() / 1024);
  drawStat("PSRAM:", buf, C_TEXT);

  snprintf(buf, sizeof(buf), "%d", db.deviceCount());
  drawStat("Devices:", buf, C_ACCENT);

  snprintf(buf, sizeof(buf), "%u", (uint32_t)db.eventCount());
  drawStat("Events:", buf, C_ACCENT);

  snprintf(buf, sizeof(buf), "%d", db.getThreatCount());
  drawStat("Threats:", buf, db.getThreatCount() > 0 ? C_RED : C_GREEN);

  snprintf(buf, sizeof(buf), "%u", bleTracker.getScanCount());
  drawStat("BLE Scans:", buf, C_TEXT);

  snprintf(buf, sizeof(buf), "%u", wifiMon.getProbeCount());
  drawStat("Probes:", buf, C_TEXT);

  snprintf(buf, sizeof(buf), "%u", wifiMon.getDeauthCount());
  drawStat("Deauths:", buf, wifiMon.isDeauthAttackDetected() ? C_RED : C_TEXT);

  // Anomaly bar
  float anomaly = wifiMon.getAnomalyScore();
  spr.setTextColor(C_MUTED);
  spr.drawString("Anomaly:", 5, y, 1);
  spr.fillRect(120, y, 100, 8, C_DARK);
  spr.fillRect(120, y, (int)(anomaly * 100), 8,
    anomaly > 0.7f ? C_RED : (anomaly > 0.3f ? C_ORANGE : C_GREEN));
  snprintf(buf, sizeof(buf), "%d%%", (int)(anomaly * 100));
  spr.setTextColor(C_TEXT);
  spr.drawString(buf, 225, y, 1);

  // Retaliation status
  y += 16;
  spr.setTextColor(retaliation.isActive() ? C_RED : C_GREEN);
  spr.drawString(retaliation.isActive() ? "RETALIATION ACTIVE" : "Standing by", TFT_WIDTH / 2, y, 2);

  spr.setTextColor(C_MUTED);
  spr.drawString("MODE: STATUS", TFT_WIDTH / 2, TFT_HEIGHT - 10, 1);
  spr.pushSprite(0, 0);
  spr.deleteSprite();
}

void DisplayManager::drawRetaliationView() {
  spr.createSprite(TFT_WIDTH, TFT_HEIGHT);
  spr.fillSprite(C_BG);

  spr.setTextColor(C_RED);
  spr.drawString("RETALIATION", TFT_WIDTH / 2, 10, 2);

  if (retaliation.isActive()) {
    spr.setTextColor(C_RED);
    spr.fillRect(10, 30, TFT_WIDTH - 20, 30, C_RED);
    spr.setTextColor(C_TEXT);
    spr.drawString("ATTACK IN PROGRESS", TFT_WIDTH / 2, 38, 2);
    spr.setTextColor(C_RED);

    char buf[32];
    snprintf(buf, sizeof(buf), "Packets: %u", retaliation.getPacketsSent());
    spr.drawString(buf, TFT_WIDTH / 2, 75, 2);

    snprintf(buf, sizeof(buf), "Time: %us", retaliation.getTimeRemaining() / 1000);
    spr.drawString(buf, TFT_WIDTH / 2, 100, 2);

    // Progress bar
    float progress = 1.0f - (float)retaliation.getTimeRemaining() / RETALIATION_DURATION_MS;
    spr.fillRect(20, 125, TFT_WIDTH - 40, 10, C_DARK);
    spr.fillRect(20, 125, (TFT_WIDTH - 40) * progress, 10, C_RED);
  } else {
    spr.setTextColor(C_MUTED);
    spr.drawString("Press button or tap to", TFT_WIDTH / 2, 70, 2);
    spr.drawString("activate full retaliation", TFT_WIDTH / 2, 90, 2);
    spr.setTextColor(C_MUTED);
    spr.drawString("Standing by", TFT_WIDTH / 2, 130, 2);

    // Auto-retaliation status
    spr.setTextColor(C_MUTED);
    spr.drawString("Auto: " + String(db.getThreatCount()) + " threats", TFT_WIDTH / 2, 160, 1);
  }

  spr.setTextColor(C_MUTED);
  spr.drawString("MODE: ATTACK", TFT_WIDTH / 2, TFT_HEIGHT - 10, 1);
  spr.pushSprite(0, 0);
  spr.deleteSprite();
}

void DisplayManager::drawStatsView() {
  spr.createSprite(TFT_WIDTH, TFT_HEIGHT);
  spr.fillSprite(C_BG);

  spr.setTextColor(C_ACCENT);
  spr.drawString("STATISTICS", TFT_WIDTH / 2, 5, 2);

  int y = 30;
  char buf[64];

  // Pie chart of device types
  int typeCounts[8] = {0};
  for (int i = 0; i < db.deviceCount(); i++) {
    DeviceRecord* d = db.getDevice(i);
    if (d && d->deviceType < 8) typeCounts[d->deviceType]++;
  }

  const char* typeNames[] = {"Unknown", "Phone", "Tablet", "Laptop", "Wearable", "Tracker", "Speaker", "Other"};
  const uint16_t typeColors[] = {C_MUTED, C_BLUE, C_YELLOW, C_ORANGE, C_GREEN, C_RED, C_ACCENT, C_MUTED};

  for (int t = 0; t < 8; t++) {
    if (typeCounts[t] == 0) continue;
    spr.setTextColor(typeColors[t]);
    int barLen = (typeCounts[t] * 80) / max(db.deviceCount(), 1);
    snprintf(buf, sizeof(buf), "%s: %d", typeNames[t], typeCounts[t]);
    spr.drawString(buf, 5, y, 1);
    spr.fillRect(90, y + 2, barLen, 6, typeColors[t]);
    y += 14;
  }

  y += 10;
  snprintf(buf, sizeof(buf), "Uptime: %u min", millis() / 60000);
  spr.setTextColor(C_MUTED);
  spr.drawString(buf, 5, y, 1);

  y += 14;
  snprintf(buf, sizeof(buf), "Heap: %u KB free", ESP.getFreeHeap() / 1024);
  spr.drawString(buf, 5, y, 1);

  spr.pushSprite(0, 0);
  spr.deleteSprite();
}
#endif

void DisplayManager::showStatusLine(const char* line1, const char* line2) {
#if SCREEN_TYPE == SCREEN_TYPE_LCD
  // Would use LiquidCrystal_I2C here
  Serial.printf("[DISP] %s | %s\n", line1, line2);
#else
  Serial.printf("[DISP] %s | %s\n", line1, line2);
#endif
}

void DisplayManager::showSplash() {
#if SCREEN_TYPE == SCREEN_TYPE_TFT
  tft.fillScreen(C_BG);
  tft.setTextDatum(MC_DATUM);
  tft.setTextColor(C_ACCENT);
  tft.drawString("BOUCLIER", TFT_WIDTH / 2, TFT_HEIGHT / 2 - 20, 4);
  tft.setTextColor(C_MUTED);
  tft.drawString("Shield System", TFT_WIDTH / 2, TFT_HEIGHT / 2 + 15, 2);
  tft.drawString("v1.0 - WROVER-B", TFT_WIDTH / 2, TFT_HEIGHT / 2 + 35, 1);
#endif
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
