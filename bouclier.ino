// ── BOUCLIER v1.0 ──
// ESP32-WROVER-B Shield System
// Dual-Core: Core0 = Defense/Monitoring, Core1 = Retaliation
// 8MB PSRAM: device tracking database + temporal correlation matrix

#include "hardware.h"
#include "psram_db.h"
#include "ble_tracker.h"
#include "wifi_monitor.h"
#include "retaliation.h"
#include "display.h"
#include "web_dashboard.h"

#include <WiFi.h>
#include <esp_task_wdt.h>

TaskHandle_t defenseTaskHandle = nullptr;
TaskHandle_t retaliationTaskHandle = nullptr;

volatile bool systemReady = false;
volatile uint32_t bootTime = 0;

// ── Defense Task (Core 0) ──
void defenseTask(void* param) {
  esp_task_wdt_add(NULL);

  uint32_t lastDisplayUpdate = 0;
  uint32_t lastDbgPrint = 0;

  while (true) {
    esp_task_wdt_reset();
    uint32_t now = millis();

    bleTracker.update();
    wifiMon.update();

    static uint32_t lastThreatCheck = 0;
    if (now - lastThreatCheck > 5000) {
      lastThreatCheck = now;

      int indices[10];
      int count = db.findSuspects(ANOMALY_SCORE_TRIGGER, indices, 10);
      for (int i = 0; i < count; i++) {
        db.setFlag(indices[i], DEVICE_THREAT, true);
      }

      if (retaliation.isActive() == false && count >= 3) {
        display.flashAlert("THREATS!");
      }
    }

    if (now - lastDisplayUpdate > 200) {
      lastDisplayUpdate = now;
      display.updateLCD(now);
    }

    if (now - lastDbgPrint > 10000) {
      lastDbgPrint = now;
      db.printStats();
      Serial.printf("[SYS] Heap: %u KB | Threats: %d | Anomaly: %d%%\n",
        ESP.getFreeHeap() / 1024,
        db.getThreatCount(),
        (int)(wifiMon.getAnomalyScore() * 100));
    }

    vTaskDelay(pdMS_TO_TICKS(10));
  }
}

// ── Setup ──
void setup() {
  Serial.begin(115200);
  Serial.println("\n+--------------------------------+");
  Serial.println("|       BOUCLIER v1.0           |");
  Serial.println("|   ESP32-WROVER-B Shield       |");
  Serial.println("+--------------------------------+");

  if (!psramFound()) {
    Serial.println("[FATAL] No PSRAM! WROVER-B required.");
    while (1) delay(1000);
  }
  Serial.printf("[PSRAM] Size: %u KB  Free: %u KB\n",
    ESP.getPsramSize() / 1024, ESP.getFreePsram() / 1024);

  if (ESP.getPsramSize() < 4 * 1024 * 1024) {
    Serial.println("[WARN] < 4MB PSRAM, reducing DB size");
  }

  if (!db.begin()) {
    Serial.println("[FATAL] DB init failed!");
    while (1) delay(1000);
  }

  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASSWORD);
  Serial.printf("[WiFi] AP: %s / %s\n", AP_SSID, AP_PASSWORD);
  Serial.printf("[WiFi] IP: %s\n", WiFi.softAPIP().toString().c_str());

  bleTracker.begin();
  wifiMon.begin();
  retaliation.begin();
  display.begin();
  webDash.begin();

  esp_task_wdt_init(WDT_TIMEOUT, true);

  xTaskCreatePinnedToCore(defenseTask, "defense", 8192, nullptr, 2,
    &defenseTaskHandle, CORE_DEFENSE);

  xTaskCreatePinnedToCore(RetaliationEngine::task, "retaliation", 4096, &retaliation, 1,
    &retaliationTaskHandle, CORE_RETALIATION);

  bootTime = millis();
  systemReady = true;

  pinMode(LED_STATUS, OUTPUT);
  pinMode(BUTTON_RETALIATE, INPUT_PULLUP);

  display.showSplash();
  display.showStatusLine("BOUCLIER v1", "WROVER-B Ready");

  Serial.println("[SYS] Ready");
  Serial.printf("[SYS] Heap: %u KB | PSRAM: %u KB\n",
    ESP.getFreeHeap() / 1024, ESP.getFreePsram() / 1024);
}

// ── Loop (Core 1) ──
void loop() {
  static uint32_t lastButtonCheck = 0;
  static uint32_t lastLedToggle = 0;
  static bool ledState = false;
  uint32_t now = millis();

  webDash.update();

  if (now - lastButtonCheck > 50) {
    lastButtonCheck = now;
    static bool wasPressed = false;
    static uint32_t pressStart = 0;
    bool pressed = (digitalRead(BUTTON_RETALIATE) == LOW);

    if (pressed && !wasPressed) pressStart = now;

    if (pressed && wasPressed && (now - pressStart > 2000)) {
      if (!retaliation.isActive()) {
        retaliation.triggerFull();
        display.flashAlert("RETALIATION!");
        Serial.println("[BTN] Full attack!");
      }
      pressStart = now;
    }

    if (!pressed && wasPressed) {
      if (now - pressStart < 2000) {
        display.cycleMode();
        Serial.printf("[BTN] Mode: %d\n", display.getMode());
      }
    }
    wasPressed = pressed;
  }

  if (retaliation.isActive()) {
    digitalWrite(LED_STATUS, HIGH);
  } else if (wifiMon.isDeauthAttackDetected() || db.getThreatCount() > 0) {
    if (now - lastLedToggle > 100) {
      ledState = !ledState;
      digitalWrite(LED_STATUS, ledState);
      lastLedToggle = now;
    }
  } else {
    if (now - lastLedToggle > 2000) {
      ledState = !ledState;
      digitalWrite(LED_STATUS, ledState);
      lastLedToggle = now;
    }
  }

  vTaskDelay(pdMS_TO_TICKS(5));
}
