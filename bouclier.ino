// ── BOUCLIER ──
// ESP32-WROVER-B Shield System
// Dual-Core: Core0 = Defense/Monitoring, Core1 = Retaliation
// 8MB PSRAM for device tracking database + temporal correlation matrix

#include "hardware.h"
#include "psram_db.h"
#include "ble_tracker.h"
#include "wifi_monitor.h"
#include "retaliation.h"
#include "display.h"
#include "web_dashboard.h"

#include <WiFi.h>
#include <esp_psram.h>
#include <esp_task_wdt.h>

// ── Task handles ──
TaskHandle_t defenseTaskHandle = nullptr;
TaskHandle_t retaliationTaskHandle = nullptr;

// ── Shared state ──
volatile bool systemReady = false;
volatile uint32_t bootTime = 0;

// ── Defense Task (Core 0) ──
// Continuous monitoring: BLE scanning, WiFi promiscuous, anomaly detection
void defenseTask(void* param) {
  esp_task_wdt_add(NULL);

  uint32_t lastDisplayUpdate = 0;
  uint32_t lastDbgPrint = 0;

  while (true) {
    esp_task_wdt_reset();
    uint32_t now = millis();

    bleTracker.update();
    wifiMon.update();

    // Periodic threat scan
    static uint32_t lastThreatCheck = 0;
    if (now - lastThreatCheck > 5000) {
      lastThreatCheck = now;

      int indices[10];
      int count = db.findSuspects(ANOMALY_SCORE_TRIGGER, indices, 10);

      // Flag threats
      for (int i = 0; i < count; i++) {
        db.setFlag(indices[i], DEVICE_THREAT, true);
      }

      // Auto-retaliation check
      if (retaliation.isActive() == false && count >= 3) {
        display.flashAlert("Multiple threats detected!");
      }
    }

    // Update display
    if (now - lastDisplayUpdate > 100) {
      lastDisplayUpdate = now;
#if SCREEN_TYPE == SCREEN_TYPE_TFT
      display.updateTFT(display.getMode(), now);
#endif
    }

    // Debug print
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
  Serial.println("\n╔══════════════════════════════╗");
  Serial.println(  "║        BOUCLIER v1.0          ║");
  Serial.println(  "║   ESP32-WROVER-B Shield       ║");
  Serial.println(  "╚══════════════════════════════╝");

  // Check PSRAM
  if (!psramFound()) {
    Serial.println("[FATAL] No PSRAM detected! WROVER-B required.");
    while (1) delay(1000);
  }
  Serial.printf("[PSRAM] Size: %u KB\n", ESP.getPsramSize() / 1024);
  Serial.printf("[PSRAM] Free: %u KB\n", ESP.getFreePsram() / 1024);

  // Check WROVER-B (PSRAM >= 4MB)
  if (ESP.getPsramSize() < 4 * 1024 * 1024) {
    Serial.println("[WARN] Less than 4MB PSRAM - limiting database size");
  }

  // Init PSRAM database
  if (!db.begin()) {
    Serial.println("[FATAL] Database init failed!");
    while (1) delay(1000);
  }

  // Init WiFi (promiscuous + AP)
  WiFi.mode(WIFI_AP_STA);
  wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
  esp_wifi_init(&cfg);
  esp_wifi_set_storage(WIFI_STORAGE_RAM);
  esp_wifi_set_mode(WIFI_MODE_AP_STA);
  esp_wifi_start();
  WiFi.softAP(AP_SSID, AP_PASSWORD);
  Serial.printf("[WiFi] AP: %s / %s\n", AP_SSID, AP_PASSWORD);
  Serial.print("[WiFi] IP: ");
  Serial.println(WiFi.softAPIP());

  // Init modules
  bleTracker.begin();
  wifiMon.begin();
  retaliation.begin();
  display.begin();
  webDash.begin();

  // WDT config
  esp_task_wdt_init(WDT_TIMEOUT, true);

  // Launch defense task on Core 0
  xTaskCreatePinnedToCore(
    defenseTask,
    "defense",
    8192,
    nullptr,
    2,
    &defenseTaskHandle,
    CORE_DEFENSE
  );

  // Launch retaliation task on Core 1
  xTaskCreatePinnedToCore(
    RetaliationEngine::task,
    "retaliation",
    4096,
    &retaliation,
    1,
    &retaliationTaskHandle,
    CORE_RETALIATION
  );

  bootTime = millis();
  systemReady = true;

  pinMode(LED_STATUS, OUTPUT);
  pinMode(BUTTON_RETALIATE, INPUT_PULLUP);

  display.showSplash();
  display.showStatusLine("BOUCLIER v1", "WROVER-B Ready");

  Serial.println("[SYS] System ready");
  Serial.printf("[SYS] Free heap: %u KB | Free PSRAM: %u KB\n",
    ESP.getFreeHeap() / 1024, ESP.getFreePsram() / 1024);
}

// ── Main Loop (runs on Core 1 alongside retaliation) ──
// Handles: web server, button input, low-priority tasks
void loop() {
  static uint32_t lastButtonCheck = 0;
  static uint32_t lastLedToggle = 0;
  static bool ledState = false;
  uint32_t now = millis();

  // Web server
  webDash.update();

  // Button: cycle display mode on short press, retaliate on long press
  if (now - lastButtonCheck > 50) {
    lastButtonCheck = now;
    static bool buttonWasPressed = false;
    static uint32_t buttonPressStart = 0;
    bool buttonPressed = (digitalRead(BUTTON_RETALIATE) == LOW);

    if (buttonPressed && !buttonWasPressed) {
      buttonPressStart = now;
    }

    if (buttonPressed && buttonWasPressed && (now - buttonPressStart > 2000)) {
      // Long press: retaliate
      if (!retaliation.isActive()) {
        retaliation.triggerFull();
        display.flashAlert("RETALIATION!");
        Serial.println("[BTN] Retaliation triggered!");
      }
      buttonPressStart = now; // reset to avoid re-trigger
    }

    if (!buttonPressed && buttonWasPressed) {
      if (now - buttonPressStart < 2000) {
        // Short press: cycle display mode
        display.cycleMode();
        Serial.printf("[BTN] Display mode: %d\n", display.getMode());
      }
    }

    buttonWasPressed = buttonPressed;
  }

  // LED: heartbeat (slow) / threat alert (fast) / retaliation (solid)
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
