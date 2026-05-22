# BOUCLIER — ESP32-WROVER-B Shield System

Multi-layer detection and retaliation platform leveraging **8MB PSRAM** and **dual-core** architecture of the ESP32-WROVER-B.

## Architecture

```
┌──────────────────────────────────────────────────────────┐
│                    BOUCLIER                                 │
│                                                             │
│  CORE 0 (Defense)              CORE 1 (Retaliation)        │
│  ┌─────────────────┐          ┌─────────────────┐          │
│  │ BLE Tracker     │          │ WiFi Deauth     │          │
│  │ WiFi Monitor    │          │ BLE Spam        │          │
│  │ Anomaly Detect  │          │ Probe Flood     │          │
│  │ Display Update  │          │ Channel Sweep   │          │
│  └────────┬────────┘          └────────┬────────┘          │
│           │                            │                    │
│           └──────────┬─────────────────┘                    │
│                      ▼                                      │
│           ┌────────────────────┐                            │
│           │  PSRAM Database    │  ← 8MB heap space          │
│           │  (3M Device DB +   │                            │
│           │   2M Tracking Mat) │                            │
│           └────────────────────┘                            │
│                      ▲                                      │
│           ┌──────────┴──────────┐                           │
│           │  Web Dashboard      │ ← 192.168.4.1            │
│           │  TFT/LCD Display    │                           │
│           └─────────────────────┘                           │
└──────────────────────────────────────────────────────────┘
```

## Key Capabilities

### Detection
- **BLE tracker matrix**: Real-time temporal correlation of 30K+ devices in PSRAM
- **WiFi passive monitoring**: Probe request capture, deauth detection, AP scanning
- **Anomaly scoring**: RSSI trend analysis, device fingerprinting, threat correlation

### Retaliation
- **Multi-vector simultaneous attack**: WiFi deauth + BLE spam + probe flood
- **Auto-targeting**: Threat devices are prioritized
- **Channel sweep**: Rapid hop across 1/6/11 for maximum coverage

### PSRAM Advantage (WROVER-B only)
| Feature | WROOM (no PSRAM) | WROVER-B (8MB) |
|---------|------------------|-----------------|
| Device DB | ~200 | **30,000** |
| Tracking ring | ~100 events | **131,072 events** |
| Packet buffer | None | **2MB ring** |
| Concurrent attacks | 1 | **3 simultaneous** |
| Display buffer | N/A | **Full frame buffer** |

## Hardware Requirements

- **ESP32-WROVER-B** module (min 4MB PSRAM required)
- 16x2 LCD I2C or TFT display (optional)
- Analog joystick (optional)

## Quick Start

1. Install PlatformIO or Arduino IDE with ESP32 core 3.0+
2. Select board: `ESP32 WROVER Kit` or `ESP32 WROVER Module`
3. Enable PSRAM in tools menu
4. Partition scheme: `Huge APP (3MB No OTA/1MB SPIFFS)`
5. Flash and connect to `Bouclier` / `shield2026`

## Web Dashboard

```
http://192.168.4.1/
http://bouclier.local/
```

## License

MIT
