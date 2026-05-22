#include "wifi_monitor.h"
#include "hardware.h"

#include <WiFi.h>
#include <esp_wifi.h>

WiFiMonitor wifiMon;

extern "C" {
  esp_err_t esp_wifi_set_promiscuous(bool en);
  esp_err_t esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb);
}

void WiFiMonitor::begin() {
  esp_wifi_set_promiscuous_rx_cb(promiscuousCallback);

  _probeCount = 0;
  _deauthCount = 0;
  _anomalyScore = 0.0f;
  _deauthSpike = false;
  memset(_deauthTimestamps, 0, sizeof(_deauthTimestamps));

  // Start promiscuous mode
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);
}

void WiFiMonitor::update() {
  uint32_t now = millis();

  // Check deauth rate every second
  if (now - _lastDeauthCheck > 1000) {
    uint32_t currentCount = _deauthCount;
    uint32_t rate = currentCount - _deauthLastCount;

    _deauthSpike = (rate > 20);

    // Update anomaly score based on deauth rate
    float deauthAnomaly = constrain((float)rate / 50.0f, 0.0f, 1.0f);
    _anomalyScore = max(_anomalyScore, deauthAnomaly);

    _deauthLastCount = currentCount;
    _lastDeauthCheck = now;
  }

  // Periodic AP scan (every 30s)
  if (now - _lastScan > 30000 && !_scanning) {
    _scanning = true;
    WiFi.scanNetworks(true);
  }

  if (_scanning) {
    int result = WiFi.scanComplete();
    if (result >= 0) {
      _scanning = false;
      _lastScan = now;

      // Feed APs into device DB
      for (int i = 0; i < min(result, 30); i++) {
        uint8_t bssid[6];
        WiFi.BSSID(i).getBytes(bssid, 6);
        int idx = db.findDevice(bssid);
        if (idx < 0) {
          idx = db.addDevice(bssid, WiFi.RSSI(i), WiFi.channel(i), nullptr);
        } else {
          db.updateDevice(idx, WiFi.RSSI(i), WiFi.channel(i));
        }
      }
      WiFi.scanDelete();
    }
  }
}

int WiFiMonitor::scanAPs(APInfo* out, int maxOut) {
  int count = WiFi.scanComplete();
  if (count <= 0) return 0;

  int outCount = 0;
  for (int i = 0; i < min(count, maxOut); i++) {
    APInfo& ap = out[outCount];
    WiFi.BSSID(i).getBytes(ap.bssid, 6);
    ap.rssi = WiFi.RSSI(i);
    ap.channel = WiFi.channel(i);
    ap.encryption = WiFi.encryptionType(i);
    strncpy(ap.ssid, WiFi.SSID(i).c_str(), sizeof(ap.ssid) - 1);
    ap.ssid[sizeof(ap.ssid) - 1] = 0;
    ap.isEvilTwin = false;

    // Check for evil twin: same SSID, different BSSID
    for (int j = 0; j < outCount; j++) {
      if (strcmp(ap.ssid, out[j].ssid) == 0 &&
          memcmp(ap.bssid, out[j].bssid, 6) != 0) {
        ap.isEvilTwin = true;
        out[j].isEvilTwin = true;
      }
    }
    outCount++;
  }
  return outCount;
}

int WiFiMonitor::getSuspiciousProbes(uint8_t macs[][6], int maxOut) {
  int count = 0;
  uint32_t now = millis();

  for (uint32_t i = 0; i < PROBE_RING_SIZE && count < maxOut; i++) {
    uint32_t idx = (_probeRingIdx + PROBE_RING_SIZE - 1 - i) % PROBE_RING_SIZE;
    ProbeRequest* p = &_probeRing[idx];
    if (p->timestamp == 0) break;
    if (now - p->timestamp > 60000) break;

    int devIdx = db.findDevice(p->mac);
    if (devIdx >= 0) {
      float score = db.computeThreatScore(devIdx);
      if (score > ANOMALY_SCORE_TRIGGER) {
        memcpy(macs[count], p->mac, 6);
        count++;
      }
    }
  }
  return count;
}

void WiFiMonitor::promiscuousCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;

  switch (type) {
    case WIFI_PKT_MGMT: {
      uint8_t* frame = pkt->payload;
      uint8_t frameType = frame[0] & 0x0F;
      uint8_t frameSubtype = (frame[0] >> 4) & 0x0F;

      // Deauth frame (type 0, subtype 12)
      if (frameType == 0 && frameSubtype == 12) {
        wifiMon._deauthCount++;
        uint32_t now = millis();
        wifiMon._deauthTimestamps[wifiMon._deauthIdx++ % DEAUTH_WINDOW] = now;

        // Log the deauth source
        uint8_t* sa = &frame[10];
        uint8_t* da = &frame[4];

        int idx = db.findDevice(sa);
        if (idx < 0) {
          idx = db.addDevice(sa, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel, nullptr);
        } else {
          db.updateDevice(idx, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel);
        }
        if (idx >= 0) db.setFlag(idx, DEVICE_THREAT, true);
      }

      // Probe request (type 0, subtype 4)
      if (frameType == 0 && frameSubtype == 4) {
        wifiMon._probeCount++;

        uint8_t* sa = &frame[10];

        // Store in probe ring
        ProbeRequest* pr = &wifiMon._probeRing[wifiMon._probeRingIdx % PROBE_RING_SIZE];
        memcpy(pr->mac, sa, 6);
        pr->rssi = pkt->rx_ctrl.rssi;
        pr->channel = pkt->rx_ctrl.channel;
        pr->timestamp = millis();

        // Extract SSID from tagged params
        int offset = 24;
        while (offset < pkt->rx_ctrl.sig_len - 2) {
          uint8_t tagNum = frame[offset];
          uint8_t tagLen = frame[offset + 1];
          if (tagNum == 0 && tagLen > 0 && tagLen <= 32) {
            memcpy(pr->ssid, &frame[offset + 2], tagLen);
            pr->ssid[tagLen] = 0;
            break;
          }
          offset += 2 + tagLen;
        }

        wifiMon._probeRingIdx++;

        // Feed into PSRAM database
        int idx = db.findDevice(sa);
        if (idx < 0) {
          idx = db.addDevice(sa, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel, nullptr);
        } else {
          db.updateDevice(idx, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel);
        }
      }
      break;
    }
    default:
      break;
  }
}
