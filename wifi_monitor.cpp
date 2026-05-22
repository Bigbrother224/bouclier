#include "wifi_monitor.h"
#include "hardware.h"

#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_wifi_types.h>

WiFiMonitor wifiMon;

void WiFiMonitor::begin() {
  _probeCount = 0;
  _deauthCount = 0;
  _anomalyScore = 0.0f;
  _deauthSpike = false;
  memset(_deauthTimestamps, 0, sizeof(_deauthTimestamps));

  esp_wifi_set_promiscuous_rx_cb(promiscuousCallback);
  esp_wifi_set_promiscuous(true);
  esp_wifi_set_channel(1, WIFI_SECOND_CHAN_NONE);
}

void WiFiMonitor::update() {
  uint32_t now = millis();

  if (now - _lastDeauthCheck > 1000) {
    uint32_t currentCount = _deauthCount;
    uint32_t rate = currentCount - _deauthLastCount;

    _deauthSpike = (rate > 20);

    float deauthAnomaly = constrain((float)rate / 50.0f, 0.0f, 1.0f);
    _anomalyScore = max(_anomalyScore, deauthAnomaly);

    _deauthLastCount = currentCount;
    _lastDeauthCheck = now;
  }

  if (now - _lastScan > 30000 && !_scanning) {
    _scanning = true;
    WiFi.scanNetworks(true);
  }

  if (_scanning) {
    int result = WiFi.scanComplete();
    if (result >= 0) {
      _scanning = false;
      _lastScan = now;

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

void IRAM_ATTR WiFiMonitor::promiscuousCallback(void* buf, wifi_promiscuous_pkt_type_t type) {
  if (type != WIFI_PKT_MGMT) return;

  wifi_promiscuous_pkt_t* pkt = (wifi_promiscuous_pkt_t*)buf;
  uint8_t* frame = pkt->payload;
  uint8_t frameSubtype = (frame[0] >> 4) & 0x0F;

  if (frameSubtype == 12) {
    wifiMon._deauthCount++;
    uint32_t now = millis();
    wifiMon._deauthTimestamps[wifiMon._deauthIdx % DEAUTH_WINDOW] = now;
    wifiMon._deauthIdx = (wifiMon._deauthIdx + 1) % DEAUTH_WINDOW;

    uint8_t* sa = &frame[10];
    int idx = db.findDevice(sa);
    if (idx < 0) {
      idx = db.addDevice(sa, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel, nullptr);
    } else {
      db.updateDevice(idx, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel);
    }
    if (idx >= 0) db.setFlag(idx, DEVICE_THREAT, true);
  }

  if (frameSubtype == 4) {
    wifiMon._probeCount++;

    uint8_t* sa = &frame[10];
    ProbeRequest* pr = &wifiMon._probeRing[wifiMon._probeRingIdx % PROBE_RING_SIZE];
    memcpy(pr->mac, sa, 6);
    pr->rssi = pkt->rx_ctrl.rssi;
    pr->channel = pkt->rx_ctrl.channel;
    pr->timestamp = millis();
    pr->ssid[0] = 0;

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

    int idx = db.findDevice(sa);
    if (idx < 0) {
      idx = db.addDevice(sa, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel, nullptr);
    } else {
      db.updateDevice(idx, pkt->rx_ctrl.rssi, pkt->rx_ctrl.channel);
    }
  }
}
