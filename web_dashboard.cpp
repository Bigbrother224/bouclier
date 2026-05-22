#include "web_dashboard.h"
#include "hardware.h"
#include "psram_db.h"
#include "retaliation.h"
#include "ble_tracker.h"
#include "wifi_monitor.h"
#include "display.h"

#include <WiFi.h>
#include <WebServer.h>
#include <ESPmDNS.h>
#include <ArduinoJson.h>

WebServer WebDashboard::server(80);
WebDashboard webDash;

void WebDashboard::begin() {
  WiFi.mode(WIFI_AP_STA);
  WiFi.softAP(AP_SSID, AP_PASSWORD);
  Serial.printf("[WEB] AP: %s / %s\n", AP_SSID, AP_PASSWORD);

  // mDNS
  if (MDNS.begin("bouclier")) {
    Serial.println("[WEB] mDNS: http://bouclier.local");
  }

  server.on("/", handleRoot);
  server.on("/api/status", handleStatus);
  server.on("/api/threats", handleThreats);
  server.on("/api/events", handleEvents);
  server.on("/api/retaliate", handleRetaliate);
  server.on("/api/stop", handleStop);
  server.on("/api/mode", handleToggleMode);
  server.on("/api", handleAPI);

  server.begin();
  Serial.println("[WEB] Dashboard ready on http://192.168.4.1");
}

void WebDashboard::update() {
  server.handleClient();
}

void WebDashboard::handleRoot() {
  server.send(200, "text/html", INDEX_HTML);
}

void WebDashboard::handleStatus() {
  JsonDocument doc;

  doc["devices"] = db.deviceCount();
  doc["events"] = (uint32_t)db.eventCount();
  doc["threats"] = db.getThreatCount();
  doc["psram"] = ESP.getPsramSize() / 1024;
  doc["psram_used"] = db.getPsramUsage() / 1024;
  doc["heap"] = ESP.getFreeHeap() / 1024;

  doc["retaliation_active"] = retaliation.isActive();
  doc["retaliation_mode"] = (int)retaliation.getMode();
  doc["retaliation_packets"] = retaliation.getPacketsSent();
  doc["retaliation_time"] = retaliation.getTimeRemaining() / 1000;

  doc["ble_scans"] = bleTracker.getScanCount();
  doc["ble_trackers"] = bleTracker.getTrackerCount();
  doc["probes"] = wifiMon.getProbeCount();
  doc["deauths"] = wifiMon.getDeauthCount();
  doc["anomaly"] = wifiMon.getAnomalyScore();
  doc["deauth_attack"] = wifiMon.isDeauthAttackDetected();

  doc["uptime"] = millis() / 1000;
  doc["display_mode"] = (int)display.getMode();

  String resp;
  serializeJson(doc, resp);
  server.send(200, "application/json", resp);
}

void WebDashboard::handleThreats() {
  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();

  int indices[50];
  int count = db.findSuspects(ANOMALY_SCORE_TRIGGER, indices, 50);

  for (int i = 0; i < count; i++) {
    DeviceRecord* d = db.getDevice(indices[i]);
    if (!d) continue;

    JsonObject obj = arr.add<JsonObject>();
    char mac[18];
    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
      d->mac[0], d->mac[1], d->mac[2], d->mac[3], d->mac[4], d->mac[5]);
    obj["mac"] = mac;
    obj["rssi"] = d->rssi;
    obj["vendor"] = d->vendor;
    obj["score"] = db.computeThreatScore(indices[i]);
    obj["sightings"] = d->sightingCount;
    obj["type"] = d->deviceType;

    const char* typeNames[] = {"Unknown", "Phone", "Tablet", "Laptop", "Wearable", "Tracker", "Speaker", "Other"};
    obj["type_name"] = typeNames[d->deviceType < 8 ? d->deviceType : 0];

    if (d->flags & DEVICE_AIR_TAG) obj["tracker_type"] = "AirTag";
    else if (d->flags & DEVICE_TILE) obj["tracker_type"] = "Tile";
    else if (d->flags & DEVICE_SMART_TAG) obj["tracker_type"] = "SmartTag";
    else obj["tracker_type"] = "";
  }

  String resp;
  serializeJson(doc, resp);
  server.send(200, "application/json", resp);
}

void WebDashboard::handleEvents() {
  const int MAX_RESP = 50;
  TrackingEvent events[MAX_RESP];
  int count = db.getRecentEvents(nullptr, 30000, events, MAX_RESP);

  JsonDocument doc;
  JsonArray arr = doc.to<JsonArray>();

  for (int i = 0; i < count; i++) {
    JsonObject obj = arr.add<JsonObject>();
    char mac[18];
    snprintf(mac, sizeof(mac), "%02X:%02X:%02X:%02X:%02X:%02X",
      events[i].mac[0], events[i].mac[1], events[i].mac[2],
      events[i].mac[3], events[i].mac[4], events[i].mac[5]);
    obj["mac"] = mac;
    obj["rssi"] = events[i].rssi;
    obj["type"] = events[i].deviceType;
  }

  String resp;
  serializeJson(doc, resp);
  server.send(200, "application/json", resp);
}

void WebDashboard::handleRetaliate() {
  retaliation.triggerFull();
  server.send(200, "application/json", "{\"ok\":true,\"action\":\"retaliating\"}");
}

void WebDashboard::handleStop() {
  retaliation.triggerStop();
  server.send(200, "application/json", "{\"ok\":true,\"action\":\"stopped\"}");
}

void WebDashboard::handleToggleMode() {
  display.cycleMode();
  server.send(200, "application/json", "{\"ok\":true}");
}

void WebDashboard::handleAPI() {
  JsonDocument doc;
  doc["endpoints"] = "GET /api/status, /api/threats, /api/events, /api/retaliate, /api/stop, /api/mode";
  doc["version"] = "1.0";
  doc["board"] = "ESP32-WROVER-B";
  String resp;
  serializeJson(doc, resp);
  server.send(200, "application/json", resp);
}

const char WebDashboard::INDEX_HTML[] PROGMEM = R"rawliteral(
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bouclier</title>
<style>
:root {
  --bg:#0a0a0f;
  --card:#14141f;
  --text:#e8ecf2;
  --muted:#7a8298;
  --cyan:#00ffff;
  --red:#ff2d55;
  --orange:#ff9f0a;
  --green:#30d158;
  --blue:#0a84ff;
  --border:#1e1e32;
  --glow:0 0 30px rgba(0,255,255,.05);
}
*{margin:0;padding:0;box-sizing:border-box}
body{
  background:var(--bg);
  color:var(--text);
  font-family:-apple-system,system-ui,sans-serif;
  max-width:600px;margin:0 auto;padding:16px;
  background-image:radial-gradient(ellipse at 20% 5%,rgba(0,255,255,.03),transparent 70%);
}
h1{font-size:1.8rem;text-align:center;margin:20px 0 4px;
   color:var(--cyan);text-shadow:0 0 40px rgba(0,255,255,.2);
   letter-spacing:4px;}
.sub{text-align:center;font-size:.75rem;color:var(--muted);margin-bottom:20px;
     text-transform:uppercase;letter-spacing:3px;}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:8px;}
.card{
  background:var(--card);border:1px solid var(--border);
  border-radius:16px;padding:16px;margin-bottom:10px;
  box-shadow:var(--glow);
}
.card h3{font-size:.8rem;margin-bottom:10px;color:var(--cyan);
         letter-spacing:1px;text-transform:uppercase;opacity:.8;}
.row{display:flex;justify-content:space-between;padding:3px 0;
     font-size:.8rem;color:var(--muted);font-family:'SF Mono',monospace;}
.row span:last-child{color:var(--text);font-weight:500;}
.btn{display:block;width:100%;padding:12px;border:none;border-radius:12px;
     font-size:.85rem;font-weight:600;cursor:pointer;margin-top:6px;
     transition:all .15s;font-family:inherit;}
.btn:hover{filter:brightness(1.2);transform:translateY(-1px);}
.btn-red{background:var(--red);color:#fff;}
.btn-green{background:var(--green);color:#000;}
.btn-blue{background:var(--blue);color:#fff;}
.btn-cyan{background:var(--cyan);color:#000;}
.btn-dark{background:var(--border);color:var(--text);}
.bar{border-radius:4px;overflow:hidden;}
.bar-fill{height:6px;border-radius:4px;transition:width .5s;}
.threat-item{padding:8px;border-bottom:1px solid var(--border);font-size:.75rem;}
.threat-item:last-child{border-bottom:none;}
.threat-score{float:right;color:var(--red);}
.alert{background:var(--red);color:#fff;text-align:center;padding:10px;
       border-radius:12px;margin-bottom:10px;font-size:.85rem;display:none;}
</style>
</head>
<body>

<h1>BOUCLIER</h1>
<div class="sub">Shield System · ESP32-WROVER-B</div>
<div id="alert" class="alert"></div>

<div class="grid">
<div class="card">
<h3>&#9673; Status</h3>
<div class="row"><span>Devices</span><span id="devices">0</span></div>
<div class="row"><span>Threats</span><span id="threats">0</span></div>
<div class="row"><span>PSRAM</span><span id="psram">0 MB</span></div>
<div class="row"><span>Uptime</span><span id="uptime">0s</span></div>
</div>

<div class="card">
<h3>&#9888; Anomaly</h3>
<div class="row"><span>Score</span><span id="anomaly">0%</span></div>
<div class="bar" style="margin:4px 0"><div id="anomalyBar" class="bar-fill" style="width:0%;background:var(--green)"></div></div>
<div class="row"><span>Deauth Attack</span><span id="deauthAttack">No</span></div>
<div class="row"><span>Probes</span><span id="probes">0</span></div>
</div>
</div>

<div class="card">
<h3>&#9889; Retaliation</h3>
<div class="row"><span>Status</span><span id="retalStatus">Standing by</span></div>
<div class="row"><span>Packets</span><span id="retalPackets">0</span></div>
<div class="grid">
<button class="btn btn-red" onclick="fetch('/api/retaliate')">&#9889; FULL ATTACK</button>
<button class="btn btn-dark" onclick="fetch('/api/stop')">Stop</button>
</div>
</div>

<div class="card">
<h3>&#128200; Threats</h3>
<div id="threatList"><div class="threat-item" style="color:var(--muted)">No threats detected</div></div>
</div>

<div class="card">
<h3>&#128279; Quick Actions</h3>
<div class="grid">
<button class="btn btn-blue" onclick="fetch('/api/mode')">Next Display</button>
<button class="btn btn-cyan" onclick="location.reload()">Refresh</button>
</div>
</div>

<div class="sub" style="margin-top:20px">
<a href="/api/status" style="color:var(--cyan)">API</a> ·
<a href="/api/threats" style="color:var(--muted)">Threats JSON</a> ·
v1.0
</div>

<script>
let uptime = 0;
setInterval(() => {
  uptime++;
  document.getElementById('uptime').textContent = formatTime(uptime);
}, 1000);

function formatTime(s) {
  const m = Math.floor(s / 60);
  const h = Math.floor(m / 60);
  if (h > 0) return h + 'h ' + (m % 60) + 'm';
  if (m > 0) return m + 'm ' + (s % 60) + 's';
  return s + 's';
}

function showAlert(msg) {
  const el = document.getElementById('alert');
  el.textContent = msg;
  el.style.display = 'block';
  setTimeout(() => el.style.display = 'none', 3000);
}

setInterval(async () => {
  try {
    const r = await fetch('/api/status');
    const d = await r.json();

    document.getElementById('devices').textContent = d.devices;
    document.getElementById('threats').textContent = d.threats;
    document.getElementById('psram').textContent = (d.psram_used / 1024).toFixed(1) + ' / ' + (d.psram / 1024).toFixed(1) + ' MB';

    const anom = (d.anomaly * 100).toFixed(0);
    document.getElementById('anomaly').textContent = anom + '%';
    const bar = document.getElementById('anomalyBar');
    bar.style.width = anom + '%';
    bar.style.background = anom > 70 ? 'var(--red)' : anom > 30 ? 'var(--orange)' : 'var(--green)';

    document.getElementById('deauthAttack').textContent = d.deauth_attack ? 'YES!' : 'No';
    document.getElementById('deauthAttack').style.color = d.deauth_attack ? 'var(--red)' : 'var(--text)';
    document.getElementById('probes').textContent = d.probes;

    const retalEl = document.getElementById('retalStatus');
    if (d.retaliation_active) {
      retalEl.textContent = 'ACTIVE (' + d.retaliation_time + 's)';
      retalEl.style.color = 'var(--red)';
    } else {
      retalEl.textContent = 'Standing by';
      retalEl.style.color = 'var(--text)';
    }
    document.getElementById('retalPackets').textContent = d.retaliation_packets;

    if (d.deauth_attack) showAlert('Deauth attack detected!');
    if (d.threats > 3) showAlert(d.threats + ' active threats');

  } catch(e) {}
}, 2000);

async function loadThreats() {
  try {
    const r = await fetch('/api/threats');
    const threats = await r.json();
    const list = document.getElementById('threatList');
    if (threats.length === 0) {
      list.innerHTML = '<div class="threat-item" style="color:var(--muted)">No threats detected</div>';
      return;
    }
    list.innerHTML = threats.slice(0, 10).map(t =>
      '<div class="threat-item">' +
      '<span class="threat-score">' + (t.score * 100).toFixed(0) + '%</span>' +
      '<strong>' + (t.tracker_type || t.type_name) + '</strong> ' +
      t.vendor + ' ' +
      t.mac.slice(-8) +
      ' <span style="color:var(--muted)">' + t.rssi + ' dBm</span>' +
      '</div>'
    ).join('');
  } catch(e) {}
}
loadThreats();
setInterval(loadThreats, 3000);
</script>
</body></html>
)rawliteral";
