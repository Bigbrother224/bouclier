#pragma once

#include <Arduino.h>
#include <WebServer.h>

class WebDashboard {
public:
  void begin();
  void update();

private:
  static WebServer server;

  static void handleRoot();
  static void handleStatus();
  static void handleAPI();
  static void handleRetaliate();
  static void handleStop();
  static void handleThreats();
  static void handleEvents();
  static void handleToggleMode();

  static const char INDEX_HTML[];
};

extern WebDashboard webDash;
