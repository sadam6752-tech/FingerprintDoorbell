#include "WebUIHandler.h"
#include <ESPAsyncWebServer.h>
#include <SPIFFS.h>
#include <ElegantOTA.h>
#include <WiFi.h>
#include <PubSubClient.h>
#include "mbedtls/base64.h"
#include "FingerprintManager.h"
#include "SettingsManager.h"
#include "WiFiManager.h"

// Replaces placeholder in HTML pages
String processor(const String& var){
  if(var == "LOGMESSAGES"){
    return getLogMessagesAsHtml();
  } else if (var == "FINGERLIST") {
    return fingerManager.getFingerListAsHtmlOptionList();
  } else if (var == "HOSTNAME") {
    return settingsManager.getWifiSettings().hostname;
  } else if (var == "VERSIONINFO") {
    return VersionInfo;
  } else if (var == "WIFI_SSID") {
    return settingsManager.getWifiSettings().ssid;
  } else if (var == "WIFI_PASSWORD") {
    if (settingsManager.getWifiSettings().password.isEmpty())
      return "";
    else
      return "********";
  } else if (var == "MQTT_SERVER") {
    return settingsManager.getAppSettings().mqttServer;
  } else if (var == "MQTT_USERNAME") {
    return settingsManager.getAppSettings().mqttUsername;
  } else if (var == "MQTT_PASSWORD") {
    return settingsManager.getAppSettings().mqttPassword;
  } else if (var == "MQTT_ROOTTOPIC") {
    return settingsManager.getAppSettings().mqttRootTopic;
  } else if (var == "MQTT_PORT") {
    return String(settingsManager.getAppSettings().mqttPort);
  } else if (var == "NTP_SERVER") {
    return settingsManager.getAppSettings().ntpServer;
  } else if (var == "GMT_OFFSET") {
    return String(settingsManager.getAppSettings().gmtOffsetHours);
  } else if (var == "HTTP_MATCH_URL") {
    return settingsManager.getAppSettings().httpMatchUrl;
  } else if (var == "HTTP_RING_URL") {
    return settingsManager.getAppSettings().httpRingUrl;
  } else if (var == "TOUCHRING_OFF_SEL") {
    return fingerManager.getIgnoreTouchRing() ? "" : "selected";
  } else if (var == "TOUCHRING_ON_SEL") {
    return fingerManager.getIgnoreTouchRing() ? "selected" : "";
  } else if (var == "LED_READY_COLOR") {
    return String(settingsManager.getAppSettings().ledReadyColor);
  } else if (var == "LED_READY_MODE") {
    return String(settingsManager.getAppSettings().ledReadyMode);
  } else if (var == "LED_SCAN_COLOR") {
    return String(settingsManager.getAppSettings().ledScanColor);
  } else if (var == "LED_MATCH_COLOR") {
    return String(settingsManager.getAppSettings().ledMatchColor);
  } else if (var == "LED_NOMATCH_COLOR") {
    return String(settingsManager.getAppSettings().ledNoMatchColor);
  } else if (var == "ADMIN_USER") {
    return settingsManager.getAppSettings().adminUser;
  } else if (var == "ADMIN_PASSWORD") {
    if (settingsManager.getAppSettings().adminPassword.isEmpty())
      return "";
    else
      return "********";
  }

  return String();
}


void startWebserver(){
  
  // Initialize SPIFFS
  if(!SPIFFS.begin(true)){
    Serial.println("An Error has occurred while mounting SPIFFS");
    // Fallback: register a simple error page so user knows to upload filesystem
    webServer.on("/", HTTP_GET, [](AsyncWebServerRequest *request){
      request->send(200, "text/html", "<html><body><h2>SPIFFS Error</h2><p>Filesystem not available. Please upload via <a href='/update'>/update</a> (Filesystem mode).</p></body></html>");
    });
    webServer.on("/settings", HTTP_GET, [](AsyncWebServerRequest *request){
      request->send(200, "text/html", "<html><body><h2>SPIFFS Error</h2><p>Upload filesystem via <a href='/update'>/update</a></p></body></html>");
    });
    goto register_common_routes;
  }

  // NTP will be configured after WiFi is connected (in main setup)
  
  // webserver for normal operating or wifi config?
  if (currentMode == Mode::wificonfig)
  {
    // =================
    // WiFi config mode
    // =================

    webServer.on("/", HTTP_GET, [](AsyncWebServerRequest *request){
      request->send(SPIFFS, "/wificonfig.html", String(), false, processor);
    });

    webServer.on("/save", HTTP_GET, [](AsyncWebServerRequest *request){
      if(request->hasArg("hostname"))
      {
        Serial.println("Save wifi config");
        WifiSettings settings = settingsManager.getWifiSettings();
        settings.hostname = request->arg("hostname");
        settings.ssid = request->arg("ssid");
        if (request->arg("password").equals("********"))
          settings.password = settingsManager.getWifiSettings().password;
        else
          settings.password = request->arg("password");
        settingsManager.saveWifiSettings(settings);
        shouldReboot = true;
      }
      request->redirect("/");
    });


    webServer.onNotFound([](AsyncWebServerRequest *request){
      AsyncResponseStream *response = request->beginResponseStream("text/html");
      response->printf("<!DOCTYPE html><html><head><title>FingerprintDoorbell</title><meta http-equiv=\"refresh\" content=\"0; url=http://%s\" /></head><body>", WiFi.softAPIP().toString().c_str());
      response->printf("<p>Please configure your WiFi settings <a href='http://%s'>here</a> to connect FingerprintDoorbell to your home network.</p>", WiFi.softAPIP().toString().c_str());
      response->print("</body></html>");
      request->send(response);
    });

  }
  else
  {
    // =======================
    // normal operating mode
    // =======================
    events.onConnect([](AsyncEventSourceClient *client){
      if(client->lastId()){
        Serial.printf("Client reconnected! Last message ID it got was: %u\n", client->lastId());
      }
      client->send(getLogMessagesAsHtml().c_str(),"message",millis(),1000);
    });
    webServer.addHandler(&events);

    
    // Route for root / web page
    webServer.on("/", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      request->send(SPIFFS, "/index.html", String(), false, processor);
    });

    webServer.on("/enroll", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if(request->hasArg("startEnrollment"))
      {
        enrollId = request->arg("newFingerprintId");
        enrollName = request->arg("newFingerprintName");
        currentMode = Mode::enroll;
      }
      request->redirect("/");
    });

    webServer.on("/editFingerprints", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if(request->hasArg("selectedFingerprint"))
      {
        if(request->hasArg("btnDelete"))
        {
          int id = request->arg("selectedFingerprint").toInt();
          waitForMaintenanceMode();
          fingerManager.deleteFinger(id);
          currentMode = Mode::scan;
        }
        else if (request->hasArg("btnRename"))
        {
          int id = request->arg("selectedFingerprint").toInt();
          String newName = request->arg("renameNewName");
          fingerManager.renameFinger(id, newName);
        }
      }
      request->redirect("/");  
    });

    webServer.on("/settings", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if(request->hasArg("btnSaveSettings"))
      {
        Serial.println("Save settings");
        AppSettings settings = settingsManager.getAppSettings();
        settings.mqttServer = request->arg("mqtt_server");
        settings.mqttUsername = request->arg("mqtt_username");
        settings.mqttPassword = request->arg("mqtt_password");
        settings.mqttPort = request->arg("mqtt_port").toInt();
        if (settings.mqttPort <= 0 || settings.mqttPort > 65535) settings.mqttPort = 1883;
        settings.mqttRootTopic = request->arg("mqtt_rootTopic");
        settings.ntpServer = request->arg("ntpServer");
        settings.gmtOffsetHours = request->arg("gmtOffset").toInt();
        settings.httpMatchUrl = request->arg("httpMatchUrl");
        settings.httpRingUrl = request->arg("httpRingUrl");
        // Touch ring setting
        String touchRingSetting = request->arg("ignoreTouchRing");
        bool newTouchRingState = (touchRingSetting == "on");
        fingerManager.setIgnoreTouchRing(newTouchRingState);
        settings.ignoreTouchRing = newTouchRingState;
        // LED settings: only fields the page sent (a page from an older SPIFFS has none of them,
        // and must not reset the colors to 0)
        if (request->hasArg("ledReadyColor")) settings.ledReadyColor = request->arg("ledReadyColor").toInt();
        if (request->hasArg("ledReadyMode")) settings.ledReadyMode = request->arg("ledReadyMode").toInt();
        if (request->hasArg("ledScanColor")) settings.ledScanColor = request->arg("ledScanColor").toInt();
        if (request->hasArg("ledMatchColor")) settings.ledMatchColor = request->arg("ledMatchColor").toInt();
        if (request->hasArg("ledNoMatchColor")) settings.ledNoMatchColor = request->arg("ledNoMatchColor").toInt();
        fingerManager.configureLed(settings.ledReadyColor, settings.ledReadyMode, settings.ledScanColor, settings.ledMatchColor, settings.ledNoMatchColor);
        // Admin credentials
        String newAdminUser = request->arg("admin_user");
        String newAdminPass = request->arg("admin_password");
        if (!newAdminUser.isEmpty()) settings.adminUser = newAdminUser;
        if (!newAdminPass.isEmpty() && newAdminPass != "********") settings.adminPassword = newAdminPass;
        settingsManager.saveAppSettings(settings);
        // Apply NTP change without reboot
        if (!settings.ntpServer.isEmpty()) {
          long gmtOffset = settings.gmtOffsetHours * 3600L;
          configTime(gmtOffset, 0, settings.ntpServer.c_str());
        }
        request->redirect("/");
        shouldReboot = true; // still reboot to re-init MQTT with new settings
      } else {
        request->send(SPIFFS, "/settings.html", String(), false, processor);
      }
    });


    webServer.on("/pairing", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if(request->hasArg("btnDoPairing"))
      {
        Serial.println("Do (re)pairing");
        doPairing();
        request->redirect("/");  
      } else {
        request->send(SPIFFS, "/settings.html", String(), false, processor);
      }
    });



    webServer.on("/factoryReset", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if(request->hasArg("btnFactoryReset"))
      {
        notifyClients("Factory reset initiated...");
        
        if (!fingerManager.deleteAll())
          notifyClients("Finger database could not be deleted.");
        
        if (!settingsManager.deleteAppSettings())
          notifyClients("App settings could not be deleted.");

        if (!settingsManager.deleteWifiSettings())
          notifyClients("Wifi settings could not be deleted.");
        
        request->redirect("/");  
        shouldReboot = true;
      } else {
        request->send(SPIFFS, "/settings.html", String(), false, processor);
      }
    });


    webServer.on("/deleteAllFingerprints", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if(request->hasArg("btnDeleteAllFingerprints"))
      {
        notifyClients("Deleting all fingerprints...");
        
        if (!fingerManager.deleteAll())
          notifyClients("Finger database could not be deleted.");
        
        request->redirect("/");  
        
      } else {
        request->send(SPIFFS, "/settings.html", String(), false, processor);
      }
    });


    // ===== Backup: download fingerprints as JSON =====
    webServer.on("/backup", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      notifyClients("Starting fingerprint backup...");
      waitForMaintenanceMode();
      String json = fingerManager.exportFingerprintsToJson();
      currentMode = Mode::scan;
      notifyClients("Backup completed.");
      AsyncWebServerResponse *response = request->beginResponse(200, "application/json", json);
      response->addHeader("Content-Disposition", "attachment; filename=\"fingerprints-backup.json\"");
      request->send(response);
    });

    // ===== Restore: upload fingerprints JSON =====
    webServer.on("/restore", HTTP_POST, 
      // onRequest handler (called after body is received)
      [](AsyncWebServerRequest *request){
        request->redirect("/");
      },
      // onUpload handler (not used)
      NULL,
      // onBody handler (receives POST body)
      [](AsyncWebServerRequest *request, uint8_t *data, size_t len, size_t index, size_t total){
        if (!authenticateRequest(request)) return;
        
        // Accumulate body data
        static String bodyBuffer = "";
        if (index == 0) {
          bodyBuffer = "";
          bodyBuffer.reserve(total);
        }
        for (size_t i = 0; i < len; i++) {
          bodyBuffer += (char)data[i];
        }
        
        // When complete, parse and import
        if (index + len == total) {
          notifyClients("Starting fingerprint restore...");
          waitForMaintenanceMode();
          
          int imported = 0;
          int failed = 0;
          
          // Simple JSON parser for our known format
          // Format: [{"id":1,"name":"Alex","size":512,"template":"base64..."},...]
          int searchPos = 0;
          while (true) {
            int objStart = bodyBuffer.indexOf('{', searchPos);
            if (objStart < 0) break;
            int objEnd = bodyBuffer.indexOf('}', objStart);
            if (objEnd < 0) break;
            
            String obj = bodyBuffer.substring(objStart, objEnd + 1);
            searchPos = objEnd + 1;
            
            // Extract id
            int idIdx = obj.indexOf("\"id\":");
            if (idIdx < 0) continue;
            int id = obj.substring(idIdx + 5).toInt();
            
            // Extract name
            int nameIdx = obj.indexOf("\"name\":\"");
            if (nameIdx < 0) continue;
            int nameStart = nameIdx + 8;
            int nameEnd = obj.indexOf("\"", nameStart);
            String name = obj.substring(nameStart, nameEnd);
            
            // Extract size
            int sizeIdx = obj.indexOf("\"size\":");
            int templateSize = 0;
            if (sizeIdx >= 0) {
              templateSize = obj.substring(sizeIdx + 7).toInt();
            }
            
            // Extract template (base64)
            int tplIdx = obj.indexOf("\"template\":\"");
            if (tplIdx < 0) continue;
            int tplStart = tplIdx + 12;
            int tplEnd = obj.indexOf("\"", tplStart);
            String b64Template = obj.substring(tplStart, tplEnd);
            
            // Decode base64
            size_t decodedLen = 0;
            mbedtls_base64_decode(NULL, 0, &decodedLen, (const unsigned char*)b64Template.c_str(), b64Template.length());
            uint8_t* templateData = (uint8_t*)malloc(decodedLen);
            if (!templateData) {
              failed++;
              continue;
            }
            size_t actualLen = 0;
            int ret = mbedtls_base64_decode(templateData, decodedLen, &actualLen, (const unsigned char*)b64Template.c_str(), b64Template.length());
            if (ret != 0) {
              free(templateData);
              failed++;
              continue;
            }
            if (templateSize == 0) templateSize = actualLen;
            
            // Import
            if (fingerManager.importFingerprintFromTemplate(id, name, templateData, templateSize)) {
              imported++;
            } else {
              failed++;
            }
            free(templateData);
          }
          
          currentMode = Mode::scan;
          bodyBuffer = "";
          notifyClients(String("Restore completed: ") + imported + " imported, " + failed + " failed.");
          updateClientsFingerlist(fingerManager.getFingerListAsHtmlOptionList());
        }
      }
    );


    // ===== Add/sync finger name without enrollment =====
    webServer.on("/add-name", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if (request->hasArg("id") && request->hasArg("name")) {
        int id = request->arg("id").toInt();
        String name = request->arg("name");
        if (id >= 1 && id <= 200 && !name.isEmpty()) {
          fingerManager.renameFinger(id, name);
          notifyClients(String("Name set: #") + id + " = " + name);
        }
      }
      request->redirect("/");
    });

    // ===== Server Mode: register the ioBroker adapter as event target (auth required) =====
    webServer.on("/api/register-server", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if (request->hasArg("host") && request->hasArg("port")) {
        AppSettings settings = settingsManager.getAppSettings();
        settings.serverHost = request->arg("host");
        settings.serverPort = request->arg("port").toInt();
        if (settings.serverPort <= 0 || settings.serverPort > 65535) settings.serverPort = 8095;
        if (request->hasArg("token")) settings.serverToken = request->arg("token");
        settings.serverMode = true; // enabling server mode disables MQTT/legacy URLs on next scan
        settingsManager.saveAppSettings(settings);
        notifyClients(String("Server registered: ") + settings.serverHost + ":" + settings.serverPort);
        String json = "{\"ok\":true,\"serverHost\":\"" + settings.serverHost + "\",\"serverPort\":" + String(settings.serverPort) + ",\"serverMode\":true}";
        request->send(200, "application/json", json);
      } else {
        request->send(400, "application/json", "{\"ok\":false,\"error\":\"host and port required\"}");
      }
    });

    // ===== Server Mode: toggle server mode on/off (auth required) =====
    webServer.on("/api/server-mode", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if (request->hasArg("state")) {
        AppSettings settings = settingsManager.getAppSettings();
        settings.serverMode = (request->arg("state") == "on");
        settingsManager.saveAppSettings(settings);
        notifyClients(String("Server mode is now '") + (settings.serverMode ? "on" : "off") + "'");
      }
      AppSettings s = settingsManager.getAppSettings();
      request->send(200, "application/json", String("{\"serverMode\":") + (s.serverMode ? "true" : "false") + "}");
    });

    // ===== Status endpoint (JSON, no auth) — consumed by the adapter =====
    webServer.on("/api/status", HTTP_GET, [](AsyncWebServerRequest *request){
      AppSettings s = settingsManager.getAppSettings();
      String json = "{";
      json += "\"version\":\"" + String(VersionInfo) + "\",";
      json += "\"uptime\":" + String(millis() / 1000) + ",";
      json += "\"freeHeap\":" + String(ESP.getFreeHeap()) + ",";
      json += "\"ignoreTouchRing\":" + String(fingerManager.getIgnoreTouchRing() ? "true" : "false") + ",";
      json += "\"serverMode\":" + String(s.serverMode ? "true" : "false") + ",";
      json += "\"wifiRssi\":" + String(WiFi.RSSI()) + ",";
      json += "\"ledOff\":" + String(fingerManager.getLedOff() ? "true" : "false") + ",";
      json += "\"enrollState\":" + String(enrollState) + ",";
      json += "\"enrollStep\":" + String(enrollStep) + ",";
      // enrollMessage may contain quotes/backslashes → escape minimally
      String em = enrollMessage;
      em.replace("\\", "\\\\");
      em.replace("\"", "\\\"");
      json += "\"enrollMessage\":\"" + em + "\"";
      json += "}";
      request->send(200, "application/json", json);
    });

    // ===== Start enrollment from the adapter (auth required, async) =====
    // POST /api/enroll?id=<1..200>&name=<name>  → puts the device into enroll
    // mode and returns immediately. Progress is reported via /api/status
    // (enrollState/enrollStep/enrollMessage). The actual 5-scan enrollment
    // runs in the main loop (doEnroll) and needs the user to place the finger.
    webServer.on("/api/enroll", HTTP_POST, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if (currentMode == Mode::enroll || enrollState == 1) {
        request->send(409, "application/json", "{\"ok\":false,\"error\":\"enrollment already running\"}");
        return;
      }
      if (!request->hasArg("id")) {
        request->send(400, "application/json", "{\"ok\":false,\"error\":\"missing id\"}");
        return;
      }
      int id = request->arg("id").toInt();
      if (id < 1 || id > 200) {
        request->send(400, "application/json", "{\"ok\":false,\"error\":\"id out of range (1..200)\"}");
        return;
      }
      enrollId = String(id);
      enrollName = request->hasArg("name") ? request->arg("name") : (String("Finger ") + id);
      enrollState = 1;   // scanning (loop will run doEnroll)
      enrollStep = 0;
      enrollMessage = "Enrollment requested";
      currentMode = Mode::enroll;
      request->send(200, "application/json", String("{\"ok\":true,\"id\":") + id + "}");
    });

    // ===== LED ring control from the adapter (auth required) =====
    // GET /api/led?mode=<0..3>&color=<1..7>&speed=<0..255>&cycles=<0..255>
    //   mode:  0=off, 1=on, 2=breathing, 3=flashing
    //   color: 1=red, 2=blue, 3=purple, 4=green, 5=yellow, 6=cyan, 7=white
    webServer.on("/api/led", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      uint8_t mode = request->hasArg("mode") ? (uint8_t)request->arg("mode").toInt() : 1;
      uint8_t color = request->hasArg("color") ? (uint8_t)request->arg("color").toInt() : 2;
      uint8_t speed = request->hasArg("speed") ? (uint8_t)request->arg("speed").toInt() : 0;
      uint8_t cycles = request->hasArg("cycles") ? (uint8_t)request->arg("cycles").toInt() : 0;
      fingerManager.setLedRingCustom(mode, speed, color, cycles);
      request->send(200, "application/json", "{\"ok\":true}");
    });

    // ===== LED ring configuration from the adapter (auth required, no reboot) =====
    // GET /api/led-config                         → the current configuration as JSON
    // GET /api/led-config?readyColor=<1..7>&readyMode=<0..3>&scanColor=<1..7>
    //                    &matchColor=<1..7>&noMatchColor=<1..7>&off=<0|1>
    //   Only the given fields change; they are saved (NVS) and applied at once. A value out of
    //   range answers 400 and changes nothing. off=1 keeps the ring dark in every state (night
    //   mode); errors and the WiFi config mode still show.
    webServer.on("/api/led-config", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      AppSettings settings = settingsManager.getAppSettings();
      const char* colorArgs[] = { "readyColor", "scanColor", "matchColor", "noMatchColor" };
      uint8_t* colorFields[] = { &settings.ledReadyColor, &settings.ledScanColor, &settings.ledMatchColor, &settings.ledNoMatchColor };
      bool changed = false;
      for (int i = 0; i < 4; i++) {
        if (!request->hasArg(colorArgs[i])) continue;
        long v = request->arg(colorArgs[i]).toInt();
        if (v < 1 || v > 7) {
          request->send(400, "application/json", String("{\"ok\":false,\"error\":\"") + colorArgs[i] + " must be 1..7\"}");
          return;
        }
        *colorFields[i] = (uint8_t)v;
        changed = true;
      }
      if (request->hasArg("readyMode")) {
        long v = request->arg("readyMode").toInt();
        if (v < 0 || v > 3) {
          request->send(400, "application/json", "{\"ok\":false,\"error\":\"readyMode must be 0..3\"}");
          return;
        }
        settings.ledReadyMode = (uint8_t)v;
        changed = true;
      }
      if (request->hasArg("off")) {
        String v = request->arg("off");
        if (v != "0" && v != "1") {
          request->send(400, "application/json", "{\"ok\":false,\"error\":\"off must be 0 or 1\"}");
          return;
        }
        settings.ledOff = (v == "1");
        changed = true;
      }
      if (changed) {
        settingsManager.saveAppSettings(settings);
        fingerManager.configureLed(settings.ledReadyColor, settings.ledReadyMode, settings.ledScanColor, settings.ledMatchColor, settings.ledNoMatchColor);
        fingerManager.setLedOff(settings.ledOff); // also shows the new ready color
      }
      String json = "{\"ok\":true";
      json += ",\"readyColor\":" + String(settings.ledReadyColor);
      json += ",\"readyMode\":" + String(settings.ledReadyMode);
      json += ",\"scanColor\":" + String(settings.ledScanColor);
      json += ",\"matchColor\":" + String(settings.ledMatchColor);
      json += ",\"noMatchColor\":" + String(settings.ledNoMatchColor);
      json += ",\"off\":" + String(settings.ledOff ? "true" : "false");
      json += "}";
      request->send(200, "application/json", json);
    });

    // ===== Toggle ignore touch ring via HTTP (auth required, no reboot) =====
    webServer.on("/set-touch-ring", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      if (request->hasArg("state")) {
        String state = request->arg("state");
        bool newState = (state == "on");
        fingerManager.setIgnoreTouchRing(newState);
        AppSettings s = settingsManager.getAppSettings();
        s.ignoreTouchRing = newState;
        settingsManager.saveAppSettings(s);
      }
      request->send(200, "application/json", String("{\"ignoreTouchRing\":") + (fingerManager.getIgnoreTouchRing() ? "true" : "false") + "}");
    });

    // ===== Fingerprint list as JSON (auth required) =====
    webServer.on("/api/fingerprints", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      request->send(200, "application/json", fingerManager.getFingerListAsJson());
    });

    // ===== Debug endpoint (no auth) — for diagnosing save issues =====
    webServer.on("/debug", HTTP_GET, [](AsyncWebServerRequest *request){
      AppSettings s = settingsManager.getAppSettings();
      String info = "MQTT Server: [" + s.mqttServer + "]\n";
      info += "MQTT User: [" + s.mqttUsername + "]\n";
      info += "MQTT Pass length: " + String(s.mqttPassword.length()) + "\n";
      info += "MQTT Port: " + String(s.mqttPort) + "\n";
      info += "MQTT Topic: [" + s.mqttRootTopic + "]\n";
      info += "NTP: [" + s.ntpServer + "]\n";
      info += "GMT Offset: " + String(s.gmtOffsetHours) + "h\n";
      info += "Admin User: [" + s.adminUser + "]\n";
      info += "Admin Pass length: " + String(s.adminPassword.length()) + "\n";
      info += "Auth configured: " + String(settingsManager.isAuthConfigured() ? "YES" : "NO") + "\n";
      info += "Free heap: " + String(ESP.getFreeHeap()) + "\n";
      info += "Uptime: " + String(millis() / 1000) + "s\n";
      request->send(200, "text/plain", info);
    });

    // ===== Backup Settings (JSON, no fingerprints) =====
    webServer.on("/backup-settings", HTTP_GET, [](AsyncWebServerRequest *request){
      if (!authenticateRequest(request)) return;
      AppSettings s = settingsManager.getAppSettings();
      String json = "{";
      json += "\"mqttServer\":\"" + s.mqttServer + "\",";
      json += "\"mqttUsername\":\"" + s.mqttUsername + "\",";
      json += "\"mqttPassword\":\"" + s.mqttPassword + "\",";
      json += "\"mqttPort\":" + String(s.mqttPort) + ",";
      json += "\"mqttRootTopic\":\"" + s.mqttRootTopic + "\",";
      json += "\"ntpServer\":\"" + s.ntpServer + "\",";
      json += "\"gmtOffsetHours\":" + String(s.gmtOffsetHours) + ",";
      json += "\"adminUser\":\"" + s.adminUser + "\",";
      json += "\"adminPassword\":\"" + s.adminPassword + "\"";
      json += "}";
      AsyncWebServerResponse *response = request->beginResponse(200, "application/json", json);
      response->addHeader("Content-Disposition", "attachment; filename=\"settings-backup.json\"");
      request->send(response);
    });

    // ===== Restore Settings from JSON =====
    webServer.on("/restore-settings", HTTP_POST,
      [](AsyncWebServerRequest *request){
        request->send(200, "text/plain", "Settings restored. Rebooting...");
        shouldReboot = true;
      },
      NULL,
      [](AsyncWebServerRequest *request, uint8_t *data, size_t len, size_t index, size_t total){
        if (!authenticateRequest(request)) return;

        static String bodyBuffer = "";
        if (index == 0) {
          bodyBuffer = "";
          bodyBuffer.reserve(total);
        }
        for (size_t i = 0; i < len; i++) {
          bodyBuffer += (char)data[i];
        }

        if (index + len == total) {
          // Parse JSON settings
          AppSettings settings = settingsManager.getAppSettings();

          auto extractString = [&](const String& key) -> String {
            int idx = bodyBuffer.indexOf("\"" + key + "\":\"");
            if (idx < 0) return "";
            int start = idx + key.length() + 4;
            int end = bodyBuffer.indexOf("\"", start);
            return (end > start) ? bodyBuffer.substring(start, end) : "";
          };
          auto extractInt = [&](const String& key) -> int {
            int idx = bodyBuffer.indexOf("\"" + key + "\":");
            if (idx < 0) return 0;
            return bodyBuffer.substring(idx + key.length() + 3).toInt();
          };

          String val;
          val = extractString("mqttServer"); if (!val.isEmpty()) settings.mqttServer = val;
          val = extractString("mqttUsername"); settings.mqttUsername = val;
          val = extractString("mqttPassword"); if (!val.isEmpty()) settings.mqttPassword = val;
          settings.mqttPort = extractInt("mqttPort"); if (settings.mqttPort <= 0) settings.mqttPort = 1883;
          val = extractString("mqttRootTopic"); if (!val.isEmpty()) settings.mqttRootTopic = val;
          val = extractString("ntpServer"); if (!val.isEmpty()) settings.ntpServer = val;
          settings.gmtOffsetHours = extractInt("gmtOffsetHours");
          val = extractString("adminUser"); if (!val.isEmpty()) settings.adminUser = val;
          val = extractString("adminPassword"); if (!val.isEmpty()) settings.adminPassword = val;

          settingsManager.saveAppSettings(settings);
          bodyBuffer = "";
          notifyClients("Settings restored from backup.");
        }
      }
    );

    webServer.onNotFound([](AsyncWebServerRequest *request){
      request->send(404);
    });

    
  } // end normal operating mode

  register_common_routes:

  // common url callbacks
  webServer.on("/reboot", HTTP_GET, [](AsyncWebServerRequest *request){
    if (!authenticateRequest(request)) return;
    request->redirect("/");
    shouldReboot = true;
  });


  // Enable Over-the-air updates at http://<IPAddress>/update
  ElegantOTA.begin(&webServer, settingsManager.getAppSettings().adminUser.c_str(), settingsManager.getAppSettings().adminPassword.c_str());
  
  // Start server
  webServer.begin();

  notifyClients("System booted successfully!");
}
