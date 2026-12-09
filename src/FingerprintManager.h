#ifndef FINGERPRINTMANAGER_H
#define FINGERPRINTMANAGER_H

#include <Adafruit_Fingerprint.h>
#include <Preferences.h>
#include "global.h"

#define mySerial Serial2

#define FINGERPRINT_WRITENOTEPAD 0x18 // Write Notepad on sensor
#define FINGERPRINT_READNOTEPAD 0x19 // Read Notepad from sensor


/*
  By using the touch ring as an additional input to the image sensor the sensitivity is much higher for door bell ring events. Unfortunately
  we cannot differ between touches on the ring by fingers or rain drops, so rain on the ring will cause false alarms.
*/
const int touchRingPin = 5;     // touch/wakeup pin connected to fingerprint sensor

enum class ScanResult { noFinger, matchFound, noMatchFound, error };
enum class EnrollResult { ok, error };

struct Match {
  ScanResult scanResult = ScanResult::noFinger;
  uint16_t matchId = 0;
  String matchName = "unknown";
  uint16_t matchConfidence = 0;
  uint8_t returnCode = 0;
};

struct NewFinger {
  EnrollResult enrollResult = EnrollResult::error;
  uint8_t returnCode = 0;
};

class FingerprintManager {       
  private:
    Adafruit_Fingerprint finger = Adafruit_Fingerprint(&mySerial);
    bool lastTouchState = false;
    String fingerList[201];
    int fingerCountOnSensor = 0;
    bool ignoreTouchRing = false; // set to true when the sensor is usually exposed to rain to avoid false ring events. Can also be set conditional by a rain sensor over MQTT
    bool lastIgnoreTouchRing = false;
    
    // LED configuration
    uint8_t cfgReadyColor = FINGERPRINT_LED_BLUE;
    uint8_t cfgReadyMode = FINGERPRINT_LED_BREATHING;
    uint8_t cfgScanColor = FINGERPRINT_LED_RED;
    uint8_t cfgMatchColor = FINGERPRINT_LED_PURPLE;
    uint8_t cfgNoMatchColor = FINGERPRINT_LED_RED;
    bool cfgLedOff = false; // ring dark in every state (night mode)
    
    void updateTouchState(bool touched);
    bool isRingTouched();
    void loadFingerListFromPrefs();
    void disconnect();
    uint8_t writeNotepad(uint8_t pageNumber, const char *text, uint8_t length);
    uint8_t readNotepad(uint8_t pageNumber, char *text, uint8_t length);
    // Template transfer (backup/restore) — packet-based to avoid serial desync
    int readTemplateFromSensor(uint8_t *buffer, int maxLen);
    bool writeTemplateToSensor(const uint8_t *templateData, int templateSize);
    


  public:
    bool connected;
    bool connect();
    Match scanFingerprint();
    NewFinger enrollFinger(int id, String name);
    void deleteFinger(int id);
    void renameFinger(int id, String newName);
    String getFingerListAsHtmlOptionList();
    String getFingerListAsJson();
    void setIgnoreTouchRing(bool state);
    bool getIgnoreTouchRing();
    bool isFingerOnSensor();
    void setLedRingError();
    void setLedRingWifiConfig();
    void setLedRingReady();
    void setLedRingScan();
    void setLedRingMatch();
    void setLedRingNoMatch();
    // Direct LED ring control from the adapter (mode 0=off/1=on/2=breathing/3=flashing,
    // color 1..7, speed 0..255, cycles 0..255)
    void setLedRingCustom(uint8_t mode, uint8_t speed, uint8_t color, uint8_t cycles);
    void configureLed(uint8_t readyColor, uint8_t readyMode, uint8_t scanColor, uint8_t matchColor, uint8_t noMatchColor);
    // Ring dark in the states ready/scan/match/no match (errors and WiFi config still show)
    void setLedOff(bool off);
    bool getLedOff();
    String getPairingCode();
    bool setPairingCode(String pairingCode);
    
    bool deleteAll();

    // Backup & Restore
    String exportFingerprintsToJson();
    bool importFingerprintFromTemplate(int id, const String& name, const uint8_t* templateData, int templateSize);
    int getTemplateCount();
    String getFingerName(int id);

};

#endif