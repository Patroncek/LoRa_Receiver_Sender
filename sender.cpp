#include <Arduino.h>
#include <SPI.h>
#include <MFRC522.h>
#include <mbedtls/md.h>
#include <LoRa.h> // Potrebujemo knjižnico za LoRo (npr. sandeepmistry/arduino-LoRa)

// ============================================================
// CONFIG — prilagodi pred uporabo
// ============================================================
#define DEVICE_ID        3
#define HMAC_SECRET      "dev-secret"
#define HMAC_WRITE_CHARS 12      // mora biti <= 16

#if HMAC_WRITE_CHARS > 16
  #error "HMAC_WRITE_CHARS ne sme biti vecji od 16!"
#endif
#if HMAC_WRITE_CHARS < 1
  #error "HMAC_WRITE_CHARS mora biti vsaj 1!"
#endif

// GPIO pini - RFID (TTGO T-Beam)
#define PIN_SCK   14
#define PIN_MISO  4
#define PIN_MOSI  13
#define PIN_SS    15
#define PIN_RST   25
#define LED       32

// GPIO pini - LoRa (Običajne vrednosti za TTGO T-Beam VSPI)
#define LORA_SS    18
#define LORA_RST   23
#define LORA_DIO0  26
#define LORA_FREQ  868E6  // Frekvenca za Evropo (868 MHz)

// Konfiguracija delovanja
#define RFID_WRITE_BLOCK 1
#define CARD_COOLDOWN_MS 3000
#define HEARTBEAT_MS 5000

MFRC522 rfid(PIN_SS, PIN_RST);
MFRC522::MIFARE_Key key;

static byte lastUID[10] = {0};
static byte lastUIDLen = 0;
static unsigned long lastCardTime = 0;
static unsigned long lastHeartbeat = 0;
static bool systemReady = false;

// ============================================================
// Pomožne funkcije
// ============================================================

String uidToString(const byte *uid, byte len) {
  String result = "";
  for (byte i = 0; i < len; i++) {
    if (uid[i] < 0x10) result += "0";
    result += String(uid[i], HEX);
    if (i < len - 1) result += ":";
  }
  result.toUpperCase();
  return result;
}

bool isSameCardRecently() {
  if (millis() - lastCardTime > CARD_COOLDOWN_MS) return false;
  if (rfid.uid.size != lastUIDLen) return false;
  for (byte i = 0; i < lastUIDLen; i++) {
    if (rfid.uid.uidByte[i] != lastUID[i]) return false;
  }
  return true;
}

void saveLastCard() {
  lastUIDLen = rfid.uid.size;
  memcpy(lastUID, rfid.uid.uidByte, lastUIDLen);
  lastCardTime = millis();
}

String computeHMAC(const String &uidStr) {
  String base = String(DEVICE_ID) + "|" + uidStr;
  byte digest[32];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);

  if (mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1) != 0) {
    mbedtls_md_free(&ctx);
    Serial.println(F("[ERR] HMAC setup spodletel!"));
    return "";
  }

  mbedtls_md_hmac_starts(&ctx, (const unsigned char *)HMAC_SECRET, strlen(HMAC_SECRET));
  mbedtls_md_hmac_update(&ctx, (const unsigned char *)base.c_str(), base.length());
  mbedtls_md_hmac_finish(&ctx, digest);
  mbedtls_md_free(&ctx);

  String hexDigest = "";
  hexDigest.reserve(64);
  for (int i = 0; i < 32; i++) {
    if (digest[i] < 0x10) hexDigest += "0";
    hexDigest += String(digest[i], HEX);
  }

  return hexDigest.substring(0, HMAC_WRITE_CHARS);
}

// Zapis HMAC z interno autentikacijo
bool writeHMACToCard(const String &hmacStr) {
  if (hmacStr.length() == 0) return false;

  byte blockData[16] = {0};
  for (int i = 0; i < (int)hmacStr.length() && i < 16; i++) {
    blockData[i] = (byte)hmacStr[i];
  }

  MFRC522::StatusCode status = MFRC522::STATUS_ERROR;

  // Retry avtentikacije (včasih prvič odpove, preden uspe obrniti ključ)
  for (int attempt = 1; attempt <= 3; attempt++) {
    status = rfid.PCD_Authenticate(MFRC522::PICC_CMD_MF_AUTH_KEY_A, RFID_WRITE_BLOCK, &key, &(rfid.uid));
    if (status == MFRC522::STATUS_OK) break;
    rfid.PCD_StopCrypto1();
    delay(50);
  }

  if (status != MFRC522::STATUS_OK) return false;

  status = rfid.MIFARE_Write(RFID_WRITE_BLOCK, blockData, 16);
  if (status != MFRC522::STATUS_OK) return false;

  return true;
}

// ============================================================
// LoRa komunikacija posiljatelja z ACK podporo
// ============================================================
bool sendLoRaWithAck(const String &payload, int maxRetries = 3) {
  for (int i = 1; i <= maxRetries; i++) {
    Serial.printf("[LoRa] Posiljam (%d/%d): %s\n", i, maxRetries, payload.c_str());
    LoRa.beginPacket();
    LoRa.print(payload);
    LoRa.endPacket();

    // Čakaj na ACK (počakamo cca 1.5 sekunde)
    unsigned long startWait = millis();
    while (millis() - startWait < 1500) { 
      int packetSize = LoRa.parsePacket();
      if (packetSize) {
        String ack = LoRa.readString();
        if (ack.indexOf("ACK") >= 0) { // Na receiverju moramo poslati nazaj preprost string "ACK"
          return true;
        }
      }
      delay(10);
    }
    Serial.println(F("[WARN] LoRa ACK timeout... ponovni poskus."));
  }
  return false;
}

// ============================================================
// LED signali
// ============================================================
void signalProcessing()  { digitalWrite(LED, HIGH); delay(100); digitalWrite(LED, LOW); }
void signalSuccess() {
  for (int i=0; i<2; i++) { digitalWrite(LED, HIGH); delay(150); digitalWrite(LED, LOW); delay(150); }
}
void signalError() {
  for (int i=0; i<3; i++) { digitalWrite(LED, HIGH); delay(200); digitalWrite(LED, LOW); delay(200); }
}
void heartbeat() {
  if (millis() - lastHeartbeat >= HEARTBEAT_MS) {
    lastHeartbeat = millis();
    digitalWrite(LED, HIGH); delay(30); digitalWrite(LED, LOW);
  }
}

// ============================================================
// Setup
// ============================================================
void setup() {
  Serial.begin(115200);
  delay(500);

  pinMode(LED, OUTPUT);
  digitalWrite(LED, LOW);

  // STARTUP PREVERJANJE: LED 5x hitro zasveti, da veš če deluje
  for (int i = 0; i < 5; i++) {
    digitalWrite(LED, HIGH); delay(150);
    digitalWrite(LED, LOW); delay(150);
  }

  for (byte i = 0; i < 6; i++) key.keyByte[i] = 0xFF;

  // SPI in RFID inicializacija
  SPI.begin(PIN_SCK, PIN_MISO, PIN_MOSI, PIN_SS);
  rfid.PCD_Init();
  rfid.PCD_SetAntennaGain(rfid.RxGain_max);
  delay(150);

  // Preverba RFID Čitalnika
  byte version = rfid.PCD_ReadRegister(MFRC522::VersionReg);
  if (version == 0x00 || version == 0xFF) {
    Serial.println(F("[ERR] RC522 ni zaznan (preveri napajanje in pine)"));
    signalError();
    return;
  }

  // LoRa inicializacija
  LoRa.setPins(LORA_SS, LORA_RST, LORA_DIO0);
  if (!LoRa.begin(LORA_FREQ)) {
    Serial.println(F("[ERR] LoRa ni zaznana! Program se bo vseeno izvajal (ni nujno blokiran)."));
  }

  systemReady = true;
  Serial.println(F("========== READY ZA BRANJE IN LORO =========="));
  lastHeartbeat = millis();
}

// ============================================================
// Loop
// ============================================================
void loop() {
  if (!systemReady) { delay(1000); return; }
  heartbeat();

  // Čakaj na kartico in preberi zaporedno serijsko številko
  if (!rfid.PICC_IsNewCardPresent()) return;
  if (!rfid.PICC_ReadCardSerial()) return;

  if (isSameCardRecently()) {
    rfid.PICC_HaltA();
    rfid.PCD_StopCrypto1();
    delay(50);
    return;
  }

  signalProcessing(); // 1x blink ob priklopu

  // 1. ZAJEMI UID IN IZRACUNAJ HMAC
  String uidStr = uidToString(rfid.uid.uidByte, rfid.uid.size);
  String hmacShort = computeHMAC(uidStr);
  Serial.println(F("\n--- NOVA KARTICA ---"));
  Serial.print(F("UID:  ")); Serial.println(uidStr);
  
  // 2. POŠLJI PREKO LORE (vedno poskusi prvo, tudi če ne znamo kasneje zapisati HMAC)
  String payload = String(DEVICE_ID) + "|" + uidStr + "|" + hmacShort;
  bool loraSuccess = sendLoRaWithAck(payload, 3);
  
  if (loraSuccess) {
    Serial.println(F("[OK] Podatki uspesno poslani (ACK prejet)."));
  } else {
    Serial.println(F("[ERR] LoRa neuspesna po 3 poizkusih komunikacije!"));
  }

  // 3. PREVERI TIP KARTICE IN POIZKUSI ZAPISATI
  MFRC522::PICC_Type piccType = rfid.PICC_GetType(rfid.uid.sak);
  bool isMifareClassic = (piccType == MFRC522::PICC_TYPE_MIFARE_1K || piccType == MFRC522::PICC_TYPE_MIFARE_4K);

  bool writeSuccess = false;
  if (!isMifareClassic) {
    // PREBERE TUDI BANCNO KARTICO, a le preskoci poskus pisanja na njo
    Serial.print(F("[INFO] Kartica ("));
    Serial.print(rfid.PICC_GetTypeName(piccType));
    Serial.println(F(") je nekompatibilna za pisanje. Pisanje preskoceno, UID ohranjen."));
  } else {
    // Poskus pisanja HMAC na njo, retry 3x
    for (int i = 1; i <= 3; i++) {
       writeSuccess = writeHMACToCard(hmacShort);
       if (writeSuccess) {
          Serial.println(F("[OK] HMAC uspesno zapisan na kartico!"));
          break;
       } else {
          Serial.printf("[WARN] Napaka pri zapisu na kartico, poskus %d/3\n", i);
          delay(100);
       }
    }
  }

  // Končaj komunikacijo s kartico, sicer čitalnik visi
  rfid.PICC_HaltA();
  rfid.PCD_StopCrypto1();

  // Zabeleži jo za cooldown (čeprav faila, ne prepisuj jo vsako sekundo za LoRo)
  saveLastCard();

  // Uspeh prikazujemo na LED-ici. Ustrezno je ce nam je uspela vsaj Lora in (Zapis ali pa smo ga mirno preskocili ker to ni prava kartica).
  if (loraSuccess && (writeSuccess || !isMifareClassic)) {
    signalSuccess(); // 2x blink 
  } else {
    signalError(); // 3x blink
  }
}