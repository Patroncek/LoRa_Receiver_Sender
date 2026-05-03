#include <Arduino.h>
#include <SPI.h>
#include <MFRC522.h>
#include <mbedtls/md.h>
#include <LoRa.h> // Potrebujemo knjižnico za LoRo (npr. sandeepmistry/arduino-LoRa)

// ============================================================
// CONFIG — prilagodi pred uporabo
// ============================================================
#define DEVICE_ID        2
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
#define LED        32
#define BUZZER     33     // GPIO za buzzer (delujoce za aktivni in pasivni piezo prek tone())
#define BUZZER_HZ  2700   // tipicna resonancna frekvenca piezo elementa

// GPIO pini - LoRa (TTGO T-Beam: SX1276 je hardwired na te pine)
#define LORA_SCK   5
#define LORA_MISO  19
#define LORA_MOSI  27
#define LORA_SS    18
#define LORA_RST   23
#define LORA_DIO0  26

// LoRa radio config — MORA biti identicen z receiverjem!
#define LORA_FREQ          868E6   // 868 MHz (EU868)
#define LORA_BW            125E3   // 125 kHz bandwidth
#define LORA_SF            7       // spreading factor 7
#define LORA_CR_DENOM      5       // coding rate 4/5 (5..8 = 4/5..4/8)
#define LORA_TX_POWER_DB   17      // dBm
#define LORA_PREAMBLE_LEN  8       // simbolov
#define LORA_SYNC_WORD     0x2B    // mora ujemati receiverja

// Konfiguracija delovanja
#define RFID_WRITE_BLOCK 1
#define CARD_COOLDOWN_MS 3000
#define HEARTBEAT_MS 5000

MFRC522 rfid(PIN_SS, PIN_RST);
MFRC522::MIFARE_Key key;

// LoRa potrebuje svoj SPI bus (HSPI), ker je default SPI (VSPI) preusmerjen
// na RFID pine. Brez locenega busa LoRa.begin() govori SPI na pine 14/4/13,
// kjer je MFRC522, in nikoli ne dosege SX1276.
SPIClass loraSPI(HSPI);

static byte lastUID[10] = {0};
static byte lastUIDLen = 0;
static unsigned long lastCardTime = 0;
static unsigned long lastHeartbeat = 0;
static bool systemReady = false;
static bool loraReady = false;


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

// Pomozni izpis MFRC522 status kode -> ime (za diagnostiko)
void printMfrcStatus(const __FlashStringHelper *op, MFRC522::StatusCode status) {
  Serial.print(F("[MFRC522] "));
  Serial.print(op);
  Serial.print(F(" -> "));
  Serial.println(rfid.GetStatusCodeName(status));
}

// Znani kljuci za MIFARE Classic. Probamo jih po vrsti dokler katerikoli ne
// uspe avtenticirati sektorja 0. Ce je bila kartica formatirana kot NDEF s
// telefonom, tovarniski FF*6 ne dela, ampak A0..A5 (MAD) najveckrat.
struct ClassicKey {
  const char *name;
  byte bytes[6];
};
const ClassicKey CLASSIC_KEYS[] = {
  {"FF*6 (factory)",     {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
  {"A0..A5 (MAD/NDEF)",  {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}},
  {"D3F7*3 (NDEF data)", {0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7}},
  {"00*6 (zeros)",       {0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
  {"B0..B5",             {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5}},
};
const int NUM_CLASSIC_KEYS = sizeof(CLASSIC_KEYS) / sizeof(CLASSIC_KEYS[0]);

// Po neuspeli avtentikaciji kartica zapusti ACTIVE stanje. Da lahko poskusimo
// se enkrat, jo moramo HALT-ati in nato z WUPA + SELECT spet pripeljati v
// ACTIVE stanje (UID ostane isti, samo cipher seja se resetira).
bool reselectCard() {
  rfid.PCD_StopCrypto1();
  rfid.PICC_HaltA();
  delay(20);
  byte atqa[2];
  byte atqaSize = sizeof(atqa);
  MFRC522::StatusCode s = rfid.PICC_WakeupA(atqa, &atqaSize);
  if (s != MFRC522::STATUS_OK) {
    printMfrcStatus(F("WakeupA"), s);
    return false;
  }
  s = (MFRC522::StatusCode)rfid.PICC_Select(&(rfid.uid));
  if (s != MFRC522::STATUS_OK) {
    printMfrcStatus(F("Reselect"), s);
    return false;
  }
  return true;
}

// Probaj vse znane kljuce (Key A in Key B z vsakim) za poljuben blok.
// Vrne indeks uspesnega kljuca v CLASSIC_KEYS, -1 ce vsi spodletijo.
// allTimeouts ostane true samo ce so VSI neuspesni odzivi bili STATUS_TIMEOUT
// (znacilno za UID-only emulatorje, ki ne podpirajo CRYPTO1).
int authenticateBlock(byte block, bool *allTimeouts) {
  if (allTimeouts) *allTimeouts = true;
  for (int k = 0; k < NUM_CLASSIC_KEYS; k++) {
    MFRC522::MIFARE_Key tryKey;
    memcpy(tryKey.keyByte, CLASSIC_KEYS[k].bytes, 6);

    for (int kt = 0; kt < 2; kt++) {
      byte cmd = (kt == 0) ? MFRC522::PICC_CMD_MF_AUTH_KEY_A
                           : MFRC522::PICC_CMD_MF_AUTH_KEY_B;
      const char *ktName = (kt == 0) ? "A" : "B";

      MFRC522::StatusCode s = rfid.PCD_Authenticate(
          cmd, block, &tryKey, &(rfid.uid));
      if (s == MFRC522::STATUS_OK) {
        Serial.printf("[OK] Auth blok %d Key %s = %s\n",
                      block, ktName, CLASSIC_KEYS[k].name);
        return k;
      }
      if (s != MFRC522::STATUS_TIMEOUT && allTimeouts) *allTimeouts = false;
      // Po neuspeli auth kartica zapusti ACTIVE - re-select preden naslednji.
      if (!reselectCard()) return -1;
    }
  }
  return -1;
}

// ============================================================
// NDEF Text record helpers (skupni za UL/NTAG in Classic)
// ============================================================

// Razclen NDEF Text Record iz raw bajtov (TLV + record).
// Vrne tekst, prazno ce ni veljaven Text record.
String parseNDEFText(const byte *buf, int len) {
  int idx = 0;
  // Preskoci NULL/Lock/MemCtrl TLVs
  while (idx < len) {
    byte tag = buf[idx];
    if (tag == 0x00) { idx++; continue; }
    if (tag == 0x03) break;                                  // NDEF Message TLV
    if (tag == 0xFE || tag == 0xFF) return "";               // terminator/invalid
    if (tag == 0x01 || tag == 0x02) {
      if (idx + 1 >= len) return "";
      idx += 2 + buf[idx + 1];
      continue;
    }
    return "";
  }
  if (idx + 1 >= len || buf[idx] != 0x03) return "";
  int recLen = buf[idx + 1];
  if (recLen == 0xFF) return "";                             // long form ne podpiramo
  idx += 2;
  if (idx + recLen > len) return "";

  // Record header: <flags> <typeLen> <plen> <type>
  if (idx + 4 > len) return "";
  byte flags = buf[idx];
  if ((flags & 0x10) == 0) return "";                        // SR mora biti 1
  if ((flags & 0x07) != 0x01) return "";                     // TNF=Well-known
  if (buf[idx + 1] != 0x01) return "";                       // typeLen = 1
  byte plen = buf[idx + 2];
  if (buf[idx + 3] != 0x54) return "";                       // 'T'

  int payStart = idx + 4;
  if (payStart >= len) return "";
  int langLen = buf[payStart] & 0x3F;
  int textStart = payStart + 1 + langLen;
  int textLen = plen - 1 - langLen;
  if (textLen < 0 || textStart + textLen > len) return "";

  String text;
  text.reserve(textLen);
  for (int i = 0; i < textLen; i++) text += (char)buf[textStart + i];
  return text;
}

// Ali multi-line tekst (locen z '\n') vsebuje natanko to vrstico?
bool textHasLine(const String &text, const String &line) {
  int start = 0;
  int len = text.length();
  while (start <= len) {
    int end = text.indexOf('\n', start);
    if (end < 0) end = len;
    if (text.substring(start, end) == line) return true;
    if (end == len) break;
    start = end + 1;
  }
  return false;
}

// Dodaj novo vrstico. Ce skupni tekst preseze maxLen, izpusti najstarejse vrstice.
String appendLineWithCap(const String &existing, const String &newLine, int maxLen) {
  String result = existing;
  if (result.length() > 0) result += '\n';
  result += newLine;
  while ((int)result.length() > maxLen) {
    int firstNewline = result.indexOf('\n');
    if (firstNewline < 0) {
      result = result.substring(result.length() - maxLen);
      break;
    }
    result = result.substring(firstNewline + 1);
  }
  return result;
}

// Sestavi NDEF Text record (TLV + record + terminator) v izhodni buffer.
// Vrne stevilo bytov (poravnano na alignment).
int buildNDEFTextBuffer(byte *out, int outCap, const String &text, int alignment) {
  int textLen = text.length();
  int payloadLen = 3 + textLen;                              // status + "en" + tekst
  int recLen = 4 + payloadLen;                               // header + payload
  if (recLen > 254) return 0;                                // long form ne podpiramo
  int needed = 2 + recLen + 1;                               // TLV + rec + 0xFE
  if (needed > outCap) return 0;

  int n = 0;
  out[n++] = 0x03;
  out[n++] = (byte)recLen;
  out[n++] = 0xD1;
  out[n++] = 0x01;
  out[n++] = (byte)payloadLen;
  out[n++] = 0x54;
  out[n++] = 0x02;
  out[n++] = 'e';
  out[n++] = 'n';
  for (int i = 0; i < textLen; i++) out[n++] = (byte)text.charAt(i);
  out[n++] = 0xFE;
  while (n % alignment != 0 && n < outCap) out[n++] = 0x00;
  return n;
}

// CRC-8 za MIFARE Application Directory (poly 0x1D, init 0xC7).
byte madCRC8(const byte *data, int len) {
  byte crc = 0xC7;
  for (int i = 0; i < len; i++) {
    crc ^= data[i];
    for (int b = 0; b < 8; b++) {
      crc = (crc & 0x80) ? (byte)((crc << 1) ^ 0x1D) : (byte)(crc << 1);
    }
  }
  return crc;
}

// Zapis HMAC kot NDEF Text Record na MIFARE Classic 1K.
//
// Layout, ki ga prepoznajo telefonske NDEF aplikacije:
//   Sektor 0 (bloki 1-3):
//     Block 1: MAD CRC | INFO=01 | AID1=03E1 (sektor 1 = NFC Forum NDEF) | 0x00 *11
//     Block 2: 0x00 *16  (AID za sektorje 8-15, neuporabljeno)
//     Block 3: A0 A1 A2 A3 A4 A5 | 78 77 88 | C1 | FF FF FF FF FF FF
//              ^--- KeyA = MAD ---^---AC---^GPB ^--- KeyB = factory ---^
//   Sektor 1 (bloki 4-7):
//     Block 4: 03 <recLen> D1 01 <plen> 54 02 'e' 'n' <hmac chars[0..6]>
//     Block 5: <hmac chars[6..12]> FE 00 ...
//     Block 6: padding 00 *16  (preskocimo, ce ni potreben)
//     Block 7: D3 F7 D3 F7 D3 F7 | 7F 07 88 | 40 | FF FF FF FF FF FF
//              ^--- KeyA = NDEF ---^---AC---^GPB ^--- KeyB = factory ---^
//
// Pozor: po prvem zapisu kartica ni vec v factory stanju (KeyA sektor 0
// = A0..A5, KeyA sektor 1 = D3F7*3). Naslednji zapisi delujejo, ker se v
// CLASSIC_KEYS[] nahajajo tudi ti kljuci.
bool writeHMACToClassic(const String &hmacStr, bool *allAuthTimeouts) {
  if (hmacStr.length() == 0) return false;

  // 1) AUTH sektor 0 — probamo vse kljuce iz CLASSIC_KEYS
  Serial.println(F("[INFO] NDEF format na MIFARE Classic..."));
  if (authenticateBlock(1, allAuthTimeouts) < 0) {
    Serial.println(F("[ERR] Auth sektor 0 spodletel."));
    return false;
  }

  // 2) Zapisi MAD (idempotent, varno tudi ce je ze prej formatirano)
  byte madBlock1[16] = {0};
  byte madBlock2[16] = {0};
  madBlock1[1] = 0x01;        // MAD INFO byte (publisher)
  madBlock1[2] = 0x03;        // sektor 1 AID lo = NFC Forum NDEF
  madBlock1[3] = 0xE1;        // sektor 1 AID hi
  byte madCrcInput[31];
  memcpy(madCrcInput, &madBlock1[1], 15);
  memcpy(&madCrcInput[15], madBlock2, 16);
  madBlock1[0] = madCRC8(madCrcInput, 31);

  MFRC522::StatusCode rs;
  rs = rfid.MIFARE_Write(1, madBlock1, 16);
  if (rs != MFRC522::STATUS_OK) { printMfrcStatus(F("Write MAD blk1"), rs); return false; }
  rs = rfid.MIFARE_Write(2, madBlock2, 16);
  if (rs != MFRC522::STATUS_OK) { printMfrcStatus(F("Write MAD blk2"), rs); return false; }

  byte sec0Trailer[16] = {
    0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5,
    0x78, 0x77, 0x88, 0xC1,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
  };
  rs = rfid.MIFARE_Write(3, sec0Trailer, 16);
  if (rs != MFRC522::STATUS_OK) { printMfrcStatus(F("Write sec0 trailer"), rs); return false; }
  Serial.println(F("[INFO] Sektor 0 (MAD) potrjen."));

  // 3) Re-select in auth sektor 1
  if (!reselectCard()) {
    Serial.println(F("[ERR] Re-select za sektor 1 spodletel."));
    return false;
  }
  if (authenticateBlock(4, NULL) < 0) {
    Serial.println(F("[ERR] Auth sektor 1 spodletel."));
    return false;
  }

  // 4) Beri obstojeco NDEF vsebino iz blokov 4, 5, 6 (48 B)
  byte sec1Data[48] = {0};
  int sec1Read = 0;
  for (int b = 0; b < 3; b++) {
    byte chunk[18];
    byte chunkSize = sizeof(chunk);
    if (rfid.MIFARE_Read(4 + b, chunk, &chunkSize) != MFRC522::STATUS_OK) break;
    memcpy(&sec1Data[b * 16], chunk, 16);
    sec1Read += 16;
  }
  String existingText = parseNDEFText(sec1Data, sec1Read);

  // 5) Dedup
  if (textHasLine(existingText, hmacStr)) {
    Serial.println(F("[INFO] HMAC ze na kartici, preskocim zapis (dedup)."));
    return true;
  }

  // 6) Append. Sektor 1 ima 48 B / ~10 B overhead → ~36 B teksta = ~2 HMAC vrstici.
  const int CL_MAX_TEXT = 36;
  String newText = appendLineWithCap(existingText, hmacStr, CL_MAX_TEXT);
  Serial.print(F("[INFO] Tekst po append: '"));
  Serial.print(newText);
  Serial.println('\'');

  // 7) Zgradi NDEF buffer (max 48 B / 3 bloki)
  byte ndefBuf[48] = {0};
  int n = buildNDEFTextBuffer(ndefBuf, sizeof(ndefBuf), newText, 16);
  if (n == 0 || n > 48) {
    Serial.println(F("[ERR] NDEF buffer build spodletel ali predolg."));
    return false;
  }
  int ndefBlocks = n / 16;

  // 8) Zapisi NDEF data bloke (4, 5, po potrebi 6)
  for (int b = 0; b < ndefBlocks; b++) {
    rs = rfid.MIFARE_Write(4 + b, &ndefBuf[b * 16], 16);
    if (rs != MFRC522::STATUS_OK) {
      Serial.printf("[MFRC522] Write NDEF blk %d -> ", 4 + b);
      Serial.println(rfid.GetStatusCodeName(rs));
      return false;
    }
  }

  // 9) Zapisi sektor 1 trailer (idempotent)
  byte sec1Trailer[16] = {
    0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7,
    0x7F, 0x07, 0x88, 0x40,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
  };
  rs = rfid.MIFARE_Write(7, sec1Trailer, 16);
  if (rs != MFRC522::STATUS_OK) { printMfrcStatus(F("Write sec1 trailer"), rs); return false; }
  Serial.println(F("[INFO] Sektor 1 (NDEF) zapisan."));

  // 10) Verify: re-select, auth s KeyA = D3F7*3, preberi blok 4
  if (!reselectCard()) return false;
  MFRC522::MIFARE_Key ndefKey;
  byte ndefKeyBytes[6] = {0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7};
  memcpy(ndefKey.keyByte, ndefKeyBytes, 6);
  rs = rfid.PCD_Authenticate(MFRC522::PICC_CMD_MF_AUTH_KEY_A, 4, &ndefKey, &(rfid.uid));
  if (rs != MFRC522::STATUS_OK) {
    printMfrcStatus(F("Verify auth (D3F7)"), rs);
    return false;
  }
  byte vBlk[18];
  byte vSize = sizeof(vBlk);
  rs = rfid.MIFARE_Read(4, vBlk, &vSize);
  if (rs != MFRC522::STATUS_OK) {
    printMfrcStatus(F("Verify read blk4"), rs);
    return false;
  }
  for (int i = 0; i < 16; i++) {
    if (vBlk[i] != ndefBuf[i]) {
      Serial.printf("[ERR] NDEF verify mismatch blk4 byte %d: wrote 0x%02X, read 0x%02X\n",
                    i, ndefBuf[i], vBlk[i]);
      return false;
    }
  }
  Serial.println(F("[VERIFY NDEF] OK"));
  return true;
}

// Zapis HMAC kot NDEF Text Record na Ultralight / NTAG21x z dedup + append.
// Bere obstojeci NDEF tekst, izlusci HMAC vrstice, doda novo (ali preskoci ce
// ze obstaja). Pri prekoracitvi kapacitete izpusti najstarejse vrstice (FIFO).
// Telefon prikaze vsebino kot vec-vrsticno besedilo.
//
// Kapaciteta: NTAG213 ima 144 B uporabniske memorije. Ovojnica ~10 B,
// padding do 4 B. Cap teksta nastavljen na 130 B = ~10 HMAC vrstic (12 char + \n).
bool writeHMACToUltralight(const String &hmacStr) {
  if (hmacStr.length() == 0) return false;

  // 1) Preveri CC na page 3
  byte ccRead[18];
  byte ccSize = sizeof(ccRead);
  MFRC522::StatusCode rs = rfid.MIFARE_Read(3, ccRead, &ccSize);
  if (rs != MFRC522::STATUS_OK) {
    printMfrcStatus(F("Read CC"), rs);
    return false;
  }
  bool ndefFormatted = (ccRead[0] == 0xE1 && ccRead[1] == 0x10);

  // 2) Beri obstojeco NDEF vsebino (ce je formatirana). Sicer existingText="".
  String existingText = "";
  if (ndefFormatted) {
    Serial.print(F("[INFO] CC ze NDEF-formatiran (size byte 0x"));
    Serial.print(ccRead[2], HEX);
    Serial.println(F(")."));
    byte readArea[160] = {0};
    int bytesRead = 0;
    for (byte page = 4; page < 40 && bytesRead + 16 <= (int)sizeof(readArea); page += 4) {
      byte chunk[18];
      byte chunkSize = sizeof(chunk);
      if (rfid.MIFARE_Read(page, chunk, &chunkSize) != MFRC522::STATUS_OK) break;
      memcpy(&readArea[bytesRead], chunk, 16);
      bytesRead += 16;
      // Preneha pri TLV terminatorju
      bool foundTerm = false;
      for (int i = 0; i < 16; i++) if (chunk[i] == 0xFE) { foundTerm = true; break; }
      if (foundTerm) break;
    }
    existingText = parseNDEFText(readArea, bytesRead);
  } else {
    Serial.println(F("[INFO] CC ni NDEF, pisem default CC (E1 10 12 00)."));
    byte cc[4] = {0xE1, 0x10, 0x12, 0x00};
    rs = rfid.MIFARE_Ultralight_Write(3, cc, 4);
    if (rs != MFRC522::STATUS_OK) {
      printMfrcStatus(F("Write CC"), rs);
      return false;
    }
    delay(5);
  }

  // 3) Dedup: ce HMAC ze prisoten na kartici, ne pisi nicesar.
  if (textHasLine(existingText, hmacStr)) {
    Serial.println(F("[INFO] HMAC ze na kartici, preskocim zapis (dedup)."));
    return true;
  }

  // 4) Append novo vrstico, omeji na kapaciteto NTAG213 (~130 B teksta).
  const int UL_MAX_TEXT = 130;
  String newText = appendLineWithCap(existingText, hmacStr, UL_MAX_TEXT);
  Serial.print(F("[INFO] Tekst po append (vrstice locene z \\n): '"));
  Serial.print(newText);
  Serial.println('\'');

  // 5) Zgradi NDEF TLV + Text record
  byte ndefBuf[160] = {0};
  int n = buildNDEFTextBuffer(ndefBuf, sizeof(ndefBuf), newText, 4);
  if (n == 0) {
    Serial.println(F("[ERR] NDEF buffer build spodletel."));
    return false;
  }

  // 6) Pisi po strani (4 B na page)
  const byte START_PAGE = 4;
  int numPages = n / 4;
  for (int p = 0; p < numPages; p++) {
    rs = rfid.MIFARE_Ultralight_Write(START_PAGE + p, &ndefBuf[p * 4], 4);
    if (rs != MFRC522::STATUS_OK) {
      Serial.print(F("[MFRC522] NDEF Write page "));
      Serial.print(START_PAGE + p);
      Serial.print(F(" -> "));
      Serial.println(rfid.GetStatusCodeName(rs));
      return false;
    }
    delay(5);
  }

  // 7) Read-back verify
  byte verifyBuf[160] = {0};
  for (int sp = 0; sp < numPages; sp += 4) {
    byte chunk[18];
    byte chunkSize = sizeof(chunk);
    rs = rfid.MIFARE_Read(START_PAGE + sp, chunk, &chunkSize);
    if (rs != MFRC522::STATUS_OK) {
      printMfrcStatus(F("NDEF Verify Read"), rs);
      return false;
    }
    int remainingPages = numPages - sp;
    int copyBytes = (remainingPages > 4 ? 4 : remainingPages) * 4;
    memcpy(&verifyBuf[sp * 4], chunk, copyBytes);
  }

  for (int i = 0; i < n; i++) {
    if (verifyBuf[i] != ndefBuf[i]) {
      Serial.printf("[ERR] NDEF verify mismatch byte %d: wrote 0x%02X, read 0x%02X\n",
                    i, ndefBuf[i], verifyBuf[i]);
      return false;
    }
  }
  Serial.println(F("[VERIFY NDEF] OK"));
  return true;
}

// ============================================================
// LoRa komunikacija posiljatelja z ACK podporo
// ============================================================
bool sendLoRaWithAck(const String &payload, int maxRetries = 3) {
  if (!loraReady) {
    Serial.println(F("[ERR] LoRa ni inicializirana - transmit preskocen."));
    return false;
  }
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
// LED + buzzer signali (LED in zvok skupaj v signalih scan-a)
// ============================================================
// tone()/noTone() na ESP32 generirata kvadratni val (LEDC), kar dela tudi
// za pasivne piezo buzzerje. Aktivni buzzerji prav tako dobijo HIGH signal.
inline void indicators(bool on) {
  digitalWrite(LED, on ? HIGH : LOW);
  if (on) tone(BUZZER, BUZZER_HZ);
  else    noTone(BUZZER);
}
void signalProcessing() { indicators(true); delay(100); indicators(false); }
void signalSuccess() {
  for (int i=0; i<2; i++) { indicators(true); delay(150); indicators(false); delay(150); }
}
void signalError() {
  for (int i=0; i<3; i++) { indicators(true); delay(200); indicators(false); delay(200); }
}
// Heartbeat ostane LED-only — buzzer bi pikal vsakih 5s, kar je nadlezno.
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
  pinMode(BUZZER, OUTPUT);
  digitalWrite(LED, LOW);
  digitalWrite(BUZZER, LOW);

  // BUZZER SELF-TEST: kratek pisk (120 ms) ob zagonu — preveris ce zvonec dela.
  tone(BUZZER, BUZZER_HZ);
  delay(120);
  noTone(BUZZER);

  // STARTUP PREVERJANJE: LED 5x hitro zasveti, da veš če deluje
  for (int i = 0; i < 5; i++) {
    digitalWrite(LED, HIGH); delay(150);
    digitalWrite(LED, LOW); delay(150);
  }

  for (byte i = 0; i < 6; i++) key.keyByte[i] = 0xFF;

  // SPI in RFID inicializacija
  SPI.begin(PIN_SCK, PIN_MISO, PIN_MOSI, PIN_SS);
  rfid.PCD_Init();
  // Default gain (avg, 38 dB). RxGain_max saturira receiver pri kartici tik ob
  // anteni in razbije crypto1 auth okvirje (UID branje sicer dela).
  rfid.PCD_SetAntennaGain(rfid.RxGain_avg);
  delay(150);

  // Preverba RFID Čitalnika
  byte version = rfid.PCD_ReadRegister(MFRC522::VersionReg);
  if (version == 0x00 || version == 0xFF) {
    Serial.println(F("[ERR] RC522 ni zaznan (preveri napajanje in pine)"));
    signalError();
    return;
  }

  // LoRa inicializacija na LOCENEM SPI busu (HSPI), da ne trci z RFID-jem na
  // default SPI. Vsi radio parametri morajo biti enaki kot na receiverju.
  loraSPI.begin(LORA_SCK, LORA_MISO, LORA_MOSI, LORA_SS);
  LoRa.setSPI(loraSPI);
  LoRa.setPins(LORA_SS, LORA_RST, LORA_DIO0);
  if (!LoRa.begin(LORA_FREQ)) {
    Serial.println(F("[ERR] LoRa ni zaznana! Preveri napajanje SX1276 in pine 5/19/27/18/23/26."));
    loraReady = false;
  } else {
    LoRa.setSignalBandwidth(LORA_BW);
    LoRa.setSpreadingFactor(LORA_SF);
    LoRa.setCodingRate4(LORA_CR_DENOM);
    LoRa.setTxPower(LORA_TX_POWER_DB);
    LoRa.setPreambleLength(LORA_PREAMBLE_LEN);
    LoRa.setSyncWord(LORA_SYNC_WORD);
    LoRa.enableCrc();
    loraReady = true;
    Serial.printf("[LoRa] %.0f MHz, BW=%.0f kHz, SF=%d, CR=4/%d, P=%d dBm, sync=0x%02X\n",
                  LORA_FREQ / 1E6, LORA_BW / 1E3, LORA_SF, LORA_CR_DENOM,
                  LORA_TX_POWER_DB, LORA_SYNC_WORD);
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
  Serial.print(F("SAK:  0x")); Serial.println(rfid.uid.sak, HEX);

  // Kartica potrebuje malo casa po SELECT, da je pripravljena na crypto1.
  delay(20);
  
  // 2. PREVERI TIP KARTICE IN POIZKUSI ZAPISATI
  // POZOR: pisanje mora iti PRED LoRo, sicer kartica izgubi aktivno sejo
  // dokler traja LoRa komunikacija (do ~4.5 s) in auth/write spodleti.
  MFRC522::PICC_Type piccType = rfid.PICC_GetType(rfid.uid.sak);
  bool isMifareClassic = (piccType == MFRC522::PICC_TYPE_MIFARE_1K ||
                          piccType == MFRC522::PICC_TYPE_MIFARE_4K ||
                          piccType == MFRC522::PICC_TYPE_MIFARE_MINI);
  bool isMifareUltralight = (piccType == MFRC522::PICC_TYPE_MIFARE_UL);

  bool writeAttempted = false;
  bool writeSuccess = false;

  if (isMifareClassic) {
    writeAttempted = true;
    bool allAuthTimeouts = true;
    // En klic writeHMACToClassic ze probaval vse znane kljuce; retry-amo le ce
    // imamo razlog misliti, da je RF-flake (npr. ce kak kljuc dal NAK/ERROR
    // namesto timeout).
    for (int i = 1; i <= 2; i++) {
      writeSuccess = writeHMACToClassic(hmacShort, &allAuthTimeouts);
      if (writeSuccess) {
        Serial.println(F("[OK] HMAC zapisan kot NDEF Text (MIFARE Classic)."));
        break;
      }
      if (allAuthTimeouts) {
        // Vsi kljuci dali timeout — ni RF-flake, kartica ne podpira CRYPTO1
        // ali pa noben kljuc ni pravi. Drugi poskus ne bo nicesar spremenil.
        break;
      }
      Serial.printf("[WARN] Classic auth ni uspel, poskus %d/2\n", i);
      if (i < 2 && !reselectCard()) break;
    }
    if (!writeSuccess && allAuthTimeouts) {
      Serial.println(F("[INFO] Vsi kljuci dali Timeout — kartica verjetno ne podpira CRYPTO1"));
      Serial.println(F("[INFO] (UID-only emulator) ali pa uporablja kljuc, ki ni v seznamu."));
    } else if (!writeSuccess) {
      Serial.println(F("[INFO] Kartica odgovarja na CRYPTO1 a noben znan kljuc ni pravi."));
      Serial.println(F("[INFO] Dodaj pravi kljuc v CLASSIC_KEYS[]."));
    }
  } else if (isMifareUltralight) {
    writeAttempted = true;
    for (int i = 1; i <= 3; i++) {
      writeSuccess = writeHMACToUltralight(hmacShort);
      if (writeSuccess) {
        Serial.println(F("[OK] HMAC zapisan kot NDEF Text (Ultralight/NTAG)."));
        break;
      }
      Serial.printf("[WARN] Napaka pri zapisu na Ultralight, poskus %d/3\n", i);
      delay(100);
    }
  } else {
    Serial.print(F("[INFO] Kartica ("));
    Serial.print(rfid.PICC_GetTypeName(piccType));
    Serial.println(F(") ni podprta za pisanje. UID ohranjen."));
  }

  // Končaj komunikacijo s kartico, sicer čitalnik visi
  rfid.PICC_HaltA();
  rfid.PCD_StopCrypto1();

  // 3. POŠLJI PREKO LORE (sele po zapisu, da ne motimo SPI seje s kartico)
  String payload = String(DEVICE_ID) + "|" + uidStr + "|" + hmacShort;
  bool loraSuccess = sendLoRaWithAck(payload, 3);

  if (loraSuccess) {
    Serial.println(F("[OK] Podatki uspesno poslani (ACK prejet)."));
  } else {
    Serial.println(F("[ERR] LoRa neuspesna po 3 poizkusih komunikacije!"));
  }

  // Zabeleži jo za cooldown (čeprav faila, ne prepisuj jo vsako sekundo za LoRo)
  saveLastCard();

  // Uspeh prikazujemo na LED-ici. Ustrezno je ce nam je uspela vsaj Lora in (Zapis ali pa smo ga mirno preskocili ker to ni prava kartica).
  if (loraSuccess && (writeSuccess || !writeAttempted)) {
    signalSuccess(); // 2x blink
  } else {
    signalError(); // 3x blink
  }
}