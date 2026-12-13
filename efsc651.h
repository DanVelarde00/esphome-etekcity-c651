// efsc651.h: Etekcity EFS-C651-family scale protocol (encrypted "A5" transport over GATT FFF0).
//
// Ported to C++ from the etekcity_esf551_ble Python library:
//   efsa591s/protocol.py (framing, DH, key derivation, AES) and efsc651/ (result + impedance).
//   Original work Copyright (c) 2024 Ron Ben Yosef, MIT License.
//   https://github.com/ronnnnnnnnnnnnn/etekcity_esf551_ble
//
// Flow per connection:
//   1. Subscribe to FFF1 notifications (ESPHome does this).
//   2. start_session() -> KEY_EXCHANGE frame (0x4201), write it to FFF2.
//   3. Scale answers 0x4201 with its DH public value h. on_notify() derives the
//      AES-128 key (SHA256("<shared>," + reversed MAC)[:16]), picks a random IV and
//      queues KEY_VERIFY (0x4202) for FFF2.
//   4. Scale streams AES-CBC frames: 0x4421 live weight, 0x4422 final result.
//      on_notify() decrypts the result and reports weight + impedance.
//
// No ESPHome dependencies, so it compiles and is unit-tested on a PC too.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "mbedtls/sha256.h"
#include "mbedtls/version.h"

#ifdef ESP_PLATFORM
// ESP-IDF swaps mbedtls AES for its hardware driver, and ESPHome's own code is
// not built with that mapping, so call the hardware driver directly.
#include "aes/esp_aes.h"
#include "esp_random.h"
#else
#include "mbedtls/aes.h"
#endif

namespace efs {

using Bytes = std::vector<uint8_t>;

constexpr uint8_t A5_MAGIC = 0xA5;
constexpr uint8_t FLAG_APP_WRITE = 0x23;
constexpr uint16_t OP_KEY_EXCHANGE = 0x4201;
constexpr uint16_t OP_KEY_VERIFY = 0x4202;
constexpr uint16_t OP_LIVE = 0x4421;
constexpr uint16_t OP_RESULT = 0x4422;  // EFS-C651 final result
constexpr uint8_t CH_PLAIN = 0x00;
constexpr uint8_t CH_AES = 0x01;

// ---- helpers ----------------------------------------------------------------

inline int floor_div(int a, int b) {
  int q = a / b;
  if ((a % b != 0) && ((a < 0) != (b < 0))) q--;
  return q;
}

inline std::string hex(const uint8_t *d, size_t n) {
  std::string s;
  char tmp[4];
  for (size_t i = 0; i < n; i++) {
    snprintf(tmp, sizeof(tmp), "%02x", d[i]);
    s += tmp;
  }
  return s;
}
inline std::string hex(const Bytes &b) { return hex(b.data(), b.size()); }

#ifdef ESP_PLATFORM
inline uint32_t random_u32() { return esp_random(); }
#else
// Host builds (tests) override this through set_test_random().
inline uint32_t (*&random_hook())() {
  static uint32_t (*fn)() = nullptr;
  return fn;
}
inline uint32_t random_u32() {
  if (random_hook()) return random_hook()();
  static uint32_t s = 0x9E3779B9u;
  s ^= s << 13;
  s ^= s >> 17;
  s ^= s << 5;
  return s;
}
#endif

// ---- framing ----------------------------------------------------------------
// [0]=A5 [1]=flags [2]=seq [3:5]=len(LE, total-6) [5]=checksum
// [6]=01 [7:9]=opcode(LE) [9]=00 [10]=channel [11:]=payload
// Checksum makes the sum of all bytes == 0xFF (mod 256).

inline Bytes build_frame(uint8_t seq, uint16_t opcode, const Bytes &payload, uint8_t channel) {
  Bytes body = {0x01, (uint8_t) (opcode & 0xFF), (uint8_t) (opcode >> 8), 0x00, channel};
  body.insert(body.end(), payload.begin(), payload.end());
  Bytes f = {A5_MAGIC, FLAG_APP_WRITE, seq, (uint8_t) (body.size() & 0xFF), (uint8_t) (body.size() >> 8), 0x00};
  f.insert(f.end(), body.begin(), body.end());
  uint32_t sum = 0;
  for (uint8_t b : f) sum += b;
  f[5] = (uint8_t) ((0xFF - (sum & 0xFF)) & 0xFF);
  return f;
}

struct Frame {
  uint16_t opcode = 0;
  uint8_t channel = 0;
  Bytes payload;
};

inline bool parse_frame(const Bytes &d, Frame &out) {
  if (d.size() < 11 || d[0] != A5_MAGIC) return false;
  size_t len = (size_t) d[3] | ((size_t) d[4] << 8);
  if (d.size() != len + 6) return false;
  out.opcode = (uint16_t) (d[7] | (d[8] << 8));
  out.channel = d[10];
  out.payload.assign(d.begin() + 11, d.end());
  return true;
}

// Rebuilds whole frames from BLE notification fragments.
class Reassembler {
 public:
  void reset() {
    buf_.clear();
    expected_ = 0;
  }
  void feed(const uint8_t *data, size_t n, std::vector<Bytes> &out) {
    for (size_t i = 0; i < n; i++) {
      uint8_t b = data[i];
      if (buf_.empty()) {
        if (b != A5_MAGIC) continue;
        buf_.push_back(b);
        continue;
      }
      buf_.push_back(b);
      if (buf_.size() == 5) expected_ = ((size_t) buf_[3] | ((size_t) buf_[4] << 8)) + 6;
      if (expected_ && buf_.size() == expected_) {
        out.push_back(buf_);
        buf_.clear();
        expected_ = 0;
      }
    }
  }

 private:
  Bytes buf_;
  size_t expected_ = 0;
};

// ---- AES-128-CBC + PKCS7 ------------------------------------------------------

inline Bytes aes_cbc(const uint8_t key[16], const uint8_t iv_in[16], const Bytes &in, bool encrypt) {
  if (in.empty() || in.size() % 16 != 0) return {};
  Bytes out(in.size());
  uint8_t iv[16];
  memcpy(iv, iv_in, 16);  // CBC updates the IV in place
#ifdef ESP_PLATFORM
  esp_aes_context ctx;
  esp_aes_init(&ctx);
  esp_aes_setkey(&ctx, key, 128);
  esp_aes_crypt_cbc(&ctx, encrypt ? ESP_AES_ENCRYPT : ESP_AES_DECRYPT, in.size(), iv, in.data(), out.data());
  esp_aes_free(&ctx);
#else
  mbedtls_aes_context ctx;
  mbedtls_aes_init(&ctx);
  if (encrypt)
    mbedtls_aes_setkey_enc(&ctx, key, 128);
  else
    mbedtls_aes_setkey_dec(&ctx, key, 128);
  mbedtls_aes_crypt_cbc(&ctx, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, in.size(), iv, in.data(),
                        out.data());
  mbedtls_aes_free(&ctx);
#endif
  return out;
}

inline Bytes pkcs7_pad(const Bytes &d) {
  Bytes o = d;
  uint8_t pad = (uint8_t) (16 - (d.size() % 16));
  o.insert(o.end(), pad, pad);
  return o;
}

inline Bytes pkcs7_unpad(const Bytes &d) {
  if (d.empty()) return d;
  uint8_t pad = d.back();
  if (pad < 1 || pad > 16 || pad > d.size()) return d;
  for (size_t i = d.size() - pad; i < d.size(); i++)
    if (d[i] != pad) return d;
  return Bytes(d.begin(), d.end() - pad);
}

inline Bytes decrypt_payload(const uint8_t key[16], const uint8_t iv[16], const Bytes &payload) {
  Bytes ct(payload.begin(), payload.begin() + (payload.size() / 16) * 16);
  return pkcs7_unpad(aes_cbc(key, iv, ct, false));
}

// ---- Diffie-Hellman (small numbers, as the scale expects) ---------------------

inline bool is_prime(uint32_t n) {
  if (n < 2) return false;
  if (n % 2 == 0) return n == 2;
  for (uint32_t i = 3; i * i <= n; i += 2)
    if (n % i == 0) return false;
  return true;
}

inline uint32_t rand_range(uint32_t lo, uint32_t hi) { return lo + random_u32() % (hi - lo + 1); }

inline uint32_t rand_prime(uint32_t lo, uint32_t hi) {
  while (true) {
    uint32_t n = rand_range(lo, hi);
    if (is_prime(n)) return n;
  }
}

inline uint32_t modpow(uint32_t base, uint32_t exp, uint32_t mod) {
  uint64_t r = 1, x = base % mod;
  while (exp) {
    if (exp & 1) r = r * x % mod;
    x = x * x % mod;
    exp >>= 1;
  }
  return (uint32_t) r;
}

// key = SHA256(ascii(shared) + "," + reversed_mac)[:16]
inline void derive_key(uint32_t shared, const uint8_t rmac[6], uint8_t key[16]) {
  char s[16];
  int n = snprintf(s, sizeof(s), "%u", (unsigned) shared);
  Bytes in(s, s + n);
  in.push_back(',');
  in.insert(in.end(), rmac, rmac + 6);
  uint8_t digest[32];
#if MBEDTLS_VERSION_NUMBER >= 0x03000000
  mbedtls_sha256(in.data(), in.size(), digest, 0);
#else
  mbedtls_sha256_ret(in.data(), in.size(), digest, 0);
#endif
  memcpy(key, digest, 16);
}

// UTC offset encoded like the VeSync app: offset_seconds * 2 / 3600.
inline uint8_t tz_byte(time_t now) {
  struct tm lt, gt;
  localtime_r(&now, &lt);
  gmtime_r(&now, &gt);
  int diff_min = (lt.tm_hour - gt.tm_hour) * 60 + (lt.tm_min - gt.tm_min);
  int dday = lt.tm_yday - gt.tm_yday;
  if (lt.tm_year != gt.tm_year) dday = lt.tm_year > gt.tm_year ? 1 : -1;
  diff_min += dday * 1440;
  return (uint8_t) (floor_div(diff_min * 60 * 2, 3600) & 0xFF);
}

// ---- handshake messages -------------------------------------------------------

inline Bytes build_key_exchange(uint8_t seq, const uint8_t rmac[6], uint32_t ts, uint8_t tz, uint16_t d, uint8_t e,
                                uint16_t f) {
  Bytes p = {(uint8_t) ts, (uint8_t) (ts >> 8), (uint8_t) (ts >> 16), (uint8_t) (ts >> 24), tz, 6};
  p.insert(p.end(), rmac, rmac + 6);
  p.push_back((uint8_t) (d & 0xFF));
  p.push_back((uint8_t) (d >> 8));
  p.push_back(e);
  p.push_back((uint8_t) (f & 0xFF));
  p.push_back((uint8_t) (f >> 8));
  return build_frame(seq, OP_KEY_EXCHANGE, p, CH_PLAIN);
}

inline bool parse_key_exchange_response(const Frame &fr, uint16_t &h) {
  if (fr.opcode != OP_KEY_EXCHANGE) return false;
  const Bytes &r = fr.payload;
  if (r.size() < 2) return false;
  size_t p = r[1];  // MAC length
  if (r.size() < p + 4) return false;
  h = (uint16_t) (r[p + 2] | (r[p + 3] << 8));
  return true;
}

// KEY_VERIFY: AES-CBC(key, zero IV) of [0x0C][rmac][0x10][iv] on the AES channel.
inline Bytes build_key_verify(uint8_t seq, const uint8_t rmac[6], const uint8_t iv[16], const uint8_t key[16]) {
  Bytes inner = {0x0C};
  inner.insert(inner.end(), rmac, rmac + 6);
  inner.push_back(16);
  inner.insert(inner.end(), iv, iv + 16);
  const uint8_t zero_iv[16] = {0};
  return build_frame(seq, OP_KEY_VERIFY, aes_cbc(key, zero_iv, pkcs7_pad(inner), true), CH_AES);
}

// ---- result decoding ------------------------------------------------------------

// C651 impedance is bit-packed; returns -1 when absent or out of 200..1200 ohms.
inline int decode_impedance(const Bytes &pt) {
  if (pt.size() < 29) return -1;
  uint32_t enc = (uint32_t) pt[25] | ((uint32_t) pt[26] << 8) | ((uint32_t) pt[27] << 16) | ((uint32_t) pt[28] << 24);
  if ((enc & 0xFFFFFF) == 0xFFFFFF) return -1;
  int a = (int) ((enc & 0x00F000) >> 12);
  int b = (int) (enc & 0x000F00);
  int c = (int) ((enc & 0xFF0000) >> 16);
  int d = (int) (enc & 0x0000FF);
  int imp = floor_div(b + c - a - 4 * d, 2);
  return (imp >= 200 && imp <= 1200) ? imp : -1;
}

// Final result plaintext: [22:25] weight grams (uint24 LE), [25:29] encoded impedance.
inline bool parse_result(const Bytes &pt, float &kg, int &ohms) {
  if (pt.size() < 33) return false;
  uint32_t grams = (uint32_t) pt[22] | ((uint32_t) pt[23] << 8) | ((uint32_t) pt[24] << 16);
  kg = grams / 1000.0f;
  ohms = decode_impedance(pt);
  return kg > 0;
}

// ---- session ---------------------------------------------------------------------

struct Session {
  uint8_t rmac[6] = {0};
  bool mac_ok = false;
  uint16_t d = 0;
  uint8_t e = 0, g = 0;
  uint16_t f = 0;
  uint8_t key[16] = {0};
  uint8_t iv[16] = {0};
  bool have_key = false;
  uint8_t seq = 0x0A;
  Reassembler reasm;
  // Live-weight tracking, for scales that never send a final result frame.
  float last_kg = -1;
  int same_count = 0;
  float stable_kg = 0;  // last weight held for 3+ frames this weigh-in
  bool result_seen = false;
  uint8_t next_seq() { return seq = (uint8_t) (seq + 1); }
};

inline Session &session() {
  static Session s;
  return s;
}

// "AA:BB:CC:DD:EE:FF" -> reversed bytes FF EE DD CC BB AA
inline bool set_mac(const char *mac) {
  unsigned v[6];
  if (sscanf(mac, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return false;
  for (int i = 0; i < 6; i++) session().rmac[i] = (uint8_t) v[5 - i];
  session().mac_ok = true;
  return true;
}

// New connection: fresh DH parameters, returns the KEY_EXCHANGE frame to write to FFF2.
inline Bytes start_session(uint32_t ts, uint8_t tz) {
  Session &s = session();
  s.reasm.reset();
  s.have_key = false;
  s.last_kg = -1;
  s.same_count = 0;
  s.stable_kg = 0;
  s.result_seen = false;
  s.d = (uint16_t) rand_prime(40000, 46340);
  s.e = (uint8_t) rand_prime(10, 100);
  s.g = (uint8_t) rand_range(5, 20);
  s.f = (uint16_t) modpow(s.e, s.g, s.d);
  return build_key_exchange(s.next_seq(), s.rmac, ts, tz, s.d, s.e, s.f);
}

struct Output {
  std::vector<Bytes> to_send;    // frames to write to FFF2, in order
  std::vector<std::string> log;  // human-readable notes for the ESPHome log
  bool have_result = false;
  float kg = 0;
  int ohms = -1;
  Bytes plaintext;          // decrypted result, for debugging on the server
  float stepped_off_kg = 0;  // >0: you stepped off without a result frame; this was the settled weight
};

// Settled weight not yet reported (call on disconnect: the scale may sleep before a 0 kg frame).
inline float take_pending() {
  Session &s = session();
  float kg = s.result_seen ? 0 : s.stable_kg;
  s.stable_kg = 0;
  return kg;
}

// Feed one FFF1 notification.
inline void on_notify(const uint8_t *data, size_t n, Output &o) {
  Session &s = session();
  std::vector<Bytes> frames;
  s.reasm.feed(data, n, frames);
  char line[96];
  for (const Bytes &raw : frames) {
    Frame fr;
    if (!parse_frame(raw, fr)) {
      o.log.push_back("malformed frame " + hex(raw));
      continue;
    }
    if (fr.opcode == OP_KEY_EXCHANGE) {
      uint16_t h;
      if (s.d == 0 || !parse_key_exchange_response(fr, h)) {
        o.log.push_back("bad key exchange reply " + hex(raw));
        continue;
      }
      uint32_t shared = modpow(h, s.g, s.d);
      derive_key(shared, s.rmac, s.key);
      for (int i = 0; i < 16; i += 4) {
        uint32_t r = random_u32();
        memcpy(s.iv + i, &r, 4);
      }
      s.have_key = true;
      o.to_send.push_back(build_key_verify(s.next_seq(), s.rmac, s.iv, s.key));
      snprintf(line, sizeof(line), "handshake: scale h=%u, session key derived", (unsigned) h);
      o.log.push_back(line);
    } else if (fr.opcode == OP_RESULT) {
      if (!s.have_key) {
        o.log.push_back("result frame before handshake finished; ignored");
        continue;
      }
      Bytes pt = decrypt_payload(s.key, s.iv, fr.payload);
      float kg;
      int ohms;
      if (parse_result(pt, kg, ohms)) {
        o.have_result = true;
        o.kg = kg;
        o.ohms = ohms;
        o.plaintext = pt;
        s.result_seen = true;
        s.stable_kg = 0;
      } else {
        o.log.push_back("result did not parse, plaintext " + hex(pt));
      }
    } else if (fr.opcode == OP_LIVE) {
      if (s.have_key) {
        Bytes pt = decrypt_payload(s.key, s.iv, fr.payload);
        if (pt.size() >= 3) {
          uint32_t g = (uint32_t) pt[0] | ((uint32_t) pt[1] << 8) | ((uint32_t) pt[2] << 16);
          float kg = g / 1000.0f;
          snprintf(line, sizeof(line), "live: %.2f kg (%.1f lb)", kg, kg * 2.20462f);
          o.log.push_back(line);
          s.same_count = (s.last_kg >= 0 && (kg - s.last_kg < 0.05f && s.last_kg - kg < 0.05f)) ? s.same_count + 1 : 1;
          s.last_kg = kg;
          if (kg >= 10.0f && s.same_count >= 3) s.stable_kg = kg;
          if (kg < 1.0f) {  // stepped off: weigh-in over
            if (s.stable_kg > 0 && !s.result_seen) o.stepped_off_kg = s.stable_kg;
            s.stable_kg = 0;
            s.result_seen = false;
          }
        }
      }
    } else {
      snprintf(line, sizeof(line), "opcode 0x%04x (%u byte payload)", fr.opcode, (unsigned) fr.payload.size());
      o.log.push_back(line);
    }
  }
}

}  // namespace efs
