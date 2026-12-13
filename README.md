# esphome-etekcity-c651

ESPHome firmware that lets an ESP32 read Etekcity's **encrypted** Bluetooth smart scales (EFS-C651 / EFS-C671 family) and send each weigh-in to your own HTTP endpoint. The ESP32 does the scale's key exchange itself, so you don't need a phone, the VeSync app, Home Assistant or a Raspberry Pi.

> **Credit:** the protocol was reverse-engineered by **Ron Ben Yosef** in [etekcity_esf551_ble](https://github.com/ronnnnnnnnnnnnn/etekcity_esf551_ble) (MIT). This repo ports his Python implementation to C++ for the ESP32 and checks the port against his library.

## Status

| | |
|---|---|
| Encrypted handshake (DH key exchange + AES key verify) | ✅ working on real hardware |
| Live weight, decrypted | ✅ working on real hardware |
| Weight logged end to end (scale → ESP32 → HTTP endpoint) | ✅ working on real hardware |
| Fallback: post the settled weight when you step off | ✅ working on real hardware |
| Final result frame (weight + impedance) | ⏳ not seen yet on the EFS-C671-WUST |

**Test hardware:** Etekcity **EFS-C671-WUST** (model on the label), advertising `Etekcity Smart Fitness Scale`, manufacturer data (company 0x06D0) starting with `0x32`, model ID 142, MAC prefix `CF:E9:06`. ESP32-WROOM dev board, ESPHome 2026.6.5 (ESP-IDF 5.5.4).

**Is this your scale?** Etekcity sells several models under the same name. In nRF Connect, if the manufacturer data starts with `32`, it's this encrypted family. If it starts with `01` (ESF-551, address `D0:4D:00:...`), the scale sends plain data: subscribe to `FFF1` and read the weight from bytes 10–12.

## How it works

The scale speaks an "A5" framed protocol on GATT service `FFF0` (notify `FFF1`, write `FFF2`):

1. The ESP32 subscribes to `FFF1`, then writes **KEY_EXCHANGE** (`0x4201`) to `FFF2`: timestamp, timezone, reversed MAC, and a small Diffie-Hellman offer (prime modulus 40000–46340, prime base 10–100, secret exponent 5–20).
2. The scale replies with its public value. Session key = `SHA256("<shared secret>," + reversed MAC)[:16]`.
3. The ESP32 sends **KEY_VERIFY** (`0x4202`): a random IV, AES-128-CBC encrypted with the session key and a zero IV.
4. The scale streams AES-CBC frames: `0x4421` live weight and `0x4422` final result. Weight is a uint24 in grams. Impedance is bit-packed (see `decode_impedance`).

If you don't complete the handshake, the scale sends nothing and drops the connection after about 4 s.

## Setup

1. **Find the scale's MAC address.** On Android, nRF Connect shows it directly. On iPhone, read the manufacturer data: skip the first byte and reverse the next six (`32 01 02 03 04 E9 CF ...` → `CF:E9:04:03:02:01`).
2. Put `scale-bridge-c651.yaml`, `efsc651.h` and a `secrets.yaml` (copy `secrets.yaml.example`) in one folder.
3. Edit `scale_mac`, `ingest_url` and the timezone in the YAML.
4. Run `esphome run scale-bridge-c651.yaml`.
5. Close any phone app that might connect to the scale first. The scale accepts one connection at a time.

The ESP32 needs to be within Bluetooth range of the scale and on 2.4 GHz WiFi.

## What gets POSTed

```json
{"device": "efs-c651", "weight_kg": 100.4, "weight_lb": 221.3,
 "source": "result", "impedance_ohm": 512, "plaintext_hex": "..."}
```

`source` is `"result"` when the scale's final frame arrived, and `"live"` when the fallback posted the settled weight instead (no impedance). Point `ingest_url` at anything that accepts JSON. Requests carry an `Authorization` header from `secrets.yaml`.

## Verification

`tests/` checks the C++ against the Python library, with Python playing the scale:

- key-exchange frames byte-identical (50 random cases)
- session keys identical (54 cases)
- full handshake + decrypt + parse identical, with BLE-fragmented input (20 trials)
- impedance decoder identical (7,000+ cases)
- step-off fallback logic (4 scenarios)

```bash
cd tests
g++ -std=c++17 harness.cpp -lmbedcrypto -o harness   # needs libmbedtls-dev
pip install etekcity_esf551_ble
python interop_test.py && python fallback_test.py
```

On the ESP32, AES runs on the hardware engine (`esp_aes`). ESPHome's own code isn't built with ESP-IDF's mbedtls-to-hardware mapping, so calling `mbedtls_aes_*` there fails to link.

## Help wanted

If you have one of these scales and get a `0x4422` result frame (or a different opcode), please open an issue with the `opcode 0x....` lines from the log.

## License

MIT. See [LICENSE](LICENSE). Includes code ported from etekcity_esf551_ble, Copyright (c) 2024 Ron Ben Yosef.
