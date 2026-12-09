# Icom IC-7610 flash recovery — brick forensics, dual-slot analysis, verified reflash procedure

Field notes from repairing an **Icom IC-7610** that would not boot after a third-party
"Chinese v7" firmware update: black screen, no lamps, every key dead.

The root cause turned out to be a **corrupted slot header on the second SPI flash (IC6211)** —
not the power supply, and not the main CPU flash. Rewriting that one part brought the radio back.

**Search terms:** IC-7610, IC7610, Icom, bricked, unbrick, firmware update failure, SPI flash,
EN25QH64A, EN25Q64, A/B slot, LZSS, Renesas RZ/A1, flash dump forensics, no power no display.

> Status of the unit described here: boots normally again after the IC6211 rewrite.
> Long-term stability and final version alignment are still open items — see *Open questions*.

---

## 1. Symptom

| Observation | Value |
|---|---|
| Display | black, no backlight |
| Front panel LEDs | none |
| Keys | no response of any kind |
| Only voltage measured | 3.3 V on IC4201 pin 8 (EEPROM VCC) |
| Prior event | third-party Chinese firmware (v7) flashed, twice |

"Nothing at all happens" is the least informative failure mode on this radio: supply, CPU,
boot flash and front-panel link all present the same way. Byte-level comparison of the two
flash parts is what separated them.

## 2. The three storage parts

| Ref | Part | Layer | Role |
|---|---|---|---|
| IC4171 | EN25QH64A, 8 MiB | top | main CPU (RZ/A1) SPI flash, A/B firmware slots |
| IC6211 | EN25QH64A, 8 MiB | top | second flash, DSP side |
| IC4201 | GT24C128B, 128 Kbit | bottom | I²C EEPROM — serial number and calibration |

The two flash parts share type, capacity and package. **Writing the wrong one raises no error**,
it just destroys the one good copy you had left. Confirm by silkscreen designator before every write.

## 3. What actually failed

Comparison of a bricked-unit dump against a dump from a working unit of the same model:

| Check | Bricked unit | Working unit | Reading |
|---|---|---|---|
| IC6211 slot A header `0x10000` | `0x4DD91DE1` / `0x49E652B9` | `ulen` 1,908,084 | header invalid → slot A unusable |
| IC6211 slot B header `0x400000` | `ulen` 1,908,076 | `ulen` 1,908,076 | **byte-identical** → only one chip needed rewriting |
| IC6211 commit marker `0x7F0000` | all `0xFF` | `SX3864 V1.00-000` | write never finalised |
| IC6211 slot A occupied area | 6.23 MB non-FF | 4.09 MB non-FF | region filled, not erased |
| IC4171 boot area `0x0`–`0xFFFF` | identical to working unit | — | bootloader intact |
| IC4171 A/B delta | 0.000% | 52.95% | both slots held the same build → no rollback |

Every `autokey` candidate (256 keys) was tried against the four plausible stream starts and none
produced a valid header, which rules out "same image, different key". The slot B copy surviving
intact is what made a single-chip repair possible instead of a full-parts swap.

## 4. Why the third-party firmware is the trigger

The Chinese container is byte-for-byte the same size as the official one (14,020,668 B) — a repack,
not a rebuild:

| Container offset | Bytes | What changed |
|---|---|---|
| `0x000000` | 1 | header version string `3.91-000` → `3.92-000` |
| `0x010000`–`0x0F0000` | ≈99.6%/block | main image compressed stream rewritten |
| `0x400034` | 16 | first digest recomputed |
| `0x4EFF60`–`0x4F49BB` | 23,131 | one contiguous patch in the second component (purpose unverified) |
| `0x80003F` | 18 | second digest recomputed |

Both digests were recomputed, so the **official updater accepts the package without complaint**.
Inside the decoded main image the difference is only 9,950 B (0.473%, 18 clusters), all inside the
menu/status string table, addressed as Shift-JIS double bytes over the original Japanese glyph ROM —
truncation is visible (`EXIT` → "出", `15. REC` → "15. 存") because slot widths are hard-coded.

The operational lesson is not "don't translate the UI". It is: **flashing a repacked UI-only image
twice fills both A/B slots and consumes your only fallback.** On this radio that left no bootable
path at all.

## 5. Documents

| Document | English | 中文 |
|---|---|---|
| Firmware forensics: container diff, slot analysis, failure hypotheses, recovery plan | [firmware-forensics.html](docs/en/firmware-forensics.html) | [中文](docs/zh/firmware-forensics.html) |
| Dual-flash write worksheet: sources, pre-flight, procedure, acceptance criteria, rollback | [flash-write-worksheet.html](docs/en/flash-write-worksheet.html) | [中文](docs/zh/flash-write-worksheet.html) |
| No-power layered measurement sheet: 16 test points, decision branches | [power-fault-measurement.html](docs/en/power-fault-measurement.html) | [中文](docs/zh/power-fault-measurement.html) |

All three are self-contained A4 HTML files — open in a browser, print to PDF if you need paper.

## 6. Tool: `ic7610_slotcheck.py`

Standard library only, Python 3.8+.

```bash
python tools/ic7610_slotcheck.py dump.bin                  # inspect one 8 MiB dump
python tools/ic7610_slotcheck.py bricked.bin --ref good.bin # slot-by-slot comparison
```

It auto-detects the two header layouts, decodes both slots with the LZSS variant used on Icom RZ/A1
parts (4096-byte ring, cursor `0xFEE`), and prints: decoded length, consumed bytes, version strings,
per-slot SHA-256, A/B delta, trailing `0xFF` count and the `0x7EFFF0` / `0x7F0000` markers.
Exit code is 0 only when every slot is structurally valid.

Expected values for a healthy pair (from the unit used here):

| Chip | Slot | Decoded length | Version | SHA-256 (first 16) |
|---|---|---|---|---|
| IC4171 | A | 2,102,636 | `SX3864 V4.91-000` = v1.45 | `70299db9c2f42326` |
| IC4171 | B | 2,102,636 | `SX3864 V4.51-000` | `2e6a79a794c24b49` |
| IC6211 | A | 1,908,084 | per marker region | `e987262f3a39b049` |
| IC6211 | B | 1,908,076 | per marker region | `0f90745a046e31d8` |

## 7. What is not in this repository

No firmware images, no flash dumps, no service manual, no chip photos of the board.

Two reasons. First, Icom firmware and firmware derivatives are copyrighted material; a 8 MiB dump of
a radio is a copy of that content. Second, the original dump is the **rollback artifact** — it is only
useful while it stays unique to the bench it came from. Hashes are published above so anyone can
verify a read they make themselves.

## 8. Open questions

Marked honestly, because a repair that boots is not the same as a repair that is proven:

- Whether the main flash (IC4171) was also rewritten on this unit, and whether both chips now hold
  a matched version pair.
- Long-term stability: repeated cold starts, thermal cycles, and behaviour after an official
  firmware update.
- Whether `0x4EFF60`–`0x4F49BB` in the third-party container is UI resource data or something the
  boot path touches.
- Whether the replaced UI strings act as runtime identifiers (settings keys, state enums) rather
  than display text only — this needs disassembly of the reference sites.

## 9. Disclaimer

Unofficial, unaffiliated with Icom. Written up by one person with a meter, a clip programmer and
two dumps. Removing or writing a flash part can destroy pads and the part itself; a radio is not
worth more than your bench practice. Verify every designator, measure the programmer's VCC, and keep
an untouched backup before you write anything.

## 10. License

- Documents (`docs/`, `README*.md`): CC BY-NC-SA 4.0 — see [LICENSE](LICENSE).
- Code (`tools/`): MIT — see [LICENSE-CODE](LICENSE-CODE).
