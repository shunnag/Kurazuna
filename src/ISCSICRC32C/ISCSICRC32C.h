#ifndef ISCSI_CRC32C_H
#define ISCSI_CRC32C_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

// The product runs on Apple silicon only (project.yml ARCHS arm64); every arm64
// Mac has the Armv8 CRC32 instructions. No other architecture is built, so none
// is supported here.
#if !defined(__aarch64__) || !defined(__ARM_FEATURE_CRC32)
#error "ISCSICRC32C requires the Armv8 CRC32 instructions (Apple silicon)."
#endif

#include <arm_acle.h>

// Advances a CRC32C (Castagnoli, reflected) register over `length` bytes at
// `bytes`, which need no alignment. `crc` is the register, not the checksum:
// start from 0xFFFFFFFF and complement the register once after the last byte.
// `bytes` may be null when `length` is 0.
static inline uint32_t ISCSICRC32CUpdate(uint32_t crc, const void *bytes,
                                         size_t length) {
  const unsigned char *cursor = (const unsigned char *)bytes;
  // Unaligned head: single bytes up to an 8-byte boundary.
  while (length > 0 && ((uintptr_t)cursor & 7) != 0) {
    crc = __crc32cb(crc, *cursor);
    cursor += 1;
    length -= 1;
  }
  // Little-endian loads: the first byte in memory is the least significant, as
  // the reflected CRC consumes it.
  while (length >= 8) {
    uint64_t word;
    memcpy(&word, cursor, sizeof word);
    crc = __crc32cd(crc, word);
    cursor += 8;
    length -= 8;
  }
  if (length >= 4) {
    uint32_t word;
    memcpy(&word, cursor, sizeof word);
    crc = __crc32cw(crc, word);
    cursor += 4;
    length -= 4;
  }
  while (length > 0) {
    crc = __crc32cb(crc, *cursor);
    cursor += 1;
    length -= 1;
  }
  return crc;
}

#endif
