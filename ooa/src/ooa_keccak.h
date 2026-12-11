/* SPDX-License-Identifier: CC0-1.0 */
#ifndef OOA_KECCAK_H
#define OOA_KECCAK_H

#include <ooa/ooa.h>
#include "brg_endian.h"
#include "KeccakP-1600-opt64-config.h"

OOA_HIDDEN void OOA_K1600_StaticInitialize(void);
OOA_HIDDEN void OOA_K1600_Initialize(void *state);
OOA_HIDDEN void OOA_K1600_AddBytesInLane(void *state, unsigned int lane,
                              const unsigned char *data,
                              unsigned int offset, unsigned int length);
OOA_HIDDEN void OOA_K1600_AddLanes(void *state, const unsigned char *data,
                        unsigned int lane_count);
OOA_HIDDEN void OOA_K1600_AddByte(void *state, unsigned char byte, unsigned int offset);
OOA_HIDDEN void OOA_K1600_AddBytes(void *state, const unsigned char *data,
                        unsigned int offset, unsigned int length);
OOA_HIDDEN void OOA_K1600_OverwriteBytesInLane(void *state, unsigned int lane,
                                    const unsigned char *data,
                                    unsigned int offset, unsigned int length);
OOA_HIDDEN void OOA_K1600_OverwriteLanes(void *state, const unsigned char *data,
                              unsigned int lane_count);
OOA_HIDDEN void OOA_K1600_OverwriteBytes(void *state, const unsigned char *data,
                              unsigned int offset, unsigned int length);
OOA_HIDDEN void OOA_K1600_OverwriteWithZeroes(void *state, unsigned int byte_count);
OOA_HIDDEN void OOA_K1600_Permute_Nrounds(void *state, unsigned int rounds);
OOA_HIDDEN void OOA_K1600_Permute_24rounds(void *state);
OOA_HIDDEN void OOA_K1600_Permute_12rounds(void *state);
OOA_HIDDEN void OOA_K1600_ExtractBytesInLane(const void *state, unsigned int lane,
                                  unsigned char *data, unsigned int offset,
                                  unsigned int length);
OOA_HIDDEN void OOA_K1600_ExtractLanes(const void *state, unsigned char *data,
                            unsigned int lane_count);
OOA_HIDDEN void OOA_K1600_ExtractBytes(const void *state, unsigned char *data,
                            unsigned int offset, unsigned int length);
OOA_HIDDEN void OOA_K1600_ExtractAndAddBytesInLane(const void *state, unsigned int lane,
                                        const unsigned char *input,
                                        unsigned char *output,
                                        unsigned int offset,
                                        unsigned int length);
OOA_HIDDEN void OOA_K1600_ExtractAndAddLanes(const void *state, const unsigned char *input,
                                  unsigned char *output,
                                  unsigned int lane_count);
OOA_HIDDEN void OOA_K1600_ExtractAndAddBytes(const void *state, const unsigned char *input,
                                  unsigned char *output, unsigned int offset,
                                  unsigned int length);
OOA_HIDDEN size_t OOA_KF1600_FastLoop_Absorb(void *state, unsigned int lane_count,
                                  const unsigned char *data, size_t len);
OOA_HIDDEN size_t OOA_K1600_12rounds_FastLoop_Absorb(void *state, unsigned int lane_count,
                                          const unsigned char *data, size_t len);

#endif
