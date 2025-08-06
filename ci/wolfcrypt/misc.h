/* misc.h
 *
 * Copyright (C) 2006-2024 cI Inc.
 *
 * This file is part of cI.
 *
 * cI is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * cI is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */
/*

DESCRIPTION
This module implements the arithmetic-shift right, left, byte swapping, XOR,
masking and clearing memory logic.

*/
#ifndef WOLF_CRYPT_MISC_H
#define WOLF_CRYPT_MISC_H


#include <ci/wolfcrypt/types.h>


#ifdef __cplusplus
    extern "C" {
#endif


#ifdef NO_INLINE

#define WC_MISC_STATIC

CI_LOCAL
word32 rotlFixed(word32 x, word32 y);
CI_LOCAL
word32 rotrFixed(word32 x, word32 y);

#ifdef WC_RC2
CI_LOCAL
word16 rotlFixed16(word16 x, word16 y);
CI_LOCAL
word16 rotrFixed16(word16 x, word16 y);
#endif

CI_LOCAL
word32 ByteReverseWord32(word32 value);
CI_LOCAL
void   ByteReverseWords(word32* out, const word32* in, word32 byteCount);

CI_LOCAL
void XorWordsOut(ci_word** r, const ci_word** a,
        const ci_word** b, word32 n);
CI_LOCAL
void xorbufout(void* out, const void* buf, const void* mask, word32 count);
CI_LOCAL
void XorWords(ci_word** r, const ci_word** a, word32 n);
CI_LOCAL
void xorbuf(void* buf, const void* mask, word32 count);

CI_LOCAL
void ForceZero(void* mem, word32 len);

CI_LOCAL
int ConstantCompare(const byte* a, const byte* b, int length);

#ifdef WORD64_AVAILABLE
CI_LOCAL
word64 rotlFixed64(word64 x, word64 y);
CI_LOCAL
word64 rotrFixed64(word64 x, word64 y);

CI_LOCAL
word64 ByteReverseWord64(word64 value);
CI_LOCAL
void   ByteReverseWords64(word64* out, const word64* in, word32 byteCount);
#endif /* WORD64_AVAILABLE */

#ifndef CI_HAVE_MIN
    #if defined(HAVE_FIPS) && !defined(min) /* so ifdef check passes */
        #define min min
    #endif
    CI_LOCAL word32 min(word32 a, word32 b);
#endif

#ifndef CI_HAVE_MAX
    #if defined(HAVE_FIPS) && !defined(max) /* so ifdef check passes */
        #define max max
    #endif
    CI_LOCAL word32 max(word32 a, word32 b);
#endif /* CI_HAVE_MAX */


void c32to24(word32 in, word24 out);
void c16toa(word16 wc_u16, byte* c);
void c32toa(word32 wc_u32, byte* c);
void c24to32(const word24 wc_u24, word32* wc_u32);
void ato16(const byte* c, word16* wc_u16);
void ato24(const byte* c, word32* wc_u24);
void ato32(const byte* c, word32* wc_u32);
void ato32le(const byte* c, word32* wc_u32);
word32 btoi(byte b);

CI_LOCAL signed char HexCharToByte(char ch);
CI_LOCAL char ByteToHex(byte in);
CI_LOCAL int  ByteToHexStr(byte in, char* out);
CI_LOCAL int CharIsWhiteSpace(char ch);

CI_LOCAL byte ctMaskGT(int a, int b);
CI_LOCAL byte ctMaskGTE(int a, int b);
CI_LOCAL int  ctMaskIntGTE(int a, int b);
CI_LOCAL byte ctMaskLT(int a, int b);
CI_LOCAL byte ctMaskLTE(int a, int b);
CI_LOCAL byte ctMaskEq(int a, int b);
CI_LOCAL word16 ctMask16GT(int a, int b);
CI_LOCAL word16 ctMask16GTE(int a, int b);
CI_LOCAL word16 ctMask16LT(int a, int b);
CI_LOCAL word16 ctMask16LTE(int a, int b);
CI_LOCAL word16 ctMask16Eq(int a, int b);
CI_LOCAL byte ctMaskNotEq(int a, int b);
CI_LOCAL byte ctMaskSel(byte m, byte a, byte b);
CI_LOCAL int  ctMaskSelInt(byte m, int a, int b);
CI_LOCAL word32 ctMaskSelWord32(byte m, word32 a, word32 b);
CI_LOCAL byte ctSetLTE(int a, int b);
CI_LOCAL void ctMaskCopy(byte mask, byte* dst, byte* src, word16 size);
CI_LOCAL word32 MakeWordFromHash(const byte* hashID);
CI_LOCAL word32 HashObject(const byte* o, word32 len, int* error);
CI_LOCAL char* CopyString(const char* src, int srcLen, void* heap,
        int type);

CI_LOCAL void w64Increment(w64wrapper *n);
CI_LOCAL void w64Decrement(w64wrapper *n);
CI_LOCAL byte w64Equal(w64wrapper a, w64wrapper b);
CI_LOCAL word32 w64GetLow32(w64wrapper n);
CI_LOCAL word32 w64GetHigh32(w64wrapper n);
CI_LOCAL void w64SetLow32(w64wrapper *n, word32 low);
CI_LOCAL w64wrapper w64Add32(w64wrapper a, word32 b, byte *wrap);
CI_LOCAL w64wrapper w64Sub32(w64wrapper a, word32 b, byte *wrap);
CI_LOCAL byte w64GT(w64wrapper a, w64wrapper b);
CI_LOCAL byte w64IsZero(w64wrapper a);
CI_LOCAL void c64toa(const w64wrapper *a, byte *out);
CI_LOCAL void ato64(const byte *in, w64wrapper *w64);
CI_LOCAL w64wrapper w64From32(word32 hi, word32 lo);
CI_LOCAL byte w64GTE(w64wrapper a, w64wrapper b);
CI_LOCAL byte w64LT(w64wrapper a, w64wrapper b);
CI_LOCAL w64wrapper w64Sub(w64wrapper a, w64wrapper b);
CI_LOCAL void w64Zero(w64wrapper *a);
CI_LOCAL w64wrapper w64ShiftRight(w64wrapper a, int shift);
CI_LOCAL w64wrapper w64ShiftLeft(w64wrapper a, int shift);

#else /* !NO_INLINE */

#define WC_MISC_STATIC static

/* Declarations for user defined functions */
#ifdef CI_NO_FORCE_ZERO
void ForceZero(void* mem, word32 len);
#endif
#ifdef CI_NO_CONST_CMP
int ConstantCompare(const byte* a, const byte* b, int length);
#endif
#ifdef CI_NO_INT_ENCODE
void c32to24(word32 in, word24 out);
void c16toa(word16 wc_u16, byte* c);
void c32toa(word32 wc_u32, byte* c);
#endif
#ifdef CI_NO_INT_DECODE
void c24to32(const word24 wc_u24, word32* wc_u32);
void ato24(const byte* c, word32* wc_u24);
void ato16(const byte* c, word16* wc_u16);
void ato32(const byte* c, word32* wc_u32);
void ato32le(const byte* c, word32* wc_u32);
word32 btoi(byte b);
#endif
#endif /* NO_INLINE */


#ifdef __cplusplus
    }   /* extern "C" */
#endif


#endif /* WOLF_CRYPT_MISC_H */

