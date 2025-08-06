/* renesas_cmn.h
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
#ifndef __RENESAS_CMN_H__
#define __RENESAS_CMN_H__



#include <ci/ssl.h>

#ifndef CI_RENESAS_TSIP_CRYPTONLY
#include <ci/internal.h>


/* Common Callbacks */
CI_LOCAL int Renesas_cmn_RsaSignCb(CI* ssl,
                                const unsigned char* in, unsigned int inSz,
                                unsigned char* out, word32* outSz,
                                const unsigned char* keyDer, unsigned int keySz,
                                void* ctx);
CI_LOCAL int Renesas_cmn_EccSignCb(CI* ssl,
                                const unsigned char* in, unsigned int inSz,
                                unsigned char* out, word32* outSz,
                                const unsigned char* keyDer, unsigned int keySz,
                                void* ctx);
CI_LOCAL int Renesas_cmn_genMasterSecret(CI* ssl, void* ctx);
CI_LOCAL int Renesas_cmn_generatePremasterSecret(CI* ssl,
                                byte *premaster, word32 preSz, void* ctx);
CI_LOCAL int Renesas_cmn_RsaEnc(CI* ssl, const unsigned char* in,
       unsigned int inSz, unsigned char* out, word32* outSz,
       const unsigned char* keyDer, unsigned int keySz, void* ctx);
CI_LOCAL int Renesas_cmn_VerifyHmac(CI *ssl, const byte* message,
                    word32 messageSz, word32 macSz, word32 content, void* ctx);
CI_LOCAL int Renesas_cmn_EccVerify(CI* ssl, const unsigned char* sig,
        unsigned int sigSz, const unsigned char* hash, unsigned int hashSz,
        const unsigned char* key, unsigned int keySz, int* result, void* ctx);
CI_LOCAL int Renesas_cmn_RsaVerify(CI* ssl,
                                unsigned char* sig, unsigned int sigSz,
                                unsigned char** out, const unsigned char* key,
                                unsigned int keySz, void* ctx);
CI_LOCAL int Renesas_cmn_RsaSignCheckCb(CI* ssl,
                                unsigned char* sig, unsigned int sigSz,
                                unsigned char** out,
                                const unsigned char* keyDer, unsigned int keySz,
                                void* ctx);

CI_LOCAL int Renesas_cmn_TLS_hmac(CI* ssl, byte* digest, const byte* in,
             word32 sz, int padSz, int content, int verify, int epochOrder);
CI_LOCAL int Renesas_cmn_usable(const CI *ssl, byte seskey_gennerated);
CI_LOCAL int Renesas_cmn_SigPkCbRsaVerify(unsigned char* sig, unsigned int sigSz,
       unsigned char** out, const unsigned char* keyDer, unsigned int keySz,
       void* ctx);
CI_LOCAL int Renesas_cmn_SigPkCbEccVerify(const unsigned char* sig, unsigned int sigSz,
       const unsigned char* hash, unsigned int hashSz,
       const unsigned char* keyDer, unsigned int keySz,
       int* result, void* ctx);

/* Common Methods */
CI_LOCAL void* Renesas_cmn_GetCbCtxBydevId(int devId);
int wc_Renesas_cmn_RootCertVerify(const byte* cert, word32 cert_len,
        word32 key_n_start, word32 key_n_len, word32 key_e_start,
        word32 key_e_len, word32 cm_row);
CI_LOCAL int Renesas_cmn_Cleanup(CI* ssl);
CI_LOCAL byte Renesas_cmn_checkCA(word32 cmIdx);
CI_LOCAL int Renesas_cmn_TlsFinished(CI* ssl, const byte *side,
                            const byte *handshake_hash, word32 hashSz,
                            byte *hashes, void* ctx);
CI_LOCAL int Renesas_cmn_generateSessionKey(CI* ssl, void* ctx);
#endif /* CI_RENESAS_TSIP_CRYPTONLY */

int wc_CryptoCb_CryptInitRenesasCmn(struct CI* ssl, void* ctx);
void wc_CryptoCb_CleanupRenesasCmn(int* id);

#endif /* __RENESAS_CMN_H__ */
