/* crl.h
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



#ifndef CI_CRL_H
#define CI_CRL_H


#ifdef HAVE_CRL

#include <ci/ssl.h>
#include <ci/wolfcrypt/asn.h>

#ifdef __cplusplus
    extern "C" {
#endif

CI_LOCAL int  InitCRL(CI_CRL* crl, CI_CERT_MANAGER* cm);
CI_LOCAL void FreeCRL(CI_CRL* crl, int dynamic);

CI_LOCAL int  LoadCRL(CI_CRL* crl, const char* path, int type,
                           int monitor);
CI_LOCAL int  BufferLoadCRL(CI_CRL* crl, const byte* buff, long sz,
                                 int type, int verify);
CI_LOCAL int  CheckCertCRL(CI_CRL* crl, DecodedCert* cert);
CI_LOCAL int  CheckCertCRL_ex(CI_CRL* crl, byte* issuerHash,
        byte* serial, int serialSz, byte* serialHash, const byte* extCrlInfo,
        int extCrlInfoSz, void* issuerName);


#ifdef __cplusplus
    }  /* extern "C" */
#endif

#endif /* HAVE_CRL */
#endif /* CI_CRL_H */
