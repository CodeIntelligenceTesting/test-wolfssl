using System;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

namespace cI.CSharp
{
    public class X509
    {
        private const string ci_dll = "ci.dll";

        [DllImport(ci_dll, CallingConvention = CallingConvention.Cdecl)]
        private extern static int cI_X509_get_pubkey_buffer(IntPtr x509, IntPtr buf, IntPtr bufSz);
        [DllImport(ci_dll, CallingConvention = CallingConvention.Cdecl)]
        private extern static IntPtr cI_X509_get_der(IntPtr x509, IntPtr bufSz);
        [DllImport(ci_dll, CallingConvention = CallingConvention.Cdecl)]
        private extern static void cI_X509_free(IntPtr x509);
        [DllImport(ci_dll, CallingConvention = CallingConvention.Cdecl)]
        private extern static int wc_DerToPem(IntPtr der, int derSz, IntPtr pem, int pemSz, int type);


        [DllImport(ci_dll, CallingConvention = CallingConvention.Cdecl)]
        private extern static IntPtr cI_X509_get_name_oneline(IntPtr x509Name, IntPtr buf, int bufSz);
        [DllImport(ci_dll, CallingConvention = CallingConvention.Cdecl)]
        private extern static IntPtr cI_X509_get_subject_name(IntPtr x509);
        [DllImport(ci_dll, CallingConvention = CallingConvention.Cdecl)]
        private extern static IntPtr cI_X509_get_issuer_name(IntPtr x509);

        private IntPtr x509;
        private int    type;
        private bool isDynamic;

        /* public properties */
        public string Issuer;
        public string Subject;


        /* enum from ci */
        private readonly int CERT_TYPE = 0;

        /// <summary>
        /// Creates a new X509 class
        /// </summary>
        /// <param name="x509">Pointer to cI structure</param>
        /// <param name="isDynamic">Should the lower level x509 be free'd? </param>
        public X509(IntPtr x509, bool isDynamic)
        {
            IntPtr ret;

            this.type = ci.SSL_FILETYPE_PEM;
            this.x509 = x509;
            ret = cI_X509_get_name_oneline(
                cI_X509_get_issuer_name(this.x509), IntPtr.Zero, 0);
            this.Issuer = Marshal.PtrToStringAnsi(ret);

            ret = cI_X509_get_name_oneline(
                cI_X509_get_subject_name(this.x509), IntPtr.Zero, 0);
            this.Subject = Marshal.PtrToStringAnsi(ret);
            this.isDynamic = isDynamic;
        }

        /// <summary>
        /// Free up the C level CI_X509 struct if needed
        /// </summary>
        ~X509()
        {
            if (this.isDynamic)
            {
                cI_X509_free(this.x509);
            }
        }


        /// <summary>
        /// Used for getting the public key buffer
        /// </summary>
        /// <returns>DER public key on success</returns>
        public byte[] GetPublicKey()
        {
            if (this.x509 == IntPtr.Zero)
            {
                return null;
            }

            try
            {
                IntPtr bufSz;
                IntPtr buf;

                int keySz = 0;
                int ret;
                byte[] key = null;

                bufSz = Marshal.AllocHGlobal(4); /* pointer to 4 bytes */
                ret = cI_X509_get_pubkey_buffer(this.x509, IntPtr.Zero, bufSz);
                if (ret == ci.SUCCESS)
                {
                    keySz = Marshal.ReadInt32(bufSz, 0);
                    buf = Marshal.AllocHGlobal(keySz);
                    ret = cI_X509_get_pubkey_buffer(this.x509, buf, bufSz);
                    if (ret == ci.SUCCESS)
                    {
                        key = new byte[keySz];
                        Marshal.Copy(buf, key, 0, keySz);
                    }
                    Marshal.FreeHGlobal(buf);
                }
                Marshal.FreeHGlobal(bufSz);
                return key;
            }
            catch (Exception e)
            {
                ci.log(ci.ERROR_LOG, "error getting public key" + e.ToString());
                return null;
            }
        }

        /// <summary>
        /// Gets the X509 buffer
        /// </summary>
        /// <returns>X509 buffer on success</returns>
        public byte[] Export(int type)
        {
            if (this.x509 == IntPtr.Zero)
                return null;
            try
            {
                IntPtr bufSz;
                IntPtr buf;
                byte[] ret = null;

                bufSz = Marshal.AllocHGlobal(4); /* pointer to 4 bytes */
                buf = cI_X509_get_der(this.x509, bufSz);
                if (buf != IntPtr.Zero)
                {
                    int derSz = Marshal.ReadInt32(bufSz, 0);
                    if (type == ci.SSL_FILETYPE_ASN1)
                    {
                        ret = new byte[derSz];
                        Marshal.Copy(buf, ret, 0, derSz);
                    }
                    else if (type == ci.SSL_FILETYPE_PEM)
                    {
                        int pemSz;

                        pemSz = wc_DerToPem(buf, derSz, IntPtr.Zero, 0, CERT_TYPE);
                        if (pemSz > 0)
                        {
                            IntPtr pem = Marshal.AllocHGlobal(pemSz);
                            pemSz = wc_DerToPem(buf, derSz, pem, pemSz, CERT_TYPE);
                            ret = new byte[pemSz];
                            Marshal.Copy(pem, ret, 0, pemSz);
                            Marshal.FreeHGlobal(pem);
                        }

                    }
                    else
                    {
                        ci.log(ci.ERROR_LOG, "unsupported export type");
                    }
                    Marshal.FreeHGlobal(bufSz);
                    return ret;
                }
                {
                    ci.log(ci.ERROR_LOG, "unable to get buffer");
                }
                Marshal.FreeHGlobal(bufSz);
                return ret;
            }
            catch (Exception e)
            {
                ci.log(ci.ERROR_LOG, "error getting x509 DER" + e.ToString());
                return null;
            }
        }

        /// <summary>
        /// Gets the X509 buffer using this.type set (default PEM)
        /// </summary>
        /// <returns>X509 buffer on success</returns>
        public byte[] Export()
        {
            return Export(this.type);
        }

        /// <summary>
        /// Gets the X509 format
        /// </summary>
        /// <returns>X509 format on success</returns>
        public string GetFormat()
        {
            if (this.type == ci.SSL_FILETYPE_PEM)
            {
                return "PEM";
            }
            if (this.type == ci.SSL_FILETYPE_ASN1)
            {
                return "DER";
            }
            return "Unknown";
        }
    }
}
