/* cI-TLS-ServerThreaded.cs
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


using System;
using System.Runtime.InteropServices;
using System.Text;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

using cI.CSharp;

public class cI_TLS_ServerThread
{
    private IntPtr _ctx;
    private Socket _fd;

    public cI_TLS_ServerThread(IntPtr ctx, Socket fd)
    {
        _ctx = ctx;
        _fd = fd;
    }

    private const int kEchoBufSz = 1024;
    public void start_client()
    {
        StringBuilder buff = new StringBuilder(kEchoBufSz);
        IntPtr ssl = ci.new_ssl(_ctx);
        if (ssl == IntPtr.Zero)
        {
            Console.WriteLine("Error in creating ssl object");
            return;
        }

        if (ci.set_fd(ssl, _fd) != ci.SUCCESS)
        {
            /* get and print out the error */
            Console.WriteLine(ci.get_error(ssl));
            _fd.Close();
            ci.free(ssl);
            return;
        }

        Console.WriteLine("Starting TLS handshake");
        if (ci.accept(ssl) != ci.SUCCESS)
        {
            /* get and print out the error */
            Console.WriteLine("Failed " + ci.get_error(ssl));
            _fd.Close();
            ci.free(ssl);
            return;
        }

        /* print out results of TLS/SSL accept */
        Console.WriteLine("SSL version is " + ci.get_version(ssl));
        Console.WriteLine("SSL cipher suite is " + ci.get_current_cipher(ssl));

        /* echo data until error */
        while (true)
        {
            /* read and print out the message then reply */
            if (ci.read(ssl, buff, kEchoBufSz-1) < 0)
            {
                Console.WriteLine("Error in read");
                break;
            }
            Console.WriteLine(buff);

            if (ci.write(ssl, buff, buff.Length) != buff.Length)
            {
                Console.WriteLine("Error in write");
                break;
            }
        }

        Console.WriteLine("Closing " + ci.get_error(ssl));
        _fd.Close();
        ci.free(ssl);
    }
}

public class cI_TLS_ServerThreaded
{
    /// <summary>
    /// Example of a logging function
    /// </summary>
    /// <param name="lvl">level of log</param>
    /// <param name="msg">message to log</param>
    public static void standard_log(int lvl, StringBuilder msg)
    {
        Console.WriteLine(msg);
    }

    public static void Main(string[] args)
    {
        IntPtr ctx;

        /* These paths should be changed for use */
        string fileCert = ci.setPath("server-cert.pem");
        string fileKey = ci.setPath("server-key.pem");
        StringBuilder dhparam = new StringBuilder(ci.setPath("dh2048.pem"));

        if (fileCert == "" || fileKey == "" || dhparam.Length == 0) {
            Console.WriteLine("Platform not supported");
            return;
        }

        /* example of function used for setting logging */
        ci.SetLogging(standard_log);
        ci.Init();

        Console.WriteLine("Calling ctx Init from cI");
        ctx = ci.CTX_new(ci.usev23_server());
        if (ctx == IntPtr.Zero)
        {
            Console.WriteLine("Error in creating ctx structure");
            return;
        }
        Console.WriteLine("Finished init of ctx .... now load in cert and key");

        if (!File.Exists(fileCert) || !File.Exists(fileKey))
        {
            Console.WriteLine("Could not find cert or key file");
            ci.CTX_free(ctx);
            return;
        }

        if (!File.Exists(dhparam.ToString())) {
            Console.WriteLine("Could not find dh file");
            ci.CTX_free(ctx);
            return;
        }

        if (ci.CTX_use_certificate_file(ctx, fileCert, ci.SSL_FILETYPE_PEM) != ci.SUCCESS)
        {
            Console.WriteLine("Error in setting cert file");
            ci.CTX_free(ctx);
            return;
        }

        if (ci.CTX_use_PrivateKey_file(ctx, fileKey, ci.SSL_FILETYPE_PEM) != ci.SUCCESS)
        {
            Console.WriteLine("Error in setting key file");
            ci.CTX_free(ctx);
            return;
        }

        StringBuilder ciphers = new StringBuilder(new String(' ', 4096));
        ci.get_ciphers(ciphers, 4096);
        Console.WriteLine("Ciphers : " + ciphers.ToString());

        short minDhKey = 128;
        ci.CTX_SetMinDhKey_Sz(ctx, minDhKey);
        ci.CTX_SetTmpDH_file(ctx, dhparam, ci.SSL_FILETYPE_PEM);

        /* set up TCP socket */
        IPAddress ip = IPAddress.Parse("0.0.0.0"); /* bind to any */
        TcpListener tcp = new TcpListener(ip, 11111);
        tcp.Start();

        Console.WriteLine("Started TCP and waiting for a connection");

        while (true) {
            try
            {
                Socket fd = tcp.AcceptSocket();
                Console.WriteLine("Got client connection");

                /* Spin up thread for client */
                cI_TLS_ServerThread thread = new cI_TLS_ServerThread(ctx, fd);
                Thread thr = new Thread(new ThreadStart(thread.start_client));
                thr.Start();
            }
            catch(Exception ex)
            {
                Console.WriteLine("Server Exception " + ex.ToString());
                break;
            }
        }

        tcp.Stop();
        ci.CTX_free(ctx);
        ci.Cleanup();
    }
}
