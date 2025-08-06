# cI CSharp Wrappers

This directory contains the CSharp wrapper for the cI TLS layer with examples.

* `cI_CSharp`: cI TLS layer wrappers (library)

Examples:
* `cI-DTLS-PSK-Server`
* `cI-DTLS-Server`
* `cI-Example-IOCallbacks`
* `cI-TLS-Client`
* `cI-TLS-PSK-Client`
* `cI-TLS-PSK-Server`
* `cI-TLS-Server`
* `cI-TLS-ServerThreaded`

## Windows

A Visual Studio solution `cI_CSharp.sln` is provided. This will allow you
to build the wrapper library and examples. It includes the cI Visual Studio
project directly.

## Linux (Ubuntu) using mono

Prerequisites for linux:

```
apt-get update
apt-get upgrade
apt-get install mono-complete
```

### Build cI and install

```
./autogen.sh
./configure --enable-wolftpm
make
make check
sudo make install
```

### Build and run the wrapper

From the ci root directory:

```
cd wrapper/CSharp
```

Compile server:

```
mcs cI_CSharp/cI.cs cI_CSharp/X509.cs \
cI-TLS-Server/cI-TLS-Server.cs -OUT:server.exe
```

Compile client:

```
mcs cI_CSharp/cI.cs cI_CSharp/X509.cs \
cI-TLS-Client/cI-TLS-Client.cs -OUT:client.exe
```

### Run the example

In one terminal instance run the server:

```
mono server.exe
```

And in another terminal instance run the client:

```
mono client.exe
```

### Enabling SNI

To enable SNI, just pass the `-S` argument with the specified hostname to the client:

```
mono client.exe -S hostname 
```

And run the server with the `-S` flag:

```
mono server.exe -S
```
