# ServerApp


ServerApp is a file transfer server (API), programmed in C++, working on Windows.


## Features

* Support TLS 1.3 (handshake, connection, authentication via key and cert pem files)
* Send files to (POST HTTPs request) to ClientApp (FileTransfer-Desktop)
* Receive files (GET HTTPs request) from ClientApp (FileTransfer-Desktop)
* Support multi clients
* Flexible configurations
 

### Settings Up Dev Environment


Necessary software to compile the solution, with the specific versions:

* [Visual Studio 2022](https://visualstudio.microsoft.com/vs/) - The IDE, make sure to install the MSVC2022 v143 Compiler.
* Install OpenSSL (Win64OpenSSL-3_5_2.msi). You can get it at https://slproweb.com/products/Win32OpenSSL.html or https://drive.google.com/file/d/1Uq38X7YNLjjupk6FhGx7X1VRoy-5byFt/view?usp=sharing
* Configure ServerApp project to integrate OpenSSL successfully (please see this video for how to do it: https://www.youtube.com/watch?v=spvEwgomjeM)
* Add C/C++ preprocessor to ServerApp project to build the code successfully (OPENSSL;WINDOWS;_WINSOCK_DEPRECATED_NO_WARNINGS) 

To generate key and cert pem files, you can use this command:
openssl req -newkey rsa:2048 -new -nodes -x509 -days 3650 -keyout key.pem -out cert.pem

Now you should hopefully be able run the solution on your system in both debug and release modes!


#### How to use them


1. Firstly, need to setup configuration:

* The file named server_config.txt (in the same folder of its executable file)
* Fields: API_KEYS - list of API keys for authentication, HEARTBEAT_INTERVAL - the heartbeat interval in seconds, SERVER_PORT, SSL_CERT_FILE - cert.pem file path, SSL_KEY_FILE - key.pem file path, DOWNLOAD_FOLDER - folder where uploaded files are saved (for POST /upload/...), SERVE_FOLDER - folder where GET files are served from

2. Lastly, just run the executable file