// ServerApp.cpp
// TLS 1.3 HTTP/1.1 server for Windows using WSAPoll
// - Streaming bookkeeping
// - Robust header parsing (case-insensitive)
// - Heartbeat ACKs not interleaved with active streaming
// - Better SSL error logging
//

#define _WINSOCK_DEPRECATED_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <memory>
#include <chrono>
#include <algorithm>
#include <map>
#include <sstream>
#include <cctype>
#include <unordered_map>
#include <unordered_set>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "libssl.lib")
#pragma comment(lib, "libcrypto.lib")

//#define SSL_CERT_FILE "H:/ref/MFC_Apps/cert.pem"
//#define SSL_KEY_FILE "H:/ref/MFC_Apps/key.pem"

struct Client {
    SOCKET sock = INVALID_SOCKET;
    SSL* ssl = nullptr;
    std::string inbuf;            // received but not yet processed bytes
    std::string outbuf;           // bytes pending to write (headers + leftover body)
    // streaming download state:
    std::unique_ptr<std::ifstream> send_file; // if non-null => streaming file body
    uint64_t send_file_remaining = 0;

    // POST streaming
    std::unique_ptr<std::ofstream> recv_file;
    uint64_t recv_remaining = 0;
    uint64_t recv_file_size = 0;

    // POST handling:
    int expect_body_length = 0;   // >0 when expecting POST body bytes
    // heartbeat:
    std::chrono::steady_clock::time_point last_hb;
    bool alive = true;
    bool pending_hb_ack = false;  // if heartbeat ack deferred due to streaming
};

// --- helpers -----------------------------------------------------------------

static void die(const char* msg) {
    std::cerr << msg << " (WSA=" << WSAGetLastError() << ")\n";
    std::exit(EXIT_FAILURE);
}

static void print_ssl_err(const char* ctx, int ret, SSL* ssl) {
    int err = SSL_get_error(ssl, ret);
    std::cerr << "[SSL] " << ctx << " ret=" << ret << " err=" << err << "\n";
    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        ERR_print_errors_fp(stderr);
    }
}

static void set_nonblocking(SOCKET s) {
    u_long nb = 1;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) die("ioctlsocket(FIONBIO) failed");
}

static std::string to_lower(const std::string& s) {
    std::string out; out.reserve(s.size());
    for (unsigned char c : s) out.push_back((char)std::tolower(c));
    return out;
}

// Parse header block (headers contains trailing "\r\n\r\n").
// Returns map of lower-case header name -> trimmed value.
static std::map<std::string, std::string> parse_headers(const std::string& headers_block) {
    std::map<std::string, std::string> headers;
    size_t pos = 0;
    // skip request/status line
    size_t line_end = headers_block.find("\r\n", pos);
    if (line_end == std::string::npos) return headers;
    pos = line_end + 2;
    while (pos < headers_block.size()) {
        size_t eol = headers_block.find("\r\n", pos);
        if (eol == std::string::npos) break;
        if (eol == pos) break; // empty line -> end
        std::string line = headers_block.substr(pos, eol - pos);
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string name = to_lower(line.substr(0, colon));
            std::string val = line.substr(colon + 1);
            // trim
            size_t a = val.find_first_not_of(" \t");
            size_t b = val.find_last_not_of(" \t");
            if (a == std::string::npos) val = "";
            else val = val.substr(a, b - a + 1);
            headers[name] = val;
        }
        pos = eol + 2;
    }
    return headers;
}

static std::string http_header_response(uint64_t content_length, const std::string& content_type = "application/octet-stream") {
    std::string hdr = "HTTP/1.1 200 OK\r\n";
    hdr += "Content-Length: " + std::to_string(content_length) + "\r\n";
    hdr += "Content-Type: " + content_type + "\r\n";
    hdr += "Connection: keep-alive\r\n";
    hdr += "\r\n";
    return hdr;
}
static std::string http_simple_response(const std::string& status, const std::string& body) {
    std::string hdr = "HTTP/1.1 " + status + "\r\n";
    hdr += "Content-Length: " + std::to_string(body.size()) + "\r\n";
    hdr += "Content-Type: text/plain\r\n";
    hdr += "Connection: keep-alive\r\n";
    hdr += "\r\n";
    hdr += body;
    return hdr;
}

// sanitize upload file name (avoid directory traversal)
static std::string sanitize_filename(std::string name) {
    // remove any directory parts
    for (auto& ch : name) {
        if (ch == '\\') ch = '/';
    }
    size_t p = name.find_last_of('/');
    if (p != std::string::npos) name = name.substr(p + 1);

    // optionally, remove suspicious characters
    for (auto& ch : name) {
        if (ch == '\0' || ch == '\r' || ch == '\n') ch = '_';
    }
    if (name.empty()) name = "upload.bin";
    return name;
}

std::unordered_map<std::string, std::string> load_config(const std::string& filename) {
    std::unordered_map<std::string, std::string> cfg;
    std::ifstream f(filename);
    if (!f) {
        std::cerr << "Cannot open config file: " << filename << "\n";
        exit(1);
    }
    std::string line;
    while (std::getline(f, line)) {
        if (line.empty() || line[0] == '#') continue;
        size_t eq = line.find('=');
        if (eq != std::string::npos) {
            std::string key = line.substr(0, eq);
            std::string val = line.substr(eq + 1);
            cfg[key] = val;
        }
    }
    return cfg;
}

std::unordered_set<std::string> parse_api_keys(const std::string& val) {
    std::unordered_set<std::string> set;
    if (val.size() >= 2 && val.front() == '[' && val.back() == ']') {
        std::string inner = val.substr(1, val.size() - 2);
        std::stringstream ss(inner);
        std::string item;
        while (std::getline(ss, item, ',')) {
            // trim spaces
            while (!item.empty() && isspace((unsigned char)item.front())) item.erase(item.begin());
            while (!item.empty() && isspace((unsigned char)item.back())) item.pop_back();
            if (!item.empty()) set.insert(item);
        }
    }
    return set;
}


// ---------------------------------------------------------------------------

int main() {

    // --- Load config ---
    auto cfg = load_config("server_config.txt");
    std::unordered_set<std::string> API_KEYS;
    if (cfg.count("API_KEYS")) {
        API_KEYS = parse_api_keys(cfg["API_KEYS"]);
    }
    int HEARTBEAT_INTERVAL = cfg.count("HEARTBEAT_INTERVAL")
        ? std::stoi(cfg["HEARTBEAT_INTERVAL"])
        : 120;

    std::cout << "[Server] Loaded " << API_KEYS.size()
        << " API keys, heartbeat interval=" << HEARTBEAT_INTERVAL << "s\n";

    int SERVER_PORT = cfg.count("SERVER_PORT") ? std::stoi(cfg["SERVER_PORT"]) : 4433;//port number to listen on
    std::string SERVE_FOLDER = cfg.count("SERVE_FOLDER") ? cfg["SERVE_FOLDER"] : ".";//folder where GET files are served from
    std::string DOWNLOAD_FOLDER = cfg.count("DOWNLOAD_FOLDER") ? cfg["DOWNLOAD_FOLDER"] : ".";//folder where uploaded files are saved (for POST /upload/...)

    std::string SSL_CERT_FILE = cfg.count("SSL_CERT_FILE") ? cfg["SSL_CERT_FILE"] : "cert.pem";//cert pem file
    std::string SSL_KEY_FILE = cfg.count("SSL_KEY_FILE") ? cfg["SSL_KEY_FILE"] : "key.pem";//key pem file



    // --- Winsock + OpenSSL init
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) die("WSAStartup failed");

    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    const SSL_METHOD* method = TLS_server_method();
    SSL_CTX* ctx = SSL_CTX_new(method);
    if (!ctx) { ERR_print_errors_fp(stderr); return 1; }

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
        ERR_print_errors_fp(stderr);
        return 1;
    }

    if (SSL_CTX_use_certificate_file(ctx, SSL_CERT_FILE.c_str(), SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr); return 1;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, SSL_KEY_FILE.c_str(), SSL_FILETYPE_PEM) != 1) {
        ERR_print_errors_fp(stderr); return 1;
    }

    // helpful modes for partial writes
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    // --- Create listening socket
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) die("socket() failed");

    BOOL yes = TRUE;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));

    sockaddr_in sa{};
    sa.sin_family = AF_INET;
    //sa.sin_port = htons(4433);
    sa.sin_port = htons(SERVER_PORT);
    sa.sin_addr.s_addr = htonl(INADDR_ANY);

    if (bind(ls, (sockaddr*)&sa, sizeof(sa)) != 0) die("bind() failed");
    if (listen(ls, SOMAXCONN) != 0) die("listen() failed");

    // Make listener non-blocking so accept() won't block when used after WSAPoll indicates readability
    set_nonblocking(ls);

    std::cout << "TLS HTTP/1.1 server listening on 0.0.0.0:" << SERVER_PORT << "\n";

    std::vector<Client> clients;
    const size_t STREAM_CHUNK = 8 * 1024;
    std::vector<char> tmp(STREAM_CHUNK);

    // main event loop
    while (true) {
        // Build poll list: listener + each client socket
        std::vector<WSAPOLLFD> pfds;
        pfds.reserve(1 + clients.size());
        // listener: watch for incoming connections
        pfds.push_back({ ls, POLLRDNORM, 0 });

        for (auto& c : clients) {
            short events = 0;
            // always watch for readable bytes from client
            events |= POLLRDNORM;
            // if we have pending bytes to send (headers / buffered data) or streaming file remaining => watch writable
            if (!c.outbuf.empty() || c.send_file_remaining > 0) events |= POLLWRNORM;
            pfds.push_back({ c.sock, events, 0 });
        }

        int rc = WSAPoll(pfds.data(), (ULONG)pfds.size(), 250); // 250 ms timeout
        if (rc < 0) die("WSAPoll failed");

        // Accept new connections if any
        if (pfds.size() > 0 && (pfds[0].revents & POLLRDNORM)) {
            while (true) { // accept loop (consume all queued accepts)
                sockaddr_in ca{}; int calen = sizeof(ca);
                SOCKET cs = accept(ls, (sockaddr*)&ca, &calen);
                if (cs == INVALID_SOCKET) {
                    int e = WSAGetLastError();
                    if (e == WSAEWOULDBLOCK || e == WSAEINTR) break;
                    std::cerr << "accept() error: " << e << "\n";
                    break;
                }

                // perform blocking TLS handshake for simplicity:
                // temporarily set accepted socket to blocking
                u_long nonblock = 0;
                ioctlsocket(cs, FIONBIO, &nonblock);

                SSL* ssl = SSL_new(ctx);
                SSL_set_fd(ssl, (int)cs);
                int ret = SSL_accept(ssl);
                if (ret <= 0) {
                    print_ssl_err("SSL_accept", ret, ssl);
                    SSL_free(ssl);
                    closesocket(cs);
                    // restore listener non-blocking
                    set_nonblocking(ls);
                    continue;
                }

                // handshake success -> switch client socket to non-blocking
                set_nonblocking(cs);

                Client cl;
                cl.sock = cs;
                cl.ssl = ssl;
                cl.last_hb = std::chrono::steady_clock::now();
                cl.alive = true;
                cl.expect_body_length = 0;
                cl.send_file_remaining = 0;
                cl.pending_hb_ack = false;
                clients.push_back(std::move(cl));

                short events = 0;
                events |= POLLRDNORM;
                // if we have pending bytes to send (headers / buffered data) or streaming file remaining => watch writable
                //if (!c.outbuf.empty() || c.send_file_remaining > 0) events |= POLLWRNORM;
                pfds.push_back({ cs, events, 0 });

                std::cout << "Accepted new client. total clients=" << clients.size() << "\n";

                // continue accepting in case there are more pending
            }
        }

        // Now process clients events (pfds[1..])
        for (size_t idx = 0; idx < clients.size(); ++idx) {
            Client& c = clients[idx];
            if (!c.alive) continue; // skip dead until removal

            WSAPOLLFD& p = pfds[1 + idx];

            // ---------------- READABLE ----------------
            if (p.revents & POLLRDNORM) {
                int r = SSL_read(c.ssl, tmp.data(), (int)tmp.size());
                if (r > 0) {
                    c.inbuf.append(tmp.data(), r);
                    c.last_hb = std::chrono::steady_clock::now(); // got something — update last seen

                    // handle heartbeat lines (maybe multiple)
                    size_t pos;
                    while ((pos = c.inbuf.find("HEARTBEAT\n")) != std::string::npos) {
                        // consume heartbeat line
                        //c.inbuf.erase(0, pos + strlen("HEARTBEAT\n"));
                        c.inbuf.erase(pos, strlen("HEARTBEAT\n"));
                        // if streaming is active, defer ack; otherwise, send immediately
                        if (c.send_file_remaining == 0) {
                            c.outbuf += "HEARTBEAT_ACK\n";
                        }
                        else {
                            c.pending_hb_ack = true;
                        }
                        c.last_hb = std::chrono::steady_clock::now();
                    }

                    // Process HTTP requests as long as a full header is present
                    bool continue_loop = true;
                    while (continue_loop) {
                        continue_loop = false;
                        size_t hdr_end = c.inbuf.find("\r\n\r\n");
                        if (hdr_end == std::string::npos) {
                            

                            if (c.recv_remaining > 0) {
                                size_t chunk = (size_t)std::min<uint64_t>(c.recv_remaining, c.inbuf.size());
                                if (c.recv_file) {
                                    //c.recv_file->write(tmp.data() + off, (std::streamsize)chunk);
                                    c.recv_file->write(c.inbuf.data(), (std::streamsize)chunk);

                                }
                                c.recv_remaining -= chunk;
                                c.inbuf.erase(0, chunk);

                                //report the progress
                                //c.outbuf += http_simple_response("206 Partial Content", std::format("{0}/{1}\n", c.recv_file_size - c.recv_remaining, c.recv_file_size));

                                if (c.recv_remaining == 0) {
                                    if (c.recv_file) { c.recv_file->close(); c.recv_file.reset(); }
                                    c.outbuf += http_simple_response("200 OK", "Upload complete\n");
                                    std::cout << "[server] Finished POST upload\n";
                                }
                            }

                            break;
                        }

                        // We have a header block; parse it
                        std::string header_block = c.inbuf.substr(0, hdr_end + 4);

                        // remove header block from inbuf (leave any following bytes which are body start)
                        c.inbuf.erase(0, hdr_end + 4);

                        // parse request line & headers
                        size_t line_end = header_block.find("\r\n");
                        if (line_end == std::string::npos) {
                            // malformed; skip
                            c.outbuf += http_simple_response("400 Bad Request", "Malformed request");
                            continue;
                        }
                        std::string request_line = header_block.substr(0, line_end);
                        // method and path
                        std::string method, path;
                        {
                            size_t sp1 = request_line.find(' ');
                            if (sp1 != std::string::npos) {
                                size_t sp2 = request_line.find(' ', sp1 + 1);
                                method = request_line.substr(0, sp1);
                                path = (sp2 != std::string::npos) ? request_line.substr(sp1 + 1, sp2 - (sp1 + 1)) : request_line.substr(sp1 + 1);
                            }
                            else {
                                c.outbuf += http_simple_response("400 Bad Request", "Malformed request line");
                                continue;
                            }
                        }

                        // parse headers map
                        auto hdrs = parse_headers(header_block);

                        auto it_api = hdrs.find("x-api-key");
                        //if (it_api == hdrs.end() || it_api->second != API_KEY) {
                        if (it_api == hdrs.end() || !API_KEYS.count(it_api->second)) {
                            c.outbuf += http_simple_response("403 Forbidden", "Invalid API key\n");
                            continue; // skip this request
                        }

                        int content_length = 0;
                        auto it = hdrs.find("content-length");
                        if (it != hdrs.end()) {
                            try { content_length = std::stoi(it->second); }
                            catch (...) { content_length = 0; }
                        }

                        if (method == "GET") {
                            std::string filename;
                            /*
                            if (path == "/1.jpg") filename = "1.jpg";
                            else if (path == "/2.jpg") filename = "2.jpg";
                            */

                            filename = SERVE_FOLDER + path;

                            if (filename.empty()) {
                                c.outbuf += http_simple_response("404 Not Found", "Unknown path");
                            }
                            else {
                                // open file and stream: add header now and prepare streaming
                                auto f = std::make_unique<std::ifstream>(filename, std::ios::binary);
                                if (!f->is_open()) {
                                    c.outbuf += http_simple_response("404 Not Found", "File not found");
                                }
                                else {
                                    f->seekg(0, std::ios::end);
                                    uint64_t file_size = (uint64_t)f->tellg();
                                    f->seekg(0, std::ios::beg);
                                    c.outbuf += http_header_response(file_size, "application/octet-stream");
                                    // attach file and set remaining count
                                    c.send_file = std::move(f);
                                    c.send_file_remaining = file_size;
                                    // If we had a deferred heartbeat ack earlier, we must keep pending_hb_ack true
                                }
                            }
                            continue_loop = true; // there may be pipelined requests after this header
                        }
                        else if (method == "POST") {

                            // Determine upload filename from /upload/<name>
                            //std::string save = "uploads/";
                            std::string save = DOWNLOAD_FOLDER + "/";
                            if (path.rfind("/upload/", 0) == 0 && path.size() > 8) {
                                save += sanitize_filename(path.substr(8));
                            }
                            else {
                                // fallback
                                save += "upload_" + std::to_string(
                                    std::chrono::steady_clock::now().time_since_epoch().count()) + ".bin";
                            }
                            auto f = std::make_unique<std::ofstream>(save, std::ios::binary);
                            //auto f = std::make_unique<std::ofstream>(save, std::ios::app);
                            if (!*f) {
                                c.outbuf += http_simple_response("500 Internal Server Error", "Cannot open upload file\n");
                                continue;
                            }
                            c.recv_file = std::move(f);
                            c.recv_remaining = content_length;
                            c.recv_file_size = content_length;

                            // Important: after headers, there may already be body bytes in c.inbuf
                            if (!c.inbuf.empty() && c.recv_remaining > 0) {
                                size_t chunk = (size_t)std::min<uint64_t>(c.recv_remaining, c.inbuf.size());
                                c.recv_file->write(c.inbuf.data(), (std::streamsize)chunk);
                                c.recv_remaining -= chunk;
                                c.inbuf.erase(0, chunk);

                                //report the progress
                                //c.outbuf += http_simple_response("206 Partial Content", std::format("{0}/{1}\n", c.recv_file_size - c.recv_remaining, c.recv_file_size));

                                if (c.recv_remaining == 0) {
                                    c.recv_file->close(); c.recv_file.reset();
                                    c.outbuf += http_simple_response("200 OK", "Upload complete\n");
                                    std::cout << "[server] Finished POST upload (immediate)\n";
                                }
                            }

                            std::cout << "[server] Start POST upload " << save
                                << " (" << content_length << " bytes)\n";

                            /*
                            // If the body is not fully available yet, remember and wait
                            if ((int)c.inbuf.size() >= content_length) {
                                std::string body = c.inbuf.substr(0, content_length);
                                c.inbuf.erase(0, content_length);
                                std::string fname = "upload_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".dat";
                                std::ofstream out(fname, std::ios::binary);
                                out.write(body.data(), (std::streamsize)body.size());
                                out.close();
                                std::cout << "Saved POST upload to " << fname << " (" << body.size() << " bytes)\n";
                                c.outbuf += http_simple_response("200 OK", "Uploaded");
                                continue_loop = true;
                            }
                            else {
                                // not enough body yet => set expectation and exit loop
                                c.expect_body_length = content_length;
                                // next reads will satisfy this expectation (we already removed headers)
                            }
                            */
                        }
                        else {
                            c.outbuf += http_simple_response("405 Method Not Allowed", "Only GET/POST supported");
                            continue_loop = true;
                        }
                    } // end header processing loop
                }
                else if (r == 0) {
                    // client closed cleanly
                    std::cout << "Client closed connection\n";
                    c.alive = false;
                }
                else {
                    int serr = SSL_get_error(c.ssl, r);
                    if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
                        // non-fatal, nothing to do
                    }
                    else {
                        std::cerr << "SSL_read fatal err=" << serr << " closing client\n";
                        c.alive = false;
                    }
                }
            } // end readable

            // ---------------- WRITEABLE ----------------
            if ((p.revents & POLLWRNORM) && (!c.outbuf.empty() || (c.send_file && c.send_file_remaining > 0))) {
                // First, flush outbuf if any
                if (!c.outbuf.empty()) {
                    int w = SSL_write(c.ssl, c.outbuf.data(), (int)c.outbuf.size());
                    if (w > 0) {
                        c.outbuf.erase(0, w);
                    }
                    else {
                        int serr = SSL_get_error(c.ssl, w);
                        if (serr == SSL_ERROR_WANT_WRITE || serr == SSL_ERROR_WANT_READ) {
                            // can't write now; try later
                        }
                        else {
                            std::cerr << "SSL_write fatal (outbuf) err=" << serr << " closing client\n";
                            c.alive = false;
                        }
                        // If couldn't flush outbuf, skip streaming this iteration
                        continue;
                    }
                }

                // If we have no outbuf pending and a file to stream, stream a chunk
                if (c.send_file && c.send_file_remaining > 0 && c.alive && c.outbuf.empty()) {
                    // Read a chunk from the file (consume it from disk)
                    size_t to_read = (size_t)std::min<uint64_t>(STREAM_CHUNK, c.send_file_remaining);
                    c.send_file->read(tmp.data(), (std::streamsize)to_read);
                    std::streamsize actually_read = c.send_file->gcount();
                    if (actually_read <= 0) {
                        // unexpected EOF or read error — clear streaming state
                        c.send_file.reset();
                        c.send_file_remaining = 0;
                    }
                    else {
                        // We consumed 'actually_read' bytes from file
                        c.send_file_remaining -= (uint64_t)actually_read;

                        // Attempt to write the chunk
                        int w = SSL_write(c.ssl, tmp.data(), (int)actually_read);
                        if (w > 0) {
                            if ((int)w < actually_read) {
                                // partial write: append the unsent tail to outbuf
                                c.outbuf.append(tmp.data() + w, (size_t)(actually_read - w));
                            }
                            // if finished sending entire file, close stream
                            if (c.send_file_remaining == 0) {
                                c.send_file.reset();
                                // If we deferred heartbeat ack earlier, send it now (safe: not interleaving)
                                if (c.pending_hb_ack) {
                                    c.outbuf += "HEARTBEAT_ACK\n";
                                    c.pending_hb_ack = false;
                                }
                            }
                        }
                        else {
                            int serr = SSL_get_error(c.ssl, w);
                            if (serr == SSL_ERROR_WANT_WRITE || serr == SSL_ERROR_WANT_READ) {
                                // couldn't write now: append full chunk to outbuf (we already consumed it)
                                c.outbuf.append(tmp.data(), (size_t)actually_read);
                            }
                            else {
                                std::cerr << "SSL_write fatal (stream) err=" << serr << " closing client\n";
                                c.alive = false;
                            }
                        }
                    }
                }
            } // end writable

            // heartbeat timeout (e.g., 120s) -> drop client
            if (std::chrono::steady_clock::now() - c.last_hb > std::chrono::seconds(/*120*/HEARTBEAT_INTERVAL)) {
                std::cerr << "Client heartbeat timeout -> dropping client\n";
                c.alive = false;
            }
        } // end iterate clients

        // cleanup dead clients
        clients.erase(std::remove_if(clients.begin(), clients.end(), [](Client& c) {
            if (!c.alive) {
                if (c.ssl) {
                    SSL_shutdown(c.ssl);
                    SSL_free(c.ssl);
                    c.ssl = nullptr;
                }
                if (c.sock != INVALID_SOCKET) {
                    closesocket(c.sock);
                    c.sock = INVALID_SOCKET;
                }
                return true;
            }
            return false;
            }), clients.end());
    } // main loop

    // cleanup (unreachable in sample)
    closesocket(ls);
    SSL_CTX_free(ctx);
    WSACleanup();
    return 0;
}
