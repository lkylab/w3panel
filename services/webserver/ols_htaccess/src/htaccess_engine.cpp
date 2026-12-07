#include "htaccess_engine.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <crypt.h>
#include <cstring>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <netinet/in.h>
#include <sstream>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

namespace w3p {

namespace {

constexpr size_t MAX_HTACCESS_BYTES = 512 * 1024;
constexpr size_t MAX_HTPASSWD_BYTES = 512 * 1024;
constexpr size_t MAX_REGEX_LEN = 512;
constexpr size_t MAX_DIRECTIVES = 1024;

std::string to_lower(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string to_upper(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }
    return s;
}

std::string trim(const std::string& s) {
    size_t start = 0;
    while (start < s.size() && std::isspace(static_cast<unsigned char>(s[start]))) {
        ++start;
    }
    size_t end = s.size();
    while (end > start && std::isspace(static_cast<unsigned char>(s[end - 1]))) {
        --end;
    }
    return s.substr(start, end - start);
}

bool starts_with(const std::string& s, const std::string& prefix) {
    return s.size() >= prefix.size() && s.compare(0, prefix.size(), prefix) == 0;
}

bool iequals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool ends_with_icase(const std::string& s, const std::string& suffix) {
    if (s.size() < suffix.size()) return false;
    return iequals(s.substr(s.size() - suffix.size()), suffix);
}

bool const_time_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

std::vector<std::string> tokenize_line(const std::string& line) {
    std::vector<std::string> tokens;
    std::string cur;
    bool in_quote = false;
    char quote_char = 0;
    bool have_token = false;

    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (in_quote) {
            if (c == '\\' && i + 1 < line.size()) {
                char next = line[i + 1];
                if (next == quote_char || next == '\\') {
                    cur.push_back(next);
                    ++i;
                    continue;
                }
            }
            if (c == quote_char) {
                in_quote = false;
            } else {
                cur.push_back(c);
            }
            continue;
        }

        if (c == '#') {
            break;
        }
        if (std::isspace(static_cast<unsigned char>(c))) {
            if (have_token) {
                tokens.push_back(std::move(cur));
                cur.clear();
                have_token = false;
            }
            continue;
        }
        if (c == '"' || c == '\'') {
            in_quote = true;
            quote_char = c;
            have_token = true;
            continue;
        }
        if (c == '\\' && i + 1 < line.size() && std::isspace(static_cast<unsigned char>(line[i + 1]))) {
            cur.push_back(line[++i]);
            have_token = true;
            continue;
        }
        cur.push_back(c);
        have_token = true;
    }
    if (have_token) {
        tokens.push_back(std::move(cur));
    }
    return tokens;
}

bool read_bounded_file(const std::string& path, size_t max_bytes, std::string& out) {
    int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW);
    if (fd < 0) {
        // Fallback if symlink within same confined directory
        fd = ::open(path.c_str(), O_RDONLY);
        if (fd < 0) return false;
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return false;
    }
    if (static_cast<size_t>(st.st_size) > max_bytes) {
        ::close(fd);
        return false;
    }
    out.clear();
    out.reserve(static_cast<size_t>(st.st_size));
    char buf[8192];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        if (out.size() + static_cast<size_t>(n) > max_bytes) {
            ::close(fd);
            return false;
        }
        out.append(buf, static_cast<size_t>(n));
    }
    ::close(fd);
    return n >= 0;
}

std::string normalize_path_lexical(const std::string& p) {
    if (p.empty()) return "";
    bool abs = (p[0] == '/');
    std::vector<std::string> parts;
    std::stringstream ss(p);
    std::string seg;
    while (std::getline(ss, seg, '/')) {
        if (seg.empty() || seg == ".") continue;
        if (seg == "..") {
            if (!parts.empty() && parts.back() != "..") {
                parts.pop_back();
            } else if (!abs) {
                parts.push_back("..");
            }
        } else {
            parts.push_back(seg);
        }
    }
    std::string res = abs ? "/" : "";
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) res.push_back('/');
        res += parts[i];
    }
    if (res.empty() && abs) return "/";
    return res;
}

bool is_path_within(const std::string& child, const std::string& root) {
    if (root.empty() || child.empty()) return false;
    std::string r = root;
    while (r.size() > 1 && r.back() == '/') r.pop_back();
    if (child == r) return true;
    if (r == "/") return child[0] == '/';
    return child.size() > r.size() && child.compare(0, r.size(), r) == 0 && child[r.size()] == '/';
}

std::string base_name(const std::string& p) {
    size_t pos = p.find_last_of('/');
    if (pos == std::string::npos) return p;
    return p.substr(pos + 1);
}

std::string dir_name(const std::string& p) {
    size_t pos = p.find_last_of('/');
    if (pos == std::string::npos) return "";
    if (pos == 0) return "/";
    return p.substr(0, pos);
}

bool is_known_apache_module(const std::string& raw_mod) {
    std::string m = to_lower(raw_mod);
    if (starts_with(m, "mod_")) {
        // normalize
    }
    static const char* kKnown[] = {
        "mod_headers", "headers_module", "mod_headers.c",
        "mod_rewrite", "rewrite_module", "mod_rewrite.c",
        "mod_expires", "expires_module", "mod_expires.c",
        "mod_authz_core", "authz_core_module", "mod_authz_core.c",
        "mod_authz_user", "authz_user_module", "mod_authz_user.c",
        "mod_authz_host", "authz_host_module", "mod_authz_host.c",
        "mod_access_compat", "access_compat_module", "mod_access_compat.c",
        "mod_auth_basic", "auth_basic_module", "mod_auth_basic.c",
        "mod_authn_file", "authn_file_module", "mod_authn_file.c",
        "mod_authn_core", "authn_core_module", "mod_authn_core.c",
        "mod_alias", "alias_module", "mod_alias.c",
        "mod_setenvif", "setenvif_module", "mod_setenvif.c",
        "mod_env", "env_module", "mod_env.c",
        "mod_mime", "mime_module", "mod_mime.c",
        "mod_dir", "dir_module", "mod_dir.c",
        "mod_deflate", "deflate_module", "mod_deflate.c",
        "litespeed", "mod_litespeed", "w3p_htaccess",
    };
    for (const char* item : kKnown) {
        if (m == item) return true;
    }
    return false;
}

int parse_redirect_status(const std::string& tok) {
    std::string low = to_lower(tok);
    if (low == "permanent" || low == "301") return 301;
    if (low == "temp" || low == "302") return 302;
    if (low == "seeother" || low == "303") return 303;
    if (low == "307") return 307;
    if (low == "308") return 308;
    if (low == "gone" || low == "410") return 410;
    return -1;
}

bool match_file_context(const std::string& filename,
                        const std::string& pattern,
                        bool is_regex,
                        const std::shared_ptr<CompiledRegex>& re) {
    if (pattern.empty() && !re) return true;
    if (is_regex) {
        return re && re->match(filename);
    }
    return ::fnmatch(pattern.c_str(), filename.c_str(), 0) == 0;
}

bool match_method_limit(const std::string& req_method,
                        bool has_limit,
                        bool limit_except,
                        const std::vector<std::string>& methods) {
    if (!has_limit) return true;
    std::string m = to_upper(req_method.empty() ? "GET" : req_method);
    bool listed = false;
    for (const auto& item : methods) {
        if (to_upper(item) == m) {
            listed = true;
            break;
        }
    }
    return limit_except ? !listed : listed;
}

// ---------------------------------------------------------------------------
// Minimal RFC 1321 MD5 & RFC 3174 SHA-1 + Base64 for .htpasswd verification
// ---------------------------------------------------------------------------

struct Md5Ctx {
    uint32_t state[4];
    uint32_t count[2];
    uint8_t buffer[64];
};

inline uint32_t md5_rotl(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

void md5_transform(uint32_t state[4], const uint8_t block[64]) {
    static const uint32_t k[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391
    };
    static const int s[64] = {
        7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
    };
    uint32_t m[16];
    for (int i = 0; i < 16; ++i) {
        m[i] = static_cast<uint32_t>(block[i * 4]) |
               (static_cast<uint32_t>(block[i * 4 + 1]) << 8) |
               (static_cast<uint32_t>(block[i * 4 + 2]) << 16) |
               (static_cast<uint32_t>(block[i * 4 + 3]) << 24);
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    for (int i = 0; i < 64; ++i) {
        uint32_t f, g;
        if (i < 16) { f = (b & c) | ((~b) & d); g = i; }
        else if (i < 32) { f = (d & b) | ((~d) & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
        else { f = c ^ (b | (~d)); g = (7 * i) % 16; }
        uint32_t tmp = d;
        d = c;
        c = b;
        b = b + md5_rotl(a + f + k[i] + m[g], s[i]);
        a = tmp;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
}

void md5_init(Md5Ctx& ctx) {
    ctx.count[0] = ctx.count[1] = 0;
    ctx.state[0] = 0x67452301;
    ctx.state[1] = 0xefcdab89;
    ctx.state[2] = 0x98badcfe;
    ctx.state[3] = 0x10325476;
}

void md5_update(Md5Ctx& ctx, const uint8_t* input, size_t len) {
    size_t idx = (ctx.count[0] >> 3) & 0x3F;
    if ((ctx.count[0] += static_cast<uint32_t>(len << 3)) < static_cast<uint32_t>(len << 3)) {
        ctx.count[1]++;
    }
    ctx.count[1] += static_cast<uint32_t>(len >> 29);
    size_t part = 64 - idx;
    size_t i = 0;
    if (len >= part) {
        std::memcpy(&ctx.buffer[idx], input, part);
        md5_transform(ctx.state, ctx.buffer);
        for (i = part; i + 63 < len; i += 64) {
            md5_transform(ctx.state, &input[i]);
        }
        idx = 0;
    }
    std::memcpy(&ctx.buffer[idx], &input[i], len - i);
}

void md5_final(uint8_t digest[16], Md5Ctx& ctx) {
    uint8_t bits[8];
    for (int i = 0; i < 4; ++i) {
        bits[i] = static_cast<uint8_t>((ctx.count[0] >> (i * 8)) & 0xff);
        bits[i + 4] = static_cast<uint8_t>((ctx.count[1] >> (i * 8)) & 0xff);
    }
    size_t idx = (ctx.count[0] >> 3) & 0x3f;
    size_t pad_len = (idx < 56) ? (56 - idx) : (120 - idx);
    static uint8_t padding[64] = {0x80};
    md5_update(ctx, padding, pad_len);
    md5_update(ctx, bits, 8);
    for (int i = 0; i < 4; ++i) {
        digest[i * 4] = static_cast<uint8_t>(ctx.state[i] & 0xff);
        digest[i * 4 + 1] = static_cast<uint8_t>((ctx.state[i] >> 8) & 0xff);
        digest[i * 4 + 2] = static_cast<uint8_t>((ctx.state[i] >> 16) & 0xff);
        digest[i * 4 + 3] = static_cast<uint8_t>((ctx.state[i] >> 24) & 0xff);
    }
}

void apr1_to64(std::string& out, uint32_t v, int n) {
    static const char itoa64[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    while (--n >= 0) {
        out.push_back(itoa64[v & 0x3f]);
        v >>= 6;
    }
}

std::string compute_apr1_md5(const std::string& pw, const std::string& salt) {
    std::string clean_salt = salt.substr(0, std::min<size_t>(salt.size(), 8));
    Md5Ctx ctx{}, ctx1{};
    md5_init(ctx);
    md5_update(ctx, reinterpret_cast<const uint8_t*>(pw.data()), pw.size());
    md5_update(ctx, reinterpret_cast<const uint8_t*>("$apr1$"), 6);
    md5_update(ctx, reinterpret_cast<const uint8_t*>(clean_salt.data()), clean_salt.size());

    md5_init(ctx1);
    md5_update(ctx1, reinterpret_cast<const uint8_t*>(pw.data()), pw.size());
    md5_update(ctx1, reinterpret_cast<const uint8_t*>(clean_salt.data()), clean_salt.size());
    md5_update(ctx1, reinterpret_cast<const uint8_t*>(pw.data()), pw.size());
    uint8_t final_buf[16];
    md5_final(final_buf, ctx1);

    for (size_t pl = pw.size(); pl > 0; pl = (pl > 16 ? pl - 16 : 0)) {
        md5_update(ctx, final_buf, pl > 16 ? 16 : pl);
    }
    std::memset(final_buf, 0, sizeof(final_buf));
    for (size_t i = pw.size(); i > 0; i >>= 1) {
        if (i & 1) md5_update(ctx, final_buf, 1);
        else md5_update(ctx, reinterpret_cast<const uint8_t*>(pw.data()), pw.empty() ? 0 : 1);
    }
    md5_final(final_buf, ctx);

    for (int i = 0; i < 1000; ++i) {
        md5_init(ctx1);
        if (i & 1) md5_update(ctx1, reinterpret_cast<const uint8_t*>(pw.data()), pw.size());
        else md5_update(ctx1, final_buf, 16);
        if (i % 3) md5_update(ctx1, reinterpret_cast<const uint8_t*>(clean_salt.data()), clean_salt.size());
        if (i % 7) md5_update(ctx1, reinterpret_cast<const uint8_t*>(pw.data()), pw.size());
        if (i & 1) md5_update(ctx1, final_buf, 16);
        else md5_update(ctx1, reinterpret_cast<const uint8_t*>(pw.data()), pw.size());
        md5_final(final_buf, ctx1);
    }

    std::string out = "$apr1$" + clean_salt + "$";
    uint32_t l = (static_cast<uint32_t>(final_buf[0]) << 16) |
                 (static_cast<uint32_t>(final_buf[6]) << 8) |
                 static_cast<uint32_t>(final_buf[12]);
    apr1_to64(out, l, 4);
    l = (static_cast<uint32_t>(final_buf[1]) << 16) |
        (static_cast<uint32_t>(final_buf[7]) << 8) |
        static_cast<uint32_t>(final_buf[13]);
    apr1_to64(out, l, 4);
    l = (static_cast<uint32_t>(final_buf[2]) << 16) |
        (static_cast<uint32_t>(final_buf[8]) << 8) |
        static_cast<uint32_t>(final_buf[14]);
    apr1_to64(out, l, 4);
    l = (static_cast<uint32_t>(final_buf[3]) << 16) |
        (static_cast<uint32_t>(final_buf[9]) << 8) |
        static_cast<uint32_t>(final_buf[15]);
    apr1_to64(out, l, 4);
    l = (static_cast<uint32_t>(final_buf[4]) << 16) |
        (static_cast<uint32_t>(final_buf[10]) << 8) |
        static_cast<uint32_t>(final_buf[5]);
    apr1_to64(out, l, 4);
    l = static_cast<uint32_t>(final_buf[11]);
    apr1_to64(out, l, 2);
    return out;
}

std::string sha1_base64(const std::string& data) {
    uint32_t h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    std::vector<uint8_t> msg(data.begin(), data.end());
    uint64_t bit_len = static_cast<uint64_t>(msg.size()) * 8;
    msg.push_back(0x80);
    while ((msg.size() % 64) != 56) msg.push_back(0);
    for (int i = 7; i >= 0; --i) msg.push_back(static_cast<uint8_t>((bit_len >> (i * 8)) & 0xff));

    auto rotl = [](uint32_t x, int n) { return (x << n) | (x >> (32 - n)); };
    for (size_t off = 0; off < msg.size(); off += 64) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i) {
            w[i] = (static_cast<uint32_t>(msg[off + i * 4]) << 24) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 1]) << 16) |
                   (static_cast<uint32_t>(msg[off + i * 4 + 2]) << 8) |
                   static_cast<uint32_t>(msg[off + i * 4 + 3]);
        }
        for (int i = 16; i < 80; ++i) w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6; }
            uint32_t temp = rotl(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rotl(b, 30); b = a; a = temp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    uint8_t digest[20];
    uint32_t hs[5] = {h0, h1, h2, h3, h4};
    for (int i = 0; i < 5; ++i) {
        digest[i * 4] = static_cast<uint8_t>((hs[i] >> 24) & 0xff);
        digest[i * 4 + 1] = static_cast<uint8_t>((hs[i] >> 16) & 0xff);
        digest[i * 4 + 2] = static_cast<uint8_t>((hs[i] >> 8) & 0xff);
        digest[i * 4 + 3] = static_cast<uint8_t>(hs[i] & 0xff);
    }
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < 20; i += 3) {
        uint32_t v = static_cast<uint32_t>(digest[i]) << 16;
        if (i + 1 < 20) v |= static_cast<uint32_t>(digest[i + 1]) << 8;
        if (i + 2 < 20) v |= static_cast<uint32_t>(digest[i + 2]);
        out.push_back(b64[(v >> 18) & 0x3f]);
        out.push_back(b64[(v >> 12) & 0x3f]);
        out.push_back(i + 1 < 20 ? b64[(v >> 6) & 0x3f] : '=');
        out.push_back(i + 2 < 20 ? b64[v & 0x3f] : '=');
    }
    return "{SHA}" + out;
}

bool base64_decode(const std::string& in, std::string& out) {
    static const int T[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    out.clear();
    int val = 0, valb = -8;
    for (unsigned char c : in) {
        if (c == '=') break;
        if (std::isspace(c)) continue;
        int d = T[c];
        if (d == -1) return false;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<char>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return true;
}

std::string substitute_backrefs(const std::string& target, const std::vector<std::string>& groups) {
    std::string out;
    out.reserve(target.size() + 32);
    for (size_t i = 0; i < target.size(); ++i) {
        if (target[i] == '$' && i + 1 < target.size() && target[i + 1] >= '0' && target[i + 1] <= '9') {
            size_t idx = static_cast<size_t>(target[i + 1] - '0');
            if (idx < groups.size()) {
                out += groups[idx];
            }
            ++i;
        } else {
            out.push_back(target[i]);
        }
    }
    return out;
}

} // namespace

// ---------------------------------------------------------------------------
// CompiledRegex
// ---------------------------------------------------------------------------

CompiledRegex::~CompiledRegex() {
    if (valid) {
        ::regfree(&re);
        valid = false;
    }
}

CompiledRegex::CompiledRegex(CompiledRegex&& other) noexcept
    : re(other.re), valid(other.valid), pattern(std::move(other.pattern)), icase(other.icase) {
    other.valid = false;
}

CompiledRegex& CompiledRegex::operator=(CompiledRegex&& other) noexcept {
    if (this != &other) {
        if (valid) ::regfree(&re);
        re = other.re;
        valid = other.valid;
        pattern = std::move(other.pattern);
        icase = other.icase;
        other.valid = false;
    }
    return *this;
}

bool CompiledRegex::compile(const std::string& pat, bool case_insensitive) {
    if (valid) {
        ::regfree(&re);
        valid = false;
    }
    if (pat.empty() || pat.size() > MAX_REGEX_LEN) return false;
    int flags = REG_EXTENDED | (case_insensitive ? REG_ICASE : 0);
    if (::regcomp(&re, pat.c_str(), flags) != 0) {
        return false;
    }
    valid = true;
    pattern = pat;
    icase = case_insensitive;
    return true;
}

bool CompiledRegex::match(const std::string& text) const {
    if (!valid) return false;
    return ::regexec(&re, text.c_str(), 0, nullptr, 0) == 0;
}

bool CompiledRegex::match_groups(const std::string& text, std::vector<std::string>& groups) const {
    groups.clear();
    if (!valid) return false;
    regmatch_t matches[10];
    if (::regexec(&re, text.c_str(), 10, matches, 0) != 0) {
        return false;
    }
    groups.resize(10);
    for (int i = 0; i < 10; ++i) {
        if (matches[i].rm_so >= 0 && matches[i].rm_eo >= matches[i].rm_so) {
            groups[i] = text.substr(static_cast<size_t>(matches[i].rm_so),
                                    static_cast<size_t>(matches[i].rm_eo - matches[i].rm_so));
        }
    }
    return true;
}

std::string CompiledRegex::replace(const std::string& text, const std::string& replacement, bool global) const {
    if (!valid) return text;
    std::string out;
    size_t pos = 0;
    while (pos <= text.size()) {
        regmatch_t matches[10];
        if (::regexec(&re, text.c_str() + pos, 10, matches, 0) != 0 || matches[0].rm_so < 0) {
            out.append(text, pos, std::string::npos);
            break;
        }
        size_t so = static_cast<size_t>(matches[0].rm_so);
        size_t eo = static_cast<size_t>(matches[0].rm_eo);
        out.append(text, pos, so);

        std::vector<std::string> groups(10);
        for (int i = 0; i < 10; ++i) {
            if (matches[i].rm_so >= 0 && matches[i].rm_eo >= matches[i].rm_so) {
                groups[i] = text.substr(pos + static_cast<size_t>(matches[i].rm_so),
                                        static_cast<size_t>(matches[i].rm_eo - matches[i].rm_so));
            }
        }
        out += substitute_backrefs(replacement, groups);

        if (!global) {
            out.append(text, pos + eo, std::string::npos);
            break;
        }
        if (eo == so) {
            if (pos + eo >= text.size()) break;
            out.push_back(text[pos + eo]);
            pos += eo + 1;
        } else {
            pos += eo;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// IP / CIDR Matching
// ---------------------------------------------------------------------------

namespace {

bool parse_ip_bytes(const std::string& ip_str, int& family, uint8_t out[16]) {
    std::string clean = trim(ip_str);
    // Strip IPv6 brackets or port if present
    if (!clean.empty() && clean.front() == '[') {
        size_t close = clean.find(']');
        if (close != std::string::npos) {
            clean = clean.substr(1, close - 1);
        }
    }
    struct in_addr v4{};
    if (::inet_pton(AF_INET, clean.c_str(), &v4) == 1) {
        family = AF_INET;
        std::memcpy(out, &v4.s_addr, 4);
        return true;
    }
    struct in6_addr v6{};
    if (::inet_pton(AF_INET6, clean.c_str(), &v6) == 1) {
        // Normalize ::ffff:a.b.c.d IPv4-mapped IPv6 addresses to IPv4
        static const uint8_t v4mapped_prefix[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (std::memcmp(v6.s6_addr, v4mapped_prefix, 12) == 0) {
            family = AF_INET;
            std::memcpy(out, v6.s6_addr + 12, 4);
        } else {
            family = AF_INET6;
            std::memcpy(out, v6.s6_addr, 16);
        }
        return true;
    }
    return false;
}

} // namespace

bool match_ip_cidr(const std::string& client_ip, const std::string& rule_ip_cidr) {
    if (iequals(rule_ip_cidr, "all")) return true;

    std::string net_str = rule_ip_cidr;
    int prefix = -1;
    size_t slash = rule_ip_cidr.find('/');
    if (slash != std::string::npos) {
        net_str = rule_ip_cidr.substr(0, slash);
        std::string mask_str = rule_ip_cidr.substr(slash + 1);
        if (mask_str.empty()) return false;
        char* endp = nullptr;
        long parsed = std::strtol(mask_str.c_str(), &endp, 10);
        if (endp == mask_str.c_str() || *endp != '\0') return false;
        prefix = static_cast<int>(parsed);
    }

    int c_fam = 0, r_fam = 0;
    uint8_t c_bytes[16]{}, r_bytes[16]{};
    if (!parse_ip_bytes(client_ip, c_fam, c_bytes)) return false;
    if (!parse_ip_bytes(net_str, r_fam, r_bytes)) return false;
    if (c_fam != r_fam) return false;

    int max_bits = (c_fam == AF_INET) ? 32 : 128;
    if (prefix < 0) prefix = max_bits;
    if (prefix > max_bits) return false;

    int full_bytes = prefix / 8;
    int rem_bits = prefix % 8;
    if (full_bytes > 0 && std::memcmp(c_bytes, r_bytes, static_cast<size_t>(full_bytes)) != 0) {
        return false;
    }
    if (rem_bits > 0) {
        uint8_t mask = static_cast<uint8_t>(0xff << (8 - rem_bits));
        if ((c_bytes[full_bytes] & mask) != (r_bytes[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

// ---------------------------------------------------------------------------
// Auth & Path Helpers
// ---------------------------------------------------------------------------

bool decode_basic_auth(const std::string& header, std::string& out_user, std::string& out_pass) {
    std::string h = trim(header);
    if (h.size() < 7) return false;
    if (!iequals(h.substr(0, 6), "Basic ")) return false;
    std::string decoded;
    if (!base64_decode(trim(h.substr(6)), decoded)) return false;
    size_t colon = decoded.find(':');
    if (colon == std::string::npos) return false;
    out_user = decoded.substr(0, colon);
    out_pass = decoded.substr(colon + 1);
    return !out_user.empty();
}

bool verify_password_hash(const std::string& password, const std::string& hash) {
    if (hash.empty()) return false;
    if (starts_with(hash, "$apr1$")) {
        size_t next = hash.find('$', 6);
        if (next == std::string::npos) return false;
        std::string salt = hash.substr(6, next - 6);
        return const_time_eq(compute_apr1_md5(password, salt), hash);
    }
    if (starts_with(hash, "{SHA}")) {
        return const_time_eq(sha1_base64(password), hash);
    }
    if (starts_with(hash, "$2y$") || starts_with(hash, "$2a$") || starts_with(hash, "$2b$") ||
        starts_with(hash, "$5$") || starts_with(hash, "$6$") || hash.size() == 13) {
        struct crypt_data cdata{};
        cdata.initialized = 0;
        const char* res = ::crypt_r(password.c_str(), hash.c_str(), &cdata);
        if (!res) return false;
        return const_time_eq(res, hash);
    }
    return false;
}

std::string resolve_confined_path(const std::string& path, const std::string& base_dir, const std::string& allowed_root) {
    if (path.empty() || allowed_root.empty()) return "";
    char root_real[PATH_MAX]{};
    std::string root_canon = allowed_root;
    if (::realpath(allowed_root.c_str(), root_real) != nullptr) {
        root_canon = root_real;
    } else {
        root_canon = normalize_path_lexical(allowed_root);
    }

    std::string candidate;
    if (path[0] == '/') {
        candidate = path;
    } else {
        std::string b = base_dir.empty() ? root_canon : base_dir;
        if (b.back() != '/') b.push_back('/');
        candidate = b + path;
    }

    char real_buf[PATH_MAX]{};
    if (::realpath(candidate.c_str(), real_buf) != nullptr) {
        std::string resolved(real_buf);
        if (is_path_within(resolved, root_canon)) {
            return resolved;
        }
        return "";
    }
    // File may not exist yet in unit tests; check lexical normalization too
    std::string norm = normalize_path_lexical(candidate);
    return is_path_within(norm, root_canon) ? norm : "";
}

bool verify_htpasswd_file(const std::string& htpasswd_path,
                          const std::string& username,
                          const std::string& password,
                          const std::string& allowed_root) {
    if (username.empty() || htpasswd_path.empty()) return false;
    std::string safe_path = resolve_confined_path(htpasswd_path, allowed_root, allowed_root);
    if (safe_path.empty()) return false;

    std::string content;
    if (!read_bounded_file(safe_path, MAX_HTPASSWD_BYTES, content)) return false;

    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string u = line.substr(0, colon);
        std::string h = line.substr(colon + 1);
        if (u == username) {
            return verify_password_hash(password, h);
        }
    }
    return false;
}

bool verify_htgroup_file(const std::string& htgroup_path,
                         const std::string& username,
                         const std::vector<std::string>& required_groups,
                         const std::string& allowed_root) {
    if (username.empty() || htgroup_path.empty() || required_groups.empty()) return false;
    std::string safe_path = resolve_confined_path(htgroup_path, allowed_root, allowed_root);
    if (safe_path.empty()) return false;

    std::string content;
    if (!read_bounded_file(safe_path, MAX_HTPASSWD_BYTES, content)) return false;

    std::istringstream iss(content);
    std::string line;
    while (std::getline(iss, line)) {
        line = trim(line);
        if (line.empty() || line[0] == '#') continue;
        size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string grp = trim(line.substr(0, colon));
        bool grp_wanted = false;
        for (const auto& rg : required_groups) {
            if (rg == grp) { grp_wanted = true; break; }
        }
        if (!grp_wanted) continue;
        auto members = tokenize_line(line.substr(colon + 1));
        for (const auto& m : members) {
            if (m == username) return true;
        }
    }
    return false;
}
// ---------------------------------------------------------------------------

bool parse_expires_spec(const std::string& spec, long long& out_seconds) {
    std::string s = trim(spec);
    if (s.empty()) return false;
    if ((s[0] == 'A' || s[0] == 'a' || s[0] == 'M' || s[0] == 'm') &&
        s.size() > 1 && std::isdigit(static_cast<unsigned char>(s[1]))) {
        char* endp = nullptr;
        long long v = std::strtoll(s.c_str() + 1, &endp, 10);
        if (endp != s.c_str() + 1 && *endp == '\0' && v >= 0) {
            out_seconds = v;
            return true;
        }
        return false;
    }

    auto toks = tokenize_line(s);
    if (toks.empty()) return false;
    size_t idx = 0;
    if (iequals(toks[0], "access") || iequals(toks[0], "now") || iequals(toks[0], "modification")) {
        ++idx;
        if (idx < toks.size() && iequals(toks[idx], "plus")) ++idx;
    }
    if (idx >= toks.size()) return false;

    long long total = 0;
    bool parsed_any = false;
    while (idx + 1 < toks.size()) {
        char* endp = nullptr;
        long long n = std::strtoll(toks[idx].c_str(), &endp, 10);
        if (endp == toks[idx].c_str() || *endp != '\0' || n < 0) return false;
        std::string unit = to_lower(toks[idx + 1]);
        long long mult = 0;
        if (unit == "second" || unit == "seconds") mult = 1;
        else if (unit == "minute" || unit == "minutes") mult = 60;
        else if (unit == "hour" || unit == "hours") mult = 3600;
        else if (unit == "day" || unit == "days") mult = 86400;
        else if (unit == "week" || unit == "weeks") mult = 604800;
        else if (unit == "month" || unit == "months") mult = 2592000;
        else if (unit == "year" || unit == "years") mult = 31536000;
        else return false;
        total += n * mult;
        parsed_any = true;
        idx += 2;
    }
    if (!parsed_any) return false;
    out_seconds = total;
    return true;
}

std::string format_http_date(time_t t) {
    struct tm tm_utc{};
    ::gmtime_r(&t, &tm_utc);
    char buf[64];
    std::strftime(buf, sizeof(buf), "%a, %d %b %Y %H:%M:%S GMT", &tm_utc);
    return std::string(buf);
}

// ---------------------------------------------------------------------------
// .htaccess Parser
// ---------------------------------------------------------------------------

namespace {

enum class BlockKind {
    IFMODULE,
    FILES,
    LIMIT,
    REQUIRE_GROUP,
    UNSUPPORTED,
};

struct ParserFrame {
    BlockKind kind;
    bool active = true;
    std::string tag_name;
    // For <Files> / <FilesMatch>
    std::string file_pattern;
    bool file_is_regex = false;
    std::shared_ptr<CompiledRegex> file_re;
    // For <Limit> / <LimitExcept>
    bool limit_except = false;
    std::vector<std::string> methods;
    // Index into hf.access_blocks (-1 if none)
    ssize_t access_idx = -1;
    // Active AuthzNode for <RequireAll>/<RequireAny>/<RequireNone>
    std::shared_ptr<AuthzNode> authz_node;
};

bool parse_tag_open(const std::string& line, std::string& tag, std::string& arg) {
    if (line.size() < 3 || line.front() != '<' || line.back() != '>') return false;
    std::string inner = trim(line.substr(1, line.size() - 2));
    if (inner.empty() || inner.front() == '/') return false;
    size_t sp = 0;
    while (sp < inner.size() && !std::isspace(static_cast<unsigned char>(inner[sp]))) ++sp;
    tag = inner.substr(0, sp);
    arg = trim(inner.substr(sp));
    return !tag.empty();
}

bool parse_tag_close(const std::string& line, std::string& tag) {
    if (line.size() < 4 || line.front() != '<' || line.back() != '>') return false;
    std::string inner = trim(line.substr(1, line.size() - 2));
    if (inner.size() < 2 || inner.front() != '/') return false;
    tag = trim(inner.substr(1));
    return !tag.empty();
}

AccessRuleSet& ensure_top_access(HtaccessFile& hf, const std::vector<ParserFrame>& stack) {
    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
        if (it->access_idx >= 0 && static_cast<size_t>(it->access_idx) < hf.access_blocks.size()) {
            return hf.access_blocks[static_cast<size_t>(it->access_idx)];
        }
    }
    if (hf.access_blocks.empty() ||
        !hf.access_blocks.back().file_pattern.empty() ||
        hf.access_blocks.back().file_re ||
        hf.access_blocks.back().has_method_limit) {
        hf.access_blocks.emplace_back();
    }
    return hf.access_blocks.back();
}

std::shared_ptr<AuthzNode> current_authz_target(HtaccessFile& hf, const std::vector<ParserFrame>& stack) {
    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
        if (it->authz_node) return it->authz_node;
    }
    auto& acc = ensure_top_access(hf, stack);
    if (!acc.authz_root) {
        acc.authz_root = std::make_shared<AuthzNode>();
        acc.authz_root->op = AuthzGroupOp::ANY;
    }
    return acc.authz_root;
}

void current_file_scope(const std::vector<ParserFrame>& stack,
                        std::string& pat,
                        bool& is_re,
                        std::shared_ptr<CompiledRegex>& re_ptr) {
    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
        if (it->kind == BlockKind::FILES) {
            pat = it->file_pattern;
            is_re = it->file_is_regex;
            re_ptr = it->file_re;
            return;
        }
    }
}

bool all_frames_active(const std::vector<ParserFrame>& stack) {
    for (const auto& f : stack) {
        if (!f.active) return false;
    }
    return true;
}

} // namespace

HtaccessFile parse_htaccess_content(const std::string& content, const std::string& dir_path) {
    HtaccessFile hf;
    hf.dir_path = dir_path;
    hf.exists = true;
    hf.auth.base_dir = dir_path;

    std::vector<ParserFrame> stack;
    std::istringstream iss(content);
    std::string raw_line;
    std::string continued;
    size_t directives = 0;

    while (std::getline(iss, raw_line)) {
        if (++directives > MAX_DIRECTIVES * 4) break;
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.pop_back();
        std::string line = trim(raw_line);
        if (!continued.empty()) {
            line = continued + " " + line;
            continued.clear();
        }
        if (line.empty() || line[0] == '#') continue;
        if (line.back() == '\\' && (line.size() < 2 || line[line.size() - 2] != '\\')) {
            line.pop_back();
            continued = trim(line);
            continue;
        }

        std::string close_tag;
        if (parse_tag_close(line, close_tag)) {
            if (!stack.empty() && iequals(stack.back().tag_name, close_tag)) {
                stack.pop_back();
            }
            continue;
        }

        std::string open_tag, open_arg;
        if (parse_tag_open(line, open_tag, open_arg)) {
            bool parent_active = all_frames_active(stack);
            ParserFrame frame;
            frame.tag_name = open_tag;
            if (iequals(open_tag, "IfModule")) {
                frame.kind = BlockKind::IFMODULE;
                auto args = tokenize_line(open_arg);
                bool neg = false;
                std::string mod = args.empty() ? "" : args[0];
                if (!mod.empty() && mod[0] == '!') {
                    neg = true;
                    mod = mod.substr(1);
                }
                bool loaded = is_known_apache_module(mod);
                frame.active = parent_active && (neg ? !loaded : loaded);
            } else if (iequals(open_tag, "IfDefine") || iequals(open_tag, "IfVersion")) {
                frame.kind = BlockKind::UNSUPPORTED;
                frame.active = false;
            } else if (iequals(open_tag, "Files") || iequals(open_tag, "FilesMatch")) {
                frame.kind = BlockKind::FILES;
                frame.active = parent_active;
                auto args = tokenize_line(open_arg);
                if (iequals(open_tag, "FilesMatch")) {
                    frame.file_is_regex = true;
                    if (!args.empty()) {
                        auto r = std::make_shared<CompiledRegex>();
                        if (r->compile(args[0])) frame.file_re = r;
                    }
                } else if (args.size() >= 2 && args[0] == "~") {
                    frame.file_is_regex = true;
                    auto r = std::make_shared<CompiledRegex>();
                    if (r->compile(args[1])) frame.file_re = r;
                } else if (!args.empty()) {
                    frame.file_pattern = args[0];
                }
                if (frame.active) {
                    hf.access_blocks.emplace_back();
                    auto& blk = hf.access_blocks.back();
                    blk.file_pattern = frame.file_pattern;
                    blk.file_is_regex = frame.file_is_regex;
                    blk.file_re = frame.file_re;
                    frame.access_idx = static_cast<ssize_t>(hf.access_blocks.size() - 1);
                }
            } else if (iequals(open_tag, "Limit") || iequals(open_tag, "LimitExcept")) {
                frame.kind = BlockKind::LIMIT;
                frame.active = parent_active;
                frame.limit_except = iequals(open_tag, "LimitExcept");
                frame.methods = tokenize_line(open_arg);
                if (frame.active) {
                    std::string fpat;
                    bool fre_flag = false;
                    std::shared_ptr<CompiledRegex> fre;
                    current_file_scope(stack, fpat, fre_flag, fre);
                    hf.access_blocks.emplace_back();
                    auto& blk = hf.access_blocks.back();
                    blk.has_method_limit = true;
                    blk.limit_except = frame.limit_except;
                    blk.methods = frame.methods;
                    blk.file_pattern = fpat;
                    blk.file_is_regex = fre_flag;
                    blk.file_re = fre;
                    frame.access_idx = static_cast<ssize_t>(hf.access_blocks.size() - 1);
                }
            } else if (iequals(open_tag, "RequireAll") || iequals(open_tag, "RequireAny") || iequals(open_tag, "RequireNone")) {
                frame.kind = BlockKind::REQUIRE_GROUP;
                frame.active = parent_active;
                if (frame.active) {
                    auto node = std::make_shared<AuthzNode>();
                    if (iequals(open_tag, "RequireAll")) node->op = AuthzGroupOp::ALL;
                    else if (iequals(open_tag, "RequireNone")) node->op = AuthzGroupOp::NONE;
                    else node->op = AuthzGroupOp::ANY;

                    std::shared_ptr<AuthzNode> parent_node;
                    for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
                        if (it->authz_node) { parent_node = it->authz_node; break; }
                    }
                    if (parent_node) {
                        parent_node->children.push_back(node);
                    } else {
                        auto& acc = ensure_top_access(hf, stack);
                        acc.has_require = true;
                        if (!acc.authz_root) {
                            acc.authz_root = node;
                        } else {
                            acc.authz_root->children.push_back(node);
                        }
                    }
                    frame.authz_node = node;
                }
            } else {
                frame.kind = BlockKind::UNSUPPORTED;
                frame.active = false;
            }
            stack.push_back(std::move(frame));
            continue;
        }

        if (!all_frames_active(stack)) continue;

        auto toks = tokenize_line(line);
        if (toks.empty()) continue;
        const std::string cmd = to_lower(toks[0]);

        if (cmd == "order" && toks.size() >= 2) {
            std::string ord = to_lower(toks[1]);
            if (toks.size() >= 3) ord += toks[2];
            auto& acc = ensure_top_access(hf, stack);
            if (ord.find("allow,deny") != std::string::npos) acc.order = OrderMode::ALLOW_DENY;
            else if (ord.find("deny,allow") != std::string::npos) acc.order = OrderMode::DENY_ALLOW;
        } else if ((cmd == "allow" || cmd == "deny") && toks.size() >= 3 && iequals(toks[1], "from")) {
            auto& acc = ensure_top_access(hf, stack);
            bool is_allow = (cmd == "allow");
            for (size_t i = 2; i < toks.size(); ++i) {
                IpRule r;
                r.allow = is_allow;
                r.all = iequals(toks[i], "all");
                r.raw = toks[i];
                if (is_allow) acc.allow_rules.push_back(std::move(r));
                else acc.deny_rules.push_back(std::move(r));
            }
        } else if (cmd == "require" && toks.size() >= 2) {
            auto& acc = ensure_top_access(hf, stack);
            acc.has_require = true;
            auto target_node = current_authz_target(hf, stack);
            std::string sub = to_lower(toks[1]);
            if (sub == "all" && toks.size() >= 3) {
                AuthzItem item;
                item.kind = iequals(toks[2], "denied") ? AuthzItemKind::ALL_DENIED : AuthzItemKind::ALL_GRANTED;
                target_node->items.push_back(std::move(item));
            } else if (sub == "not" && toks.size() >= 4 && iequals(toks[2], "ip")) {
                AuthzItem item;
                item.kind = AuthzItemKind::NOT_IP;
                for (size_t i = 3; i < toks.size(); ++i) item.values.push_back(toks[i]);
                target_node->items.push_back(std::move(item));
            } else if (sub == "ip" && toks.size() >= 3) {
                AuthzItem item;
                item.kind = AuthzItemKind::IP;
                for (size_t i = 2; i < toks.size(); ++i) item.values.push_back(toks[i]);
                target_node->items.push_back(std::move(item));
            } else if (sub == "valid-user") {
                AuthzItem item;
                item.kind = AuthzItemKind::VALID_USER;
                target_node->items.push_back(std::move(item));
            } else if (sub == "user" && toks.size() >= 3) {
                AuthzItem item;
                item.kind = AuthzItemKind::USER;
                for (size_t i = 2; i < toks.size(); ++i) item.values.push_back(toks[i]);
                target_node->items.push_back(std::move(item));
            } else if (sub == "group" && toks.size() >= 3) {
                AuthzItem item;
                item.kind = AuthzItemKind::GROUP;
                for (size_t i = 2; i < toks.size(); ++i) item.values.push_back(toks[i]);
                target_node->items.push_back(std::move(item));
            } else if (sub == "not" && toks.size() >= 4 && iequals(toks[2], "env")) {
                AuthzItem item;
                item.kind = AuthzItemKind::NOT_ENV;
                for (size_t i = 3; i < toks.size(); ++i) item.values.push_back(toks[i]);
                target_node->items.push_back(std::move(item));
            } else if (sub == "env" && toks.size() >= 3) {
                AuthzItem item;
                item.kind = AuthzItemKind::ENV;
                for (size_t i = 2; i < toks.size(); ++i) item.values.push_back(toks[i]);
                target_node->items.push_back(std::move(item));
            }
        } else if (cmd == "satisfy" && toks.size() >= 2) {
            auto& acc = ensure_top_access(hf, stack);
            acc.satisfy_any = iequals(toks[1], "any");
        } else if (cmd == "authtype" && toks.size() >= 2) {
            hf.auth.auth_type = toks[1];
        } else if (cmd == "authname" && toks.size() >= 2) {
            hf.auth.auth_name = toks[1];
        } else if (cmd == "authuserfile" && toks.size() >= 2) {
            hf.auth.auth_user_file = toks[1];
        } else if (cmd == "authgroupfile" && toks.size() >= 2) {
            hf.auth.auth_group_file = toks[1];
        } else if (cmd == "options" && toks.size() >= 2) {
            for (size_t i = 1; i < toks.size(); ++i) {
                if (iequals(toks[i], "-indexes")) hf.autoindex = 0;
                else if (iequals(toks[i], "+indexes") || iequals(toks[i], "indexes")) hf.autoindex = 1;
            }
        } else if (cmd == "directoryindex" && toks.size() >= 2) {
            for (size_t i = 1; i < toks.size(); ++i) {
                if (toks[i].find("..") == std::string::npos) {
                    hf.directory_index.push_back(toks[i]);
                }
            }
        } else if (cmd == "forcetype" && toks.size() >= 2) {
            ForceTypeRule ft;
            ft.mime_type = toks[1];
            current_file_scope(stack, ft.file_match, ft.file_match_regex, ft.file_re);
            hf.force_types.push_back(std::move(ft));
        } else if (cmd == "addtype" && toks.size() >= 3) {
            for (size_t i = 2; i < toks.size(); ++i) {
                std::string ext = to_lower(toks[i]);
                if (!ext.empty() && ext[0] == '.') ext.erase(0, 1);
                if (!ext.empty()) {
                    AddTypeRule at;
                    at.mime_type = toks[1];
                    at.extension = ext;
                    hf.add_types.push_back(std::move(at));
                }
            }
        } else if ((cmd == "redirect" || cmd == "redirectpermanent" || cmd == "redirecttemp" || cmd == "redirectmatch") && toks.size() >= 2) {
            RedirectRule rr;
            rr.is_regex = (cmd == "redirectmatch");
            size_t idx = 1;
            if (cmd == "redirectpermanent") rr.status = 301;
            else if (cmd == "redirecttemp") rr.status = 302;
            else {
                int parsed_st = parse_redirect_status(toks[idx]);
                if (parsed_st != -1) {
                    rr.status = parsed_st;
                    ++idx;
                }
            }
            if (idx < toks.size()) {
                rr.pattern = toks[idx++];
                if (idx < toks.size()) rr.target = toks[idx];
                if (rr.status == 410 || !rr.target.empty()) {
                    if (rr.is_regex) {
                        auto r = std::make_shared<CompiledRegex>();
                        if (r->compile(rr.pattern)) {
                            rr.re = r;
                            hf.redirects.push_back(std::move(rr));
                        }
                    } else {
                        hf.redirects.push_back(std::move(rr));
                    }
                }
            }
        } else if ((cmd == "header" || cmd == "requestheader") && toks.size() >= 3) {
            HeaderRule hr;
            hr.is_request = (cmd == "requestheader");
            size_t idx = 1;
            if (!hr.is_request && (iequals(toks[idx], "always") || iequals(toks[idx], "onsuccess"))) {
                hr.condition = iequals(toks[idx], "always") ? HeaderCondition::ALWAYS : HeaderCondition::ONSUCCESS;
                ++idx;
            }
            if (idx + 1 >= toks.size()) continue;
            std::string op_s = to_lower(toks[idx++]);
            if (op_s == "set") hr.op = HeaderOp::SET;
            else if (op_s == "setifempty") hr.op = HeaderOp::SET_IF_EMPTY;
            else if (op_s == "append") hr.op = HeaderOp::APPEND;
            else if (op_s == "merge") hr.op = HeaderOp::MERGE;
            else if (op_s == "add") hr.op = HeaderOp::ADD;
            else if (op_s == "unset") hr.op = HeaderOp::UNSET;
            else if (op_s == "edit") hr.op = HeaderOp::EDIT;
            else if (op_s == "edit*") hr.op = HeaderOp::EDIT_ALL;
            else continue;

            hr.name = toks[idx++];
            if (hr.op == HeaderOp::EDIT || hr.op == HeaderOp::EDIT_ALL) {
                if (idx + 1 >= toks.size()) continue;
                auto er = std::make_shared<CompiledRegex>();
                if (!er->compile(toks[idx++])) continue;
                hr.edit_re = er;
                hr.edit_replacement = toks[idx++];
            } else if (hr.op != HeaderOp::UNSET && idx < toks.size()) {
                hr.value = toks[idx++];
            }
            while (idx < toks.size()) {
                const std::string& extra = toks[idx++];
                if (starts_with(to_lower(extra), "env=")) {
                    std::string ev = extra.substr(4);
                    if (!ev.empty() && ev[0] == '!') {
                        hr.env_negated = true;
                        ev = ev.substr(1);
                    }
                    hr.env_var = ev;
                }
            }
            current_file_scope(stack, hr.file_match, hr.file_match_regex, hr.file_re);
            hf.headers.push_back(std::move(hr));
        } else if (cmd == "expiresactive" && toks.size() >= 2) {
            hf.expires_active = iequals(toks[1], "on") ? 1 : 0;
        } else if (cmd == "expiresdefault" && toks.size() >= 2) {
            long long secs = 0;
            std::string joined = toks[1];
            for (size_t i = 2; i < toks.size(); ++i) joined += " " + toks[i];
            if (parse_expires_spec(joined, secs)) {
                ExpiresRule er;
                er.is_default = true;
                er.seconds = secs;
                current_file_scope(stack, er.file_match, er.file_match_regex, er.file_re);
                hf.expires_rules.push_back(std::move(er));
            }
        } else if (cmd == "expiresbytype" && toks.size() >= 3) {
            long long secs = 0;
            std::string joined = toks[2];
            for (size_t i = 3; i < toks.size(); ++i) joined += " " + toks[i];
            if (parse_expires_spec(joined, secs)) {
                ExpiresRule er;
                er.is_default = false;
                er.mime_type = to_lower(toks[1]);
                er.seconds = secs;
                current_file_scope(stack, er.file_match, er.file_match_regex, er.file_re);
                hf.expires_rules.push_back(std::move(er));
            }
        } else if (cmd == "setenv" && toks.size() >= 2) {
            SetEnvRule sr;
            sr.unset = false;
            sr.key = toks[1];
            sr.value = toks.size() >= 3 ? toks[2] : "";
            current_file_scope(stack, sr.file_match, sr.file_match_regex, sr.file_re);
            hf.setenvs.push_back(std::move(sr));
        } else if (cmd == "unsetenv" && toks.size() >= 2) {
            for (size_t i = 1; i < toks.size(); ++i) {
                SetEnvRule sr;
                sr.unset = true;
                sr.key = toks[i];
                current_file_scope(stack, sr.file_match, sr.file_match_regex, sr.file_re);
                hf.setenvs.push_back(std::move(sr));
            }
        } else if ((cmd == "setenvif" || cmd == "setenvifnocase" || cmd == "browsermatch" || cmd == "browsermatchnocase") &&
                   ((cmd[0] == 'b' && toks.size() >= 3) || (cmd[0] == 's' && toks.size() >= 4))) {
            SetEnvIfRule sir;
            bool is_browser = (cmd == "browsermatch" || cmd == "browsermatchnocase");
            sir.attribute = is_browser ? "User-Agent" : toks[1];
            sir.icase = (cmd == "setenvifnocase" || cmd == "browsermatchnocase");
            size_t pat_idx = is_browser ? 1 : 2;
            size_t act_start = is_browser ? 2 : 3;
            auto r = std::make_shared<CompiledRegex>();
            if (r->compile(toks[pat_idx], sir.icase)) {
                sir.re = r;
                for (size_t i = act_start; i < toks.size(); ++i) {
                    std::string act = toks[i];
                    SetEnvRule sr;
                    if (!act.empty() && act[0] == '!') {
                        sr.unset = true;
                        sr.key = act.substr(1);
                    } else {
                        size_t eq = act.find('=');
                        if (eq != std::string::npos) {
                            sr.key = act.substr(0, eq);
                            sr.value = act.substr(eq + 1);
                        } else {
                            sr.key = act;
                            sr.value = "1";
                        }
                    }
                    if (!sr.key.empty()) sir.actions.push_back(std::move(sr));
                }
                if (!sir.actions.empty()) hf.setenvifs.push_back(std::move(sir));
            }
        } else if (cmd == "bruteforceprotection" && toks.size() >= 2) {
            std::string fpat;
            bool fre_flag = false;
            std::shared_ptr<CompiledRegex> fre;
            current_file_scope(stack, fpat, fre_flag, fre);
            if (hf.brute_force_rules.empty() || hf.brute_force_rules.back().file_pattern != fpat) {
                hf.brute_force_rules.emplace_back();
            }
            auto& bf = hf.brute_force_rules.back();
            bf.file_pattern = fpat;
            bf.file_is_regex = fre_flag;
            bf.file_re = fre;
            bf.has_enabled = true;
            bf.enabled = (iequals(toks[1], "on") || iequals(toks[1], "1") || iequals(toks[1], "true"));
        } else if (cmd == "bruteforceallowedattempts" && toks.size() >= 2) {
            if (hf.brute_force_rules.empty()) hf.brute_force_rules.emplace_back();
            int v = std::atoi(toks[1].c_str());
            if (v >= 1 && v <= 1000) hf.brute_force_rules.back().allowed_attempts = v;
        } else if (cmd == "bruteforcewindow" && toks.size() >= 2) {
            if (hf.brute_force_rules.empty()) hf.brute_force_rules.emplace_back();
            int v = std::atoi(toks[1].c_str());
            if (v >= 1 && v <= 86400) hf.brute_force_rules.back().window_seconds = v;
        } else if (cmd == "bruteforceblockduration" && toks.size() >= 2) {
            if (hf.brute_force_rules.empty()) hf.brute_force_rules.emplace_back();
            int v = std::atoi(toks[1].c_str());
            if (v >= 1 && v <= 86400) hf.brute_force_rules.back().block_duration = v;
        } else if (cmd == "bruteforceaction" && toks.size() >= 2) {
            if (hf.brute_force_rules.empty()) hf.brute_force_rules.emplace_back();
            if (toks[1] == "403" || iequals(toks[1], "block") || iequals(toks[1], "deny")) {
                hf.brute_force_rules.back().action_status = 403;
            } else {
                hf.brute_force_rules.back().action_status = 429;
            }
        } else if (cmd == "bruteforcemethod" && toks.size() >= 2) {
            if (hf.brute_force_rules.empty()) hf.brute_force_rules.emplace_back();
            hf.brute_force_rules.back().method = to_upper(toks[1]);
        } else if (cmd == "bruteforceprotectedpaths" && toks.size() >= 2) {
            if (hf.brute_force_rules.empty()) hf.brute_force_rules.emplace_back();
            for (size_t i = 1; i < toks.size(); ++i) {
                hf.brute_force_rules.back().protected_paths.push_back(toks[i]);
            }
        } else if (cmd == "bruteforcewhitelist" && toks.size() >= 2) {
            if (hf.brute_force_rules.empty()) hf.brute_force_rules.emplace_back();
            for (size_t i = 1; i < toks.size(); ++i) {
                IpRule r;
                r.allow = true;
                r.raw = toks[i];
                hf.brute_force_rules.back().whitelist_ips.push_back(std::move(r));
            }
        } else if (cmd == "errordocument" && toks.size() >= 3) {
            int code = std::atoi(toks[1].c_str());
            if (code >= 400 && code <= 599) {
                ErrorDocRule ed;
                ed.status = code;
                ed.target = toks[2];
                hf.error_docs.push_back(std::move(ed));
            }
        } else if ((cmd == "php_value" || cmd == "php_flag" || cmd == "php_admin_value" || cmd == "php_admin_flag") && toks.size() >= 3) {
            PhpDirective pd;
            pd.is_admin = (cmd == "php_admin_value" || cmd == "php_admin_flag");
            pd.is_flag = (cmd == "php_flag" || cmd == "php_admin_flag");
            pd.key = toks[1];
            pd.value = toks[2];
            hf.php_directives.push_back(std::move(pd));
        }
    }

    return hf;
}

// ---------------------------------------------------------------------------
// Cache
// ---------------------------------------------------------------------------

HtaccessCache::HtaccessCache(int ttl_ms, int max_depth)
    : ttl_ms_(ttl_ms), max_depth_(max_depth) {}

void HtaccessCache::clear() {
    std::lock_guard<std::mutex> lock(mu_);
    entries_.clear();
}

std::shared_ptr<const HtaccessFile> HtaccessCache::get_dir_rules(const std::string& dir_path, int64_t now_ms) {
    std::string ht_path = dir_path;
    if (!ht_path.empty() && ht_path.back() != '/') ht_path.push_back('/');
    ht_path += ".htaccess";

    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = entries_.find(dir_path);
        if (it != entries_.end() && ttl_ms_ > 0 && (now_ms - it->second->last_checked_ms) < ttl_ms_) {
            return it->second;
        }
    }

    struct stat st{};
    bool exists = (::stat(ht_path.c_str(), &st) == 0 && S_ISREG(st.st_mode));

    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = entries_.find(dir_path);
        if (it != entries_.end()) {
            const auto& cached = it->second;
            if (!exists && !cached->exists) {
                cached->last_checked_ms = now_ms;
                return cached;
            }
            if (exists && cached->exists &&
                cached->mtime_sec == st.st_mtim.tv_sec &&
                cached->mtime_nsec == st.st_mtim.tv_nsec &&
                cached->size == static_cast<uint64_t>(st.st_size)) {
                cached->last_checked_ms = now_ms;
                return cached;
            }
        }
    }

    auto parsed = std::make_shared<HtaccessFile>();
    parsed->dir_path = dir_path;
    parsed->last_checked_ms = now_ms;
    if (exists) {
        std::string content;
        if (read_bounded_file(ht_path, MAX_HTACCESS_BYTES, content)) {
            *parsed = parse_htaccess_content(content, dir_path);
            parsed->exists = true;
            parsed->mtime_sec = st.st_mtim.tv_sec;
            parsed->mtime_nsec = st.st_mtim.tv_nsec;
            parsed->size = static_cast<uint64_t>(st.st_size);
            parsed->last_checked_ms = now_ms;
        }
    }

    std::lock_guard<std::mutex> lock(mu_);
    if (entries_.size() > 4096) {
        entries_.clear();
    }
    entries_[dir_path] = parsed;
    return parsed;
}

// ---------------------------------------------------------------------------
// Lock-Free Shared-Memory BruteForceTracker
// ---------------------------------------------------------------------------

struct BruteForceTracker::Slot {
    std::atomic<uint64_t> key_hash{0};
    std::atomic<uint32_t> window_start{0};
    std::atomic<uint32_t> count{0};
    std::atomic<uint32_t> blocked_until{0};
    uint32_t reserved = 0;
};

namespace {

constexpr size_t BF_NUM_SLOTS = 16384;

uint64_t fnv1a_64(const std::string& a, const std::string& b) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : a) { h ^= c; h *= 1099511628211ULL; }
    h ^= static_cast<unsigned char>('|');
    h *= 1099511628211ULL;
    for (unsigned char c : b) { h ^= c; h *= 1099511628211ULL; }
    return h == 0 ? 1 : h;
}

bool match_protected_path(const BruteForceConfig& bf, const std::string& uri, const std::string& target_filename) {
    if (!bf.file_pattern.empty() || bf.file_re) {
        return match_file_context(target_filename, bf.file_pattern, bf.file_is_regex, bf.file_re);
    }
    if (!bf.protected_paths.empty()) {
        for (const auto& p : bf.protected_paths) {
            if (uri == p || starts_with(uri, p)) return true;
        }
        return false;
    }
    // Default WordPress brute-force targets
    return uri == "/wp-login.php" || uri == "/xmlrpc.php" ||
           ends_with_icase(uri, "/wp-login.php") || ends_with_icase(uri, "/xmlrpc.php");
}

} // namespace

BruteForceTracker::BruteForceTracker() {
    num_slots_ = BF_NUM_SLOTS;
    void* mem = ::mmap(nullptr, num_slots_ * sizeof(Slot), PROT_READ | PROT_WRITE,
                       MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (mem != MAP_FAILED) {
        slots_ = new (mem) Slot[num_slots_];
        is_mmap_ = true;
    } else {
        slots_ = new Slot[num_slots_];
        is_mmap_ = false;
    }
}

BruteForceTracker::~BruteForceTracker() {
    if (slots_) {
        if (is_mmap_) {
            ::munmap(slots_, num_slots_ * sizeof(Slot));
        } else {
            delete[] slots_;
        }
        slots_ = nullptr;
    }
}

void BruteForceTracker::clear() {
    if (!slots_) return;
    for (size_t i = 0; i < num_slots_; ++i) {
        slots_[i].key_hash.store(0, std::memory_order_relaxed);
        slots_[i].window_start.store(0, std::memory_order_relaxed);
        slots_[i].count.store(0, std::memory_order_relaxed);
        slots_[i].blocked_until.store(0, std::memory_order_relaxed);
    }
}

bool BruteForceTracker::check_and_record(const std::string& scope_key,
                                         const std::string& client_ip,
                                         int allowed_attempts,
                                         int window_seconds,
                                         int block_duration,
                                         time_t now_sec,
                                         int& out_retry_after) {
    out_retry_after = 0;
    if (!slots_ || client_ip.empty()) return true;
    uint32_t now = static_cast<uint32_t>(now_sec > 0 ? now_sec : ::time(nullptr));
    uint64_t h = fnv1a_64(scope_key, client_ip);
    size_t base = static_cast<size_t>(h % num_slots_);

    Slot* target = nullptr;
    for (size_t probe = 0; probe < 8; ++probe) {
        Slot& s = slots_[(base + probe) % num_slots_];
        uint64_t existing = s.key_hash.load(std::memory_order_acquire);
        if (existing == h) {
            target = &s;
            break;
        }
        if (existing == 0) {
            uint64_t expected = 0;
            if (s.key_hash.compare_exchange_strong(expected, h, std::memory_order_acq_rel)) {
                s.window_start.store(now, std::memory_order_relaxed);
                s.count.store(0, std::memory_order_relaxed);
                s.blocked_until.store(0, std::memory_order_relaxed);
                target = &s;
                break;
            }
            if (expected == h) {
                target = &s;
                break;
            }
        }
        // Evict stale slot if expired
        uint32_t blk = s.blocked_until.load(std::memory_order_relaxed);
        uint32_t ws = s.window_start.load(std::memory_order_relaxed);
        if (blk <= now && (now - ws) > static_cast<uint32_t>(window_seconds)) {
            uint64_t expected = existing;
            if (s.key_hash.compare_exchange_strong(expected, h, std::memory_order_acq_rel)) {
                s.window_start.store(now, std::memory_order_relaxed);
                s.count.store(0, std::memory_order_relaxed);
                s.blocked_until.store(0, std::memory_order_relaxed);
                target = &s;
                break;
            }
        }
    }
    if (!target) return true;

    uint32_t blk_until = target->blocked_until.load(std::memory_order_relaxed);
    if (blk_until > now) {
        out_retry_after = static_cast<int>(blk_until - now);
        return false;
    }

    uint32_t ws = target->window_start.load(std::memory_order_relaxed);
    if (ws == 0 || (now - ws) >= static_cast<uint32_t>(window_seconds)) {
        target->window_start.store(now, std::memory_order_relaxed);
        target->count.store(1, std::memory_order_release);
        return true;
    }

    uint32_t cur = target->count.fetch_add(1, std::memory_order_acq_rel) + 1;
    if (cur > static_cast<uint32_t>(allowed_attempts)) {
        uint32_t until = now + static_cast<uint32_t>(block_duration);
        target->blocked_until.store(until, std::memory_order_release);
        out_retry_after = block_duration;
        return false;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Evaluator
// ---------------------------------------------------------------------------

namespace {

std::vector<std::string> collect_dir_chain(const std::string& doc_root, const std::string& file_path, int max_depth) {
    std::vector<std::string> dirs;
    std::string root = normalize_path_lexical(doc_root);
    while (root.size() > 1 && root.back() == '/') root.pop_back();
    if (root.empty()) return dirs;

    dirs.push_back(root);
    if (file_path.empty()) return dirs;

    std::string target = normalize_path_lexical(file_path);
    std::string target_dir = target;
    struct stat st{};
    if (!(::stat(target.c_str(), &st) == 0 && S_ISDIR(st.st_mode))) {
        target_dir = dir_name(target);
    }
    if (!is_path_within(target_dir, root) || target_dir == root) {
        return dirs;
    }

    std::string rel = target_dir.substr(root.size());
    std::string cur = root;
    std::stringstream ss(rel);
    std::string seg;
    int depth = 0;
    while (std::getline(ss, seg, '/') && depth < max_depth) {
        if (seg.empty()) continue;
        if (cur != "/") cur.push_back('/');
        cur += seg;
        dirs.push_back(cur);
        ++depth;
    }
    return dirs;
}

std::string lookup_setenvif_attr(const RequestContext& req, const std::string& attr) {
    std::string low = to_lower(attr);
    if (low == "request_uri") return req.uri;
    if (low == "remote_addr") return req.client_ip;
    if (low == "host") return req.host;
    if (low == "user-agent") return req.user_agent;
    if (low == "referer") return req.referer;
    if (low == "request_method") return req.method;
    if (low == "query_string") return req.query_string;
    for (const auto& kv : req.req_headers) {
        if (iequals(kv.first, attr)) return kv.second;
    }
    return "";
}

struct AuthEvalCtx {
    const RequestContext& req;
    const AuthConfig& auth;
    const std::string& vhost_root;
    const std::unordered_map<std::string, std::string>& env_map;
    bool credentials_parsed = false;
    bool creds_valid = false;
    std::string username;
    bool need_auth = false;

    void ensure_credentials() {
        if (credentials_parsed) return;
        credentials_parsed = true;
        if (!iequals(auth.auth_type, "basic")) return;
        std::string u, p;
        if (!decode_basic_auth(req.authorization, u, p)) {
            need_auth = true;
            return;
        }
        std::string allowed_root = vhost_root.empty() ? req.doc_root : vhost_root;
        std::string resolved = resolve_confined_path(auth.auth_user_file, auth.base_dir, allowed_root);
        if (!resolved.empty() && verify_htpasswd_file(resolved, u, p, allowed_root)) {
            creds_valid = true;
            username = std::move(u);
        } else {
            need_auth = true;
        }
    }
};

bool eval_authz_item(const AuthzItem& item, AuthEvalCtx& ctx) {
    switch (item.kind) {
        case AuthzItemKind::ALL_GRANTED:
            return true;
        case AuthzItemKind::ALL_DENIED:
            return false;
        case AuthzItemKind::IP:
            for (const auto& ip : item.values) {
                if (match_ip_cidr(ctx.req.client_ip, ip)) return true;
            }
            return false;
        case AuthzItemKind::NOT_IP:
            for (const auto& ip : item.values) {
                if (match_ip_cidr(ctx.req.client_ip, ip)) return false;
            }
            return true;
        case AuthzItemKind::ENV:
            for (const auto& ev : item.values) {
                if (ctx.env_map.find(ev) != ctx.env_map.end()) return true;
            }
            return false;
        case AuthzItemKind::NOT_ENV:
            for (const auto& ev : item.values) {
                if (ctx.env_map.find(ev) != ctx.env_map.end()) return false;
            }
            return true;
        case AuthzItemKind::VALID_USER:
            ctx.ensure_credentials();
            return ctx.creds_valid;
        case AuthzItemKind::USER:
            ctx.ensure_credentials();
            if (!ctx.creds_valid) return false;
            for (const auto& u : item.values) {
                if (u == ctx.username) return true;
            }
            ctx.need_auth = true;
            return false;
        case AuthzItemKind::GROUP:
            ctx.ensure_credentials();
            if (!ctx.creds_valid) return false;
            {
                std::string allowed_root = ctx.vhost_root.empty() ? ctx.req.doc_root : ctx.vhost_root;
                std::string resolved = resolve_confined_path(ctx.auth.auth_group_file, ctx.auth.base_dir, allowed_root);
                if (!resolved.empty() && verify_htgroup_file(resolved, ctx.username, item.values, allowed_root)) {
                    return true;
                }
            }
            ctx.need_auth = true;
            return false;
    }
    return false;
}

bool eval_authz_node(const std::shared_ptr<AuthzNode>& node, AuthEvalCtx& ctx, bool is_top_level) {
    if (!node) return true;
    if (node->op == AuthzGroupOp::ALL) {
        if (node->items.empty() && node->children.empty()) return false;
        for (const auto& it : node->items) {
            if (!eval_authz_item(it, ctx)) return false;
        }
        for (const auto& ch : node->children) {
            if (!eval_authz_node(ch, ctx, false)) return false;
        }
        return true;
    }
    if (node->op == AuthzGroupOp::NONE) {
        for (const auto& it : node->items) {
            if (eval_authz_item(it, ctx)) return false;
        }
        for (const auto& ch : node->children) {
            if (eval_authz_node(ch, ctx, false)) return false;
        }
        return !is_top_level; // Standalone <RequireNone> never grants on its own
    }
    // AuthzGroupOp::ANY
    // Top-level convenience: if `Require not ip` / `Require not env` appears alongside positive rules
    // without <RequireAll>, enforce negative exclusions as mandatory AND keep positive rules as OR.
    bool has_positive = false;
    bool any_positive = false;
    for (const auto& it : node->items) {
        if (is_top_level && (it.kind == AuthzItemKind::NOT_IP || it.kind == AuthzItemKind::NOT_ENV)) {
            if (!eval_authz_item(it, ctx)) return false;
        } else {
            has_positive = true;
            if (eval_authz_item(it, ctx)) any_positive = true;
        }
    }
    for (const auto& ch : node->children) {
        if (is_top_level && ch && ch->op == AuthzGroupOp::NONE) {
            if (!eval_authz_node(ch, ctx, false)) return false;
        } else {
            has_positive = true;
            if (eval_authz_node(ch, ctx, false)) any_positive = true;
        }
    }
    if (!has_positive) return false;
    return any_positive;
}

bool eval_access_block(const AccessRuleSet& blk,
                       const RequestContext& req,
                       const AuthConfig& auth,
                       const std::string& vhost_root,
                       const std::unordered_map<std::string, std::string>& env_map,
                       bool& out_need_auth) {
    out_need_auth = false;
    bool has_legacy = (blk.order != OrderMode::NONE || !blk.allow_rules.empty() || !blk.deny_rules.empty());
    bool legacy_ok = true;

    if (has_legacy) {
        bool any_allow = false;
        for (const auto& r : blk.allow_rules) {
            if (r.all || match_ip_cidr(req.client_ip, r.raw)) { any_allow = true; break; }
        }
        bool any_deny = false;
        for (const auto& r : blk.deny_rules) {
            if (r.all || match_ip_cidr(req.client_ip, r.raw)) { any_deny = true; break; }
        }
        if (blk.order == OrderMode::DENY_ALLOW) {
            legacy_ok = !any_deny || any_allow;
        } else {
            legacy_ok = any_allow && !any_deny;
        }
    }

    if (blk.has_require && blk.authz_root) {
        AuthEvalCtx ctx{req, auth, vhost_root, env_map, false, false, "", false};
        bool req_ok = eval_authz_node(blk.authz_root, ctx, true);
        if (has_legacy && blk.satisfy_any) {
            if (legacy_ok || req_ok) return true;
            out_need_auth = ctx.need_auth;
            return false;
        }
        if (has_legacy && !legacy_ok) return false;
        if (!req_ok) {
            out_need_auth = ctx.need_auth;
            return false;
        }
        return true;
    }

    return legacy_ok;
}

void assign_error_doc_outcome(int status_code, const std::vector<ErrorDocRule>& docs, EvalResult& res) {
    for (const auto& ed : docs) {
        if (ed.status == status_code) {
            if (!ed.target.empty() &&
                (ed.target[0] == '/' || ed.target.rfind("http://", 0) == 0 || ed.target.rfind("https://", 0) == 0)) {
                res.error_doc_target = ed.target;
                res.error_doc_inline.clear();
            } else {
                res.error_doc_inline = ed.target;
                res.error_doc_target.clear();
            }
            return;
        }
    }
}

} // namespace

EvalResult evaluate_request(const RequestContext& req,
                          HtaccessCache& cache,
                          int max_depth,
                          int64_t now_ms,
                          BruteForceTracker* bf_tracker,
                          time_t now_sec) {
    EvalResult res;
    auto dirs = collect_dir_chain(req.doc_root, req.file_path, max_depth);
    if (dirs.empty()) return res;

    std::string target_filename = base_name(req.file_path.empty() ? req.uri : req.file_path);
    std::string target_ext;
    {
        size_t dot = target_filename.find_last_of('.');
        if (dot != std::string::npos && dot + 1 < target_filename.size()) {
            target_ext = to_lower(target_filename.substr(dot + 1));
        }
    }

    AuthConfig effective_auth;
    std::unordered_map<std::string, std::string> env_map;
    BruteForceConfig effective_bf;
    int effective_autoindex = -1;
    std::vector<std::string> effective_dir_index;
    bool has_explicit_dir_index = false;

    for (const auto& dir : dirs) {
        auto hf = cache.get_dir_rules(dir, now_ms);
        if (!hf || !hf->exists) continue;

        if (!hf->auth.auth_type.empty()) effective_auth.auth_type = hf->auth.auth_type;
        if (!hf->auth.auth_name.empty()) effective_auth.auth_name = hf->auth.auth_name;
        if (!hf->auth.auth_user_file.empty()) {
            effective_auth.auth_user_file = hf->auth.auth_user_file;
            effective_auth.base_dir = hf->dir_path;
        }
        if (!hf->auth.auth_group_file.empty()) {
            effective_auth.auth_group_file = hf->auth.auth_group_file;
            if (effective_auth.base_dir.empty()) effective_auth.base_dir = hf->dir_path;
        }

        if (hf->autoindex != -1) effective_autoindex = hf->autoindex;
        if (!hf->directory_index.empty()) {
            effective_dir_index = hf->directory_index;
            has_explicit_dir_index = true;
        }

        for (const auto& bf : hf->brute_force_rules) {
            if (!match_file_context(target_filename, bf.file_pattern, bf.file_is_regex, bf.file_re)) {
                continue;
            }
            if (bf.has_enabled) effective_bf.enabled = bf.enabled;
            effective_bf.allowed_attempts = bf.allowed_attempts;
            effective_bf.window_seconds = bf.window_seconds;
            effective_bf.block_duration = bf.block_duration;
            effective_bf.action_status = bf.action_status;
            effective_bf.method = bf.method;
            effective_bf.file_pattern = bf.file_pattern;
            effective_bf.file_is_regex = bf.file_is_regex;
            effective_bf.file_re = bf.file_re;
            if (!bf.protected_paths.empty()) effective_bf.protected_paths = bf.protected_paths;
            for (const auto& wl : bf.whitelist_ips) effective_bf.whitelist_ips.push_back(wl);
        }

        // Environment variables (with optional <Files>/<FilesMatch> scoping)
        for (const auto& sr : hf->setenvs) {
            if (!match_file_context(target_filename, sr.file_match, sr.file_match_regex, sr.file_re)) {
                continue;
            }
            if (sr.unset) env_map.erase(sr.key);
            else env_map[sr.key] = sr.value;
            res.env_ops.push_back(sr);
        }
        for (const auto& sir : hf->setenvifs) {
            std::string val = lookup_setenvif_attr(req, sir.attribute);
            if (sir.re && sir.re->match(val)) {
                for (const auto& sr : sir.actions) {
                    if (sr.unset) env_map.erase(sr.key);
                    else env_map[sr.key] = sr.value;
                    res.env_ops.push_back(sr);
                }
            }
        }

        // ErrorDocument inheritance
        for (const auto& ed : hf->error_docs) {
            bool replaced = false;
            for (auto& existing : res.error_docs) {
                if (existing.status == ed.status) {
                    existing.target = ed.target;
                    replaced = true;
                    break;
                }
            }
            if (!replaced) res.error_docs.push_back(ed);
        }

        // Access control & Basic Auth
        for (const auto& blk : hf->access_blocks) {
            if (!match_file_context(target_filename, blk.file_pattern, blk.file_is_regex, blk.file_re)) {
                continue;
            }
            if (!match_method_limit(req.method, blk.has_method_limit, blk.limit_except, blk.methods)) {
                continue;
            }
            bool need_auth = false;
            if (!eval_access_block(blk, req, effective_auth, req.vhost_root, env_map, need_auth)) {
                res.denied = true;
                res.status_code = need_auth ? 401 : 403;
                if (need_auth) {
                    std::string realm = effective_auth.auth_name.empty() ? "Protected Area" : effective_auth.auth_name;
                    res.www_authenticate = "Basic realm=\"" + realm + "\"";
                }
                assign_error_doc_outcome(res.status_code, res.error_docs, res);
                return res;
            }
        }

        // Redirects
        for (const auto& rr : hf->redirects) {
            if (rr.is_regex) {
                std::vector<std::string> groups;
                if (rr.re && rr.re->match_groups(req.uri, groups)) {
                    res.denied = true;
                    res.status_code = rr.status;
                    if (rr.status != 410) {
                        res.redirect_location = substitute_backrefs(rr.target, groups);
                    }
                    return res;
                }
            } else {
                if (req.uri == rr.pattern ||
                    (starts_with(req.uri, rr.pattern) &&
                     (rr.pattern.back() == '/' || req.uri[rr.pattern.size()] == '/'))) {
                    res.denied = true;
                    res.status_code = rr.status;
                    if (rr.status != 410) {
                        std::string suffix = req.uri.substr(rr.pattern.size());
                        if (!suffix.empty() && !rr.target.empty() && rr.target.back() == '/' && suffix.front() == '/') {
                            suffix.erase(0, 1);
                        }
                        res.redirect_location = rr.target + suffix;
                    }
                    return res;
                }
            }
        }

        // AddType / ForceType
        for (const auto& at : hf->add_types) {
            if (!target_ext.empty() && target_ext == at.extension) {
                res.force_mime_type = at.mime_type;
            }
        }
        for (const auto& ft : hf->force_types) {
            if (!match_file_context(target_filename, ft.file_match, ft.file_match_regex, ft.file_re)) {
                continue;
            }
            if (iequals(ft.mime_type, "none")) res.force_mime_type.clear();
            else res.force_mime_type = ft.mime_type;
        }

        // Headers
        for (const auto& hr : hf->headers) {
            if (!match_file_context(target_filename, hr.file_match, hr.file_match_regex, hr.file_re)) {
                continue;
            }
            if (!hr.env_var.empty()) {
                bool has_env = (env_map.find(hr.env_var) != env_map.end());
                if (hr.env_negated ? has_env : !has_env) continue;
            }
            if (hr.is_request) res.req_header_ops.push_back(hr);
            else res.resp_header_ops.push_back(hr);
        }

        // Expires (with optional <Files>/<FilesMatch> scoping)
        if (hf->expires_active != -1) res.expires_active = hf->expires_active;
        for (const auto& er : hf->expires_rules) {
            if (!match_file_context(target_filename, er.file_match, er.file_match_regex, er.file_re)) {
                continue;
            }
            if (er.is_default) {
                res.has_expires_default = true;
                res.expires_default_seconds = er.seconds;
            } else {
                res.expires_by_type.push_back(er);
            }
        }

        // PHP directives
        for (const auto& pd : hf->php_directives) {
            res.php_directives.push_back(pd);
        }
    }

    // Brute Force Protection evaluation (with BruteForceWhitelist exemption)
    if (bf_tracker && effective_bf.enabled) {
        bool whitelisted = false;
        for (const auto& wl : effective_bf.whitelist_ips) {
            if (wl.all || match_ip_cidr(req.client_ip, wl.raw)) {
                whitelisted = true;
                break;
            }
        }
        if (!whitelisted) {
            std::string req_m = to_upper(req.method.empty() ? "GET" : req.method);
            bool method_matches = (effective_bf.method == "ALL" || effective_bf.method == req_m);
            if (method_matches && match_protected_path(effective_bf, req.uri, target_filename)) {
                int retry_after = 0;
                std::string scope = req.vhost_root.empty() ? req.doc_root : req.vhost_root;
                if (!bf_tracker->check_and_record(scope, req.client_ip,
                                                  effective_bf.allowed_attempts,
                                                  effective_bf.window_seconds,
                                                  effective_bf.block_duration,
                                                  now_sec, retry_after)) {
                    res.denied = true;
                    res.status_code = effective_bf.action_status;
                    res.retry_after = retry_after;
                    assign_error_doc_outcome(res.status_code, res.error_docs, res);
                    return res;
                }
            }
        }
    }

    // DirectoryIndex & Options -Indexes / ErrorDocument 404
    if (!req.file_path.empty()) {
        struct stat target_st{};
        if (::stat(req.file_path.c_str(), &target_st) == 0) {
            if (S_ISDIR(target_st.st_mode)) {
                std::vector<std::string> candidates = has_explicit_dir_index
                    ? effective_dir_index
                    : std::vector<std::string>{"index.php", "index.html", "index.htm"};
                std::string found_idx;
                for (const auto& idx_name : candidates) {
                    if (idx_name.empty() || idx_name.find("..") != std::string::npos) continue;
                    std::string p = req.file_path;
                    if (p.back() != '/') p.push_back('/');
                    p += idx_name;
                    struct stat ist{};
                    if (::stat(p.c_str(), &ist) == 0 && S_ISREG(ist.st_mode)) {
                        found_idx = idx_name;
                        break;
                    }
                }
                if (!found_idx.empty()) {
                    if (has_explicit_dir_index) {
                        std::string u = req.uri.empty() ? "/" : req.uri;
                        if (u.back() != '/') u.push_back('/');
                        res.rewrite_uri = u + found_idx;
                    }
                } else if (effective_autoindex == 0) {
                    res.denied = true;
                    res.status_code = 403;
                    assign_error_doc_outcome(403, res.error_docs, res);
                    return res;
                }
            }
        } else if (!res.error_docs.empty() && req.uri != "/") {
            for (const auto& ed : res.error_docs) {
                if (ed.status == 404 && ed.target != req.uri) {
                    res.denied = true;
                    res.status_code = 404;
                    assign_error_doc_outcome(404, res.error_docs, res);
                    return res;
                }
            }
        }
    }

    return res;
}

} // namespace w3p
