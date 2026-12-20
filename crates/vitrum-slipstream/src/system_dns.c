#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <resolv.h>

/// Reads the current system DNS resolvers via libresolv (`res_ninit` + `res_getservers`)
/// and writes a JSON array of `"ip:port"` / `"[ipv6]:port"` strings into `out_buf`.
/// Returns the number of servers found, or -1 on error.
int32_t vitrum_c_system_dns(char *out_buf, size_t out_len) {
    if (!out_buf || out_len < 4) return -1;
    out_buf[0] = '[';
    out_buf[1] = ']';
    out_buf[2] = '\0';

    res_state state = (res_state)calloc(1, sizeof(struct __res_state));
    if (!state) return -1;

    if (res_ninit(state) != 0) {
        free(state);
        return 0;
    }

    union res_sockaddr_union servers[16];
    memset(servers, 0, sizeof(servers));
    int count = res_getservers(state, servers, 16);
    res_ndestroy(state);
    free(state);

    if (count <= 0) return 0;

    size_t pos = 1;
    int written = 0;
    for (int i = 0; i < count && i < 16; i++) {
        char ip[INET6_ADDRSTRLEN];
        char item[INET6_ADDRSTRLEN + 16];
        int family = servers[i].sin.sin_family;
        if (family == AF_INET) {
            if (!inet_ntop(AF_INET, &servers[i].sin.sin_addr, ip, sizeof(ip))) continue;
            uint16_t port = ntohs(servers[i].sin.sin_port);
            if (port == 0) port = 53;
            snprintf(item, sizeof(item), "\"%s:%u\"", ip, (unsigned)port);
        } else if (family == AF_INET6) {
            if (!inet_ntop(AF_INET6, &servers[i].sin6.sin6_addr, ip, sizeof(ip))) continue;
            uint16_t port = ntohs(servers[i].sin6.sin6_port);
            if (port == 0) port = 53;
            snprintf(item, sizeof(item), "\"[%s]:%u\"", ip, (unsigned)port);
        } else {
            continue;
        }
        size_t need = strlen(item) + (written > 0 ? 1 : 0) + 2;
        if (pos + need >= out_len) break;
        if (written > 0) out_buf[pos++] = ',';
        memcpy(out_buf + pos, item, strlen(item));
        pos += strlen(item);
        written++;
    }
    out_buf[pos++] = ']';
    out_buf[pos] = '\0';
    return written;
}
#elif !defined(_WIN32)
#include <arpa/inet.h>

/// Reads system DNS resolvers from `/etc/resolv.conf` on Linux/POSIX platforms.
int32_t vitrum_c_system_dns(char *out_buf, size_t out_len) {
    if (!out_buf || out_len < 4) return -1;
    out_buf[0] = '[';
    out_buf[1] = ']';
    out_buf[2] = '\0';

    FILE *fp = fopen("/etc/resolv.conf", "r");
    if (!fp) return 0;

    size_t pos = 1;
    int written = 0;
    char line[256];
    while (fgets(line, sizeof(line), fp) && written < 16) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "nameserver", 10) != 0) continue;
        p += 10;
        if (*p != ' ' && *p != '\t') continue;
        while (*p == ' ' || *p == '\t') p++;
        char *end = p;
        while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n' && *end != '#') {
            end++;
        }
        *end = '\0';
        if (*p == '\0') continue;

        struct in_addr v4;
        struct in6_addr v6;
        char item[INET6_ADDRSTRLEN + 16];
        if (inet_pton(AF_INET, p, &v4) == 1) {
            snprintf(item, sizeof(item), "\"%s:53\"", p);
        } else if (inet_pton(AF_INET6, p, &v6) == 1) {
            snprintf(item, sizeof(item), "\"[%s]:53\"", p);
        } else {
            continue;
        }
        size_t need = strlen(item) + (written > 0 ? 1 : 0) + 2;
        if (pos + need >= out_len) break;
        if (written > 0) out_buf[pos++] = ',';
        memcpy(out_buf + pos, item, strlen(item));
        pos += strlen(item);
        written++;
    }
    fclose(fp);
    out_buf[pos++] = ']';
    out_buf[pos] = '\0';
    return written;
}
#else
int32_t vitrum_c_system_dns(char *out_buf, size_t out_len) {
    if (!out_buf || out_len < 4) return -1;
    out_buf[0] = '[';
    out_buf[1] = ']';
    out_buf[2] = '\0';
    return 0;
}
#endif
