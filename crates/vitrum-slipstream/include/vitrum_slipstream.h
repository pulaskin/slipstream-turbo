#ifndef VITRUM_SLIPSTREAM_H
#define VITRUM_SLIPSTREAM_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/// Starts a pool of slipstream-client sessions on a single background thread
/// (single-threaded Tokio runtime with LocalSet).
/// `config_json` is a UTF-8 JSON object:
/// {
///   "domain": "t.example.com",
///   "secondaryDomain": "t2.example.com",   // optional: IPv6 Multi-NS companion zone for 1.6-2x DL boost
///   "resolvers": [{"address": "10.0.0.1:53", "authoritative": false, "priority": true}],
///   "listenHost": "127.0.0.1",
///   "listenPort": 0,                       // 0 = OS-assigned ephemeral ports
///   "poolSize": 16,                        // max sessions; auto-capped per transport tier
///   "congestionControl": "dcubic",         // recommended ("dcubic" enables per-transport profiles 0..4)
///   "certPem": "-----BEGIN CERTIFICATE-----...", // optional pinned server cert PEM
///   "keepAliveMs": 400,
///   "batterySaver": false,                 // optional: aggressive standby on mobile
///   "standbyIdleSecs": 45,                 // optional: pause keepalive polling after N idle seconds
///   "logPath": "/path/to/tunnel.log"       // optional
/// }
/// Returns a heap-allocated UTF-8 JSON string (must be freed via `vitrum_slipstream_free`):
/// {"ok": true, "handle": 1, "port": 54321, "ports": [54321, 54322, ...]}
/// or {"ok": false, "error": "..."}
char *vitrum_slipstream_start(const char *config_json);

/// Gracefully stops the slipstream-client pool identified by `handle` and waits for thread exit.
void vitrum_slipstream_stop(uint64_t handle);

/// Returns 1 if the pool is running, 0 otherwise.
int32_t vitrum_slipstream_is_running(uint64_t handle);

/// Returns a heap-allocated UTF-8 JSON array of current system DNS servers
/// (e.g. ["10.0.0.1:53"]), via libresolv (Apple) or /etc/resolv.conf (Linux).
/// Free with `vitrum_slipstream_free`.
char *vitrum_slipstream_system_dns(void);

/// Frees a string returned by `vitrum_slipstream_start` or `vitrum_slipstream_system_dns`.
void vitrum_slipstream_free(char *ptr);

#ifdef __cplusplus
}
#endif

#endif
