/*
 * http_server.c — HTTP (:80) and HTTPS (:443) request dispatcher.
 *
 * Dispatch order:
 *   1. dwc.dl.playstation.net — /info.json returns the bundled update JWT
 *      (200); all other paths return 403 so firmware packages cannot download.
 *   2. telemetry-web.api.playstation.com — returns 200 {"status":"OK"}.
 *   3. ca.account.sony.com — returns 400 invalid_grant.
 *   4. Connectivity probe hosts (and /generate_204, /gen_204) — 204.
 *   5. /launcher.apk — serves the optional launcher flash partition (or 404).
 *   6. Host == device IP — plain-text status page at http://192.168.4.1/.
 *   7. www.playstation.com — serves embedded static assets and index.html
 *      (substituting {{CLIENT}} with the client IP).
 *   8. Anything else — bare 204.
 */
#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_log.h"
#include "esp_system.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"

#include "http_server.h"
#include "apk_store.h"
#include "pspp_cfg.h"
#include "web_content.h"

static const char *TAG = "http";

/* Report/beacon paths answered with bare 204. */
static const char *const CHEAP_PATHS[] = {
    "/_beacon", "/_hb", "/_report", "/favicon.ico",
};

/* Android connectivity-check hosts. www.google.com is matched by probe path. */
static const char *const PROBE_HOSTS[] = {
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "connectivitycheck.gstatic.cn",
    "clients3.google.com",
};

/* Unknown static asset extensions return 404 rather than index.html. */
static const char *const ASSET_SUFFIXES[] = {
    ".js", ".css", ".json", ".wasm", ".png", ".webp", ".svg", ".txt",
};

static bool in_set(const char *const *set, size_t n, const char *s)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(set[i], s) == 0) {
            return true;
        }
    }
    return false;
}

static bool ends_with(const char *s, const char *suffix)
{
    size_t ls = strlen(s), lf = strlen(suffix);
    return ls >= lf && strcmp(s + ls - lf, suffix) == 0;
}

static bool starts_with(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

/* First occurrence of needle in haystack[0..h_len), or NULL.
 * (memmem would do, but this keeps us independent of newlib extensions.) */
static const void *find_bytes(const void *haystack, size_t h_len,
                              const void *needle, size_t n_len)
{
    if (n_len > h_len || n_len == 0) {
        return NULL;
    }
    const uint8_t *h = (const uint8_t *)haystack;
    const uint8_t *n = (const uint8_t *)needle;
    for (size_t i = 0; i + n_len <= h_len; i++) {
        if (memcmp(h + i, n, n_len) == 0) {
            return h + i;
        }
    }
    return NULL;
}

/* Lowercase in place, strip a trailing dot and a :port suffix. */
static void normalize_host(char *h)
{
    for (char *p = h; *p; p++) {
        *p = (char)tolower((unsigned char)*p);
    }
    size_t n = strlen(h);
    if (n && h[n - 1] == '.') {
        h[n - 1] = '\0';
    }
    /* IPv6 literals are not expected from the Portal; a bare ':' means port. */
    char *colon = strchr(h, ':');
    if (colon && h[0] != '[') {
        *colon = '\0';
    }
}

static bool is_probe_path(const char *path)
{
    return starts_with(path, "/generate_204") || starts_with(path, "/gen_204");
}

/* esp_http_server has no method-name helper; the old inline
 * HEAD?-GET ternary mislabeled POSTs, and the telemetry sink is POST-only. */
static const char *method_name(int method)
{
    switch (method) {
    case HTTP_GET:    return "GET";
    case HTTP_HEAD:   return "HEAD";
    case HTTP_POST:   return "POST";
    case HTTP_PUT:    return "PUT";
    case HTTP_DELETE: return "DELETE";
    default:          return "?";
    }
}

/* Client IP for the {{CLIENT}} token, via the session's TCP socket. */
static void client_ip(httpd_req_t *req, char *out, size_t out_len)
{
    out[0] = '\0';
    int fd = httpd_req_to_sockfd(req);
    if (fd < 0) {
        return;
    }
    struct sockaddr_in addr;
    socklen_t al = sizeof(addr);
    if (getpeername(fd, (struct sockaddr *)&addr, &al) == 0) {
        inet_ntop(AF_INET, &addr.sin_addr, out, out_len);
    }
}

static esp_err_t send_empty(httpd_req_t *req, const char *status)
{
    httpd_resp_set_status(req, status);
    httpd_resp_set_hdr(req, "Cache-Control", "no-store, max-age=0");
    return httpd_resp_send(req, NULL, 0);
}

static esp_err_t send_204(httpd_req_t *req)
{
    return send_empty(req, "204 No Content");
}

static esp_err_t send_403(httpd_req_t *req)
{
    return send_empty(req, "403 Forbidden");
}

/* The update host: forged offer or the 403 wall. Never forwards. */
static esp_err_t handle_update_host(httpd_req_t *req, const char *path)
{
    if (ends_with(path, "/info.json")) {
        httpd_resp_set_type(req, "application/json");
        httpd_resp_set_hdr(req, "Cache-Control", "no-store");
        ESP_LOGI(TAG, "forge update -> %s%s", PSPP_HOST_UPDATE, path);
        return httpd_resp_send(req, (const char *)update_jwt, update_jwt_len);
    }
    ESP_LOGW(TAG, "update host refused -> %s%s", PSPP_HOST_UPDATE, path);
    return send_403(req);
}

/* Telemetry publish reply. */
static const char TELEMETRY_OK_BODY[] = "{\"status\":\"OK\"}";

/* Consume the request body before answering so keep-alive sockets stay synced. */
static void drain_request_body(httpd_req_t *req)
{
    char len_buf[24] = {0};
    if (httpd_req_get_hdr_value_str(req, "Content-Length", len_buf,
                                    sizeof(len_buf)) != ESP_OK) {
        return;
    }
    size_t remaining = (size_t)atol(len_buf);
    char scratch[256];
    while (remaining > 0) {
        size_t chunk = remaining < sizeof(scratch) ? remaining : sizeof(scratch);
        int n = httpd_req_recv(req, scratch, (int)chunk);
        if (n <= 0) {
            break;
        }
        remaining -= (size_t)n;
    }
}

/* telemetry-web.api.playstation.com: reply 200 {"status":"OK"}. */
static esp_err_t handle_telemetry_host(httpd_req_t *req)
{
    drain_request_body(req);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    ESP_LOGD(TAG, "telemetry -> %s %s", method_name(req->method), req->uri);
    return httpd_resp_send(req, TELEMETRY_OK_BODY,
                           (int)(sizeof(TELEMETRY_OK_BODY) - 1));
}

/* ca.account.sony.com: reply with a standard 400 invalid_grant JSON body. */
static const char SSO_REFUSED[] =
    "{\"error\":\"invalid_grant\",\"error_description\":\"Invalid refresh "
    "token\",\"error_code\":4159,\"error_uri\":\"https://auth.api."
    "sonyentertainmentnetwork.com/openapi/docs\"}";

static esp_err_t handle_sso_host(httpd_req_t *req)
{
    drain_request_body(req);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_status(req, "400 Bad Request");
    ESP_LOGD(TAG, "sso -> %s %s%s", method_name(req->method),
             PSPP_HOST_SSO, req->uri);
    return httpd_resp_send(req, SSO_REFUSED, (int)(sizeof(SSO_REFUSED) - 1));
}

static esp_err_t handle_launcher_apk(httpd_req_t *req)
{
    if (!apk_store_present()) {
        ESP_LOGW(TAG, "asset 404 -> %s (launcher not flashed)", PSPP_APK_PATH);
        httpd_resp_set_status(req, "404 Not Found");
        return httpd_resp_send(req, NULL, 0);
    }
    size_t len = apk_store_size();
    httpd_resp_set_type(req, "application/vnd.android.package-archive");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store, max-age=0");
    ESP_LOGI(TAG, "asset -> %s (%u B)", PSPP_APK_PATH, (unsigned)len);
    return httpd_resp_send(req, (const char *)apk_store_data(), len);
}

static void handle_status_page(httpd_req_t *req)
{
    char buf[256];
    int n = snprintf(buf, sizeof(buf),
                     "PS Portal jailbreak device (%s)\n"
                     "AP: %s\n"
                     "Firmware built: %s %s\n"
                     "Launcher APK: %s\n",
                     CONFIG_IDF_TARGET,
                     CONFIG_PSPP_AP_SSID, __DATE__, __TIME__,
                     apk_store_present() ? "http://" PSPP_GW_IP PSPP_APK_PATH
                                         : "not flashed (rebuild with --apk or --fw73 --apk)");
    if (n < 0 || (size_t)n >= sizeof(buf)) {
        n = sizeof(buf) - 1;
    }
    httpd_resp_set_type(req, "text/plain; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store, max-age=0");
    httpd_resp_send(req, buf, n);
}

/* Log the stage tag/message a page reports via /_report?t=...&m=... so a
 * hang on the Portal can be located from the serial log (last stage wins).
 * Messages are capped by the page at 400 chars; the raw query is fine here. */
static void log_report_query(httpd_req_t *req)
{
    const char *q = strchr(req->uri, '?');
    ESP_LOGI(TAG, "report %s", q ? q + 1 : "(no query)");
}

/* /rb and /ua: diagnostic exfil sink used by the 7.3.0 chain (the Portal
 * posts rb.log / rc_out.txt here with wget). Drain the body so keep-alive
 * stays synced, log the size and a sanitized preview, then answer 200.
 * Nothing is stored: the serial log is the diagnostic channel. */
static esp_err_t handle_exfil(httpd_req_t *req, const char *path)
{
    char len_buf[24] = {0};
    size_t remaining = 0;
    if (httpd_req_get_hdr_value_str(req, "Content-Length", len_buf,
                                    sizeof(len_buf)) == ESP_OK) {
        remaining = (size_t)atol(len_buf);
    }
    /* Keep up to 1 KiB of sanitized text (pm install output can be a multi-line
     * Java error) and log it in 320-char lines so nothing is truncated by the
     * serial logger. Allocated per request: both httpd and https tasks call
     * this handler. */
    enum { EXFIL_PREVIEW_MAX = 1024, EXFIL_LINE = 320 };
    char *preview = malloc(EXFIL_PREVIEW_MAX + 1);
    size_t kept = 0, total = 0;
    char scratch[256];
    while (remaining > 0) {
        size_t chunk = remaining < sizeof(scratch) ? remaining : sizeof(scratch);
        int n = httpd_req_recv(req, scratch, (int)chunk);
        if (n <= 0) {
            break;
        }
        total += (size_t)n;
        remaining -= (size_t)n;
        if (preview && kept < EXFIL_PREVIEW_MAX) {
            size_t room = EXFIL_PREVIEW_MAX - kept;
            size_t take = (size_t)n < room ? (size_t)n : room;
            for (size_t i = 0; i < take; i++) {
                unsigned char c = (unsigned char)scratch[i];
                preview[kept++] = (c >= 32 && c < 127) ? (char)c : '.';
            }
        }
    }
    if (preview) {
        preview[kept] = '\0';
        if (kept == 0) {
            ESP_LOGI(TAG, "exfil %s %uB: (empty)", path, (unsigned)total);
        }
        for (size_t off = 0; off < kept; off += EXFIL_LINE) {
            char line[EXFIL_LINE + 1];
            size_t n = kept - off < EXFIL_LINE ? kept - off : EXFIL_LINE;
            memcpy(line, preview + off, n);
            line[n] = '\0';
            ESP_LOGI(TAG, "exfil %s%s%uB: %s", path, off ? "+" : "",
                     (unsigned)total, line);
        }
        free(preview);
    } else {
        ESP_LOGW(TAG, "exfil %s %uB: (preview alloc failed)", path,
                 (unsigned)total);
    }
    return send_empty(req, "200 OK");
}

/* www.playstation.com: the exploit page and its assets. */
static esp_err_t handle_page_host(httpd_req_t *req, const char *path)
{
    bool head = (req->method == HTTP_HEAD);

    if (in_set(CHEAP_PATHS, sizeof(CHEAP_PATHS) / sizeof(CHEAP_PATHS[0]), path)) {
        drain_request_body(req);
        if (strcmp(path, "/_report") == 0) {
            log_report_query(req);
        } else {
            ESP_LOGD(TAG, "report -> %s%s", PSPP_HOST_PAGE, path);
        }
        return send_204(req);
    }

    /* Embedded assets, exact path match (query already stripped). */
    for (size_t i = 0; i < web_files_count; i++) {
        if (strcmp(web_files[i].path, path) == 0) {
            httpd_resp_set_type(req, web_files[i].mime);
            httpd_resp_set_hdr(req, "Cache-Control", "no-store, max-age=0");
            ESP_LOGD(TAG, "asset -> %s%s (%u B)", PSPP_HOST_PAGE, path,
                     (unsigned)web_files[i].len);
            if (head) {
                return httpd_resp_send(req, NULL, 0);
            }
            return httpd_resp_send(req, (const char *)web_files[i].data,
                                   web_files[i].len);
        }
    }

    /* A request for an asset we do not have must 404, not receive the page:
     * an HTML body served as JavaScript is a parse error with no signal. */
    for (size_t i = 0; i < sizeof(ASSET_SUFFIXES) / sizeof(ASSET_SUFFIXES[0]); i++) {
        if (ends_with(path, ASSET_SUFFIXES[i])) {
            ESP_LOGD(TAG, "asset 404 -> %s%s", PSPP_HOST_PAGE, path);
            httpd_resp_set_status(req, "404 Not Found");
            httpd_resp_set_hdr(req, "Cache-Control", "no-store, max-age=0");
            return httpd_resp_send(req, NULL, 0);
        }
    }

    /* The page itself: index.html with {{CLIENT}} -> client IP. */
    const web_file_t *index = NULL;
    for (size_t i = 0; i < web_files_count; i++) {
        if (strcmp(web_files[i].path, "/") == 0) {
            index = &web_files[i];
            break;
        }
    }
    if (!index) {
        ESP_LOGE(TAG, "index.html missing from embedded web content");
        httpd_resp_set_status(req, "500 Internal Server Error");
        return httpd_resp_send(req, NULL, 0);
    }

    char ip[16] = "?";
    client_ip(req, ip, sizeof(ip));

    /* Render {{CLIENT}} -> client IP. Allocate per-request so HTTP (:80) and
     * HTTPS (:443) tasks never race on a shared buffer on dual-core ESP32. */
    static const char token[] = "{{CLIENT}}";
    const size_t tk = sizeof(token) - 1;
    const uint8_t *hit = find_bytes(index->data, index->len, token, tk);
    if (hit) {
        size_t pre = (size_t)(hit - index->data);
        size_t ip_len = strlen(ip);
        size_t post = index->len - pre - tk;
        size_t total = pre + ip_len + post;
        char *rendered = malloc(total + 1);
        if (rendered) {
            memcpy(rendered, index->data, pre);
            memcpy(rendered + pre, ip, ip_len);
            memcpy(rendered + pre + ip_len, hit + tk, post);
            rendered[total] = '\0';
            ESP_LOGI(TAG, "static page -> %s %s%s (client %s)",
                     req->method == HTTP_HEAD ? "HEAD" : "GET",
                     PSPP_HOST_PAGE, path, ip);
            httpd_resp_set_type(req, "text/html; charset=utf-8");
            httpd_resp_set_hdr(req, "Cache-Control", "no-store, max-age=0");
            esp_err_t res = head
                ? httpd_resp_send(req, NULL, 0)
                : httpd_resp_send(req, rendered, total);
            free(rendered);
            return res;
        }
        ESP_LOGW(TAG, "render buffer alloc failed; serving template raw");
    }

    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store, max-age=0");
    ESP_LOGI(TAG, "static page -> %s %s%s (client %s)",
             req->method == HTTP_HEAD ? "HEAD" : "GET", PSPP_HOST_PAGE, path, ip);
    if (head) {
        return httpd_resp_send(req, NULL, 0);
    }
    return httpd_resp_send(req, (const char *)index->data, index->len);
}

static esp_err_t dispatch(httpd_req_t *req)
{
    char host[128] = {0};
    httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host));
    normalize_host(host);

    /* Strip query string and fragment before checking path buffer size so
     * long OAuth/WebView query strings never trigger 414 URI Too Long. */
    char path[512];
    size_t plen = strcspn(req->uri, "?#");
    if (plen >= sizeof(path)) {
        httpd_resp_set_status(req, "414 URI Too Long");
        return httpd_resp_send(req, NULL, 0);
    }
    memcpy(path, req->uri, plen);
    path[plen] = '\0';

    ESP_LOGI(TAG, "%s %s%s via=%s", method_name(req->method), host, path,
             req->user_ctx ? "tls" : "tcp");

    if (strcmp(host, PSPP_HOST_UPDATE) == 0) {
        return handle_update_host(req, path);
    }

    if (strcmp(host, PSPP_HOST_TELEMETRY) == 0) {
        return handle_telemetry_host(req);
    }

    if (strcmp(host, PSPP_HOST_SSO) == 0) {
        return handle_sso_host(req);
    }

    if (in_set(PROBE_HOSTS, sizeof(PROBE_HOSTS) / sizeof(PROBE_HOSTS[0]), host)) {
        ESP_LOGD(TAG, "204 -> %s %s%s", method_name(req->method), host, path);
        return send_204(req);
    }

    if (strcmp(path, PSPP_APK_PATH) == 0) {
        return handle_launcher_apk(req);
    }

    /* Diagnostic exfil from the 7.3.0 chain (wget --post-file to /rb). */
    if (strcmp(path, "/rb") == 0 || strcmp(path, "/ua") == 0) {
        return handle_exfil(req, path);
    }

    if (strcmp(host, PSPP_GW_IP) == 0) {
        handle_status_page(req);
        return ESP_OK;
    }

    if (strcmp(host, PSPP_HOST_PAGE) == 0) {
        return handle_page_host(req, path);
    }

    /* Probe paths on any other host still get the honest-looking 204. */
    if (is_probe_path(path)) {
        return send_204(req);
    }

    /* Everything else: empty success. See the file header for why not HTML. */
    return send_204(req);
}

/* Catch-all: dispatch() does all routing itself (Host + path). Note the
 * star-slash URI template only matches with the wildcard matcher —
 * esp_http_server defaults to exact-string matching
 * (httpd_uri_match_simple), under which this handler would never fire
 * and every request would 404. */
static const httpd_uri_t CATCH_ALL = {
    .uri = "/*",
    .method = HTTP_ANY,
    .handler = dispatch,
    .user_ctx = NULL,
};

/* Identical handler, tagged for the TLS listener so dispatch() can log
 * which transport a request arrived on. */
static const httpd_uri_t CATCH_ALL_TLS = {
    .uri = "/*",
    .method = HTTP_ANY,
    .handler = dispatch,
    .user_ctx = (void *)1,
};

void http_server_start(void)
{
    /* --- Plain HTTP :80 -------------------------------------------------- */
    httpd_config_t http_cfg = HTTPD_DEFAULT_CONFIG();
    http_cfg.server_port = 80;
    http_cfg.max_open_sockets = 4;
    http_cfg.lru_purge_enable = true;
    http_cfg.uri_match_fn = httpd_uri_match_wildcard;
    httpd_handle_t http = NULL;
    ESP_ERROR_CHECK(httpd_start(&http, &http_cfg));
    ESP_ERROR_CHECK(httpd_register_uri_handler(http, &CATCH_ALL));

    /* --- TLS :443 ---------------------------------------------------------
     * One leaf whose SANs cover every intercepted hostname; the PEM carries
     * leaf + eMudhra intermediate + cross-signed emSign root so the client
     * can build a chain to the emSign ECC Root CA - G3 already trusted by
     * the Portal. No ALPN: HTTP/1.1 only, which every client here supports.
     * ~40 kB RAM per active SSL socket on a ~150 kB heap, so 3 client sockets
     * is the RAM-safe ceiling; the global lwIP socket table is raised in
     * sdkconfig.defaults so these plus the HTTP server's 4 and the per-instance
     * internals (3 each) all fit without ENFILE. */
    httpd_ssl_config_t ssl_cfg = HTTPD_SSL_CONFIG_DEFAULT();
    ssl_cfg.httpd.server_port = 443;
    ssl_cfg.httpd.max_open_sockets = 3;
    ssl_cfg.httpd.lru_purge_enable = true;
    ssl_cfg.httpd.uri_match_fn = httpd_uri_match_wildcard;
    ssl_cfg.servercert = (const uint8_t *)tls_cert_pem;
    ssl_cfg.servercert_len = tls_cert_pem_len;
    ssl_cfg.prvtkey_pem = (const uint8_t *)tls_key_pem;
    ssl_cfg.prvtkey_len = tls_key_pem_len;
    ssl_cfg.tls_handshake_timeout_ms = 10000;

    httpd_handle_t https = NULL;
    ESP_ERROR_CHECK(httpd_ssl_start(&https, &ssl_cfg));
    ESP_ERROR_CHECK(httpd_register_uri_handler(https, &CATCH_ALL_TLS));

    ESP_LOGI(TAG, "http :80 + https :443 up");
    ESP_LOGI(TAG, "free heap after servers: %lu bytes",
             (unsigned long)esp_get_free_heap_size());
}
