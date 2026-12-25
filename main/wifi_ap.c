/*
 * wifi_ap.c — standalone SoftAP, no upstream, no bridge.
 *
 * The Portal joins this AP; every DNS name resolves to the device
 * (dns_server.c) and every service is local. There is deliberately no
 * station mode / WiFi bridge: the verified jailbreak chain only needs the
 * device to answer for dwc.dl.playstation.net and www.playstation.com, and
 * an isolated AP keeps the whole interaction offline (except QUIC/UDP-443,
 * which simply fails — see README "Limits").
 */
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"

#include "wifi_ap.h"
#include "pspp_cfg.h"

static const char *TAG = "wifi_ap";

#define WIFI_CONNECTED_BIT BIT0

static EventGroupHandle_t s_wifi_events;
static int s_ap_started = 0;

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_AP_START) {
        s_ap_started = 1;
        xEventGroupSetBits(s_wifi_events, WIFI_CONNECTED_BIT);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STACONNECTED) {
        wifi_event_ap_staconnected_t *e = (wifi_event_ap_staconnected_t *)data;
        ESP_LOGI(TAG, "client joined: " MACSTR " (aid %d)",
                 MAC2STR(e->mac), e->aid);
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_AP_STADISCONNECTED) {
        wifi_event_ap_stadisconnected_t *e = (wifi_event_ap_stadisconnected_t *)data;
        ESP_LOGI(TAG, "client left: " MACSTR, MAC2STR(e->mac));
    }
}

static void nvs_initOrFail(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
}

void wifi_ap_start(void)
{
    nvs_initOrFail();

    s_wifi_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    /* Creates the ap netif with its default 192.168.4.1/24 address and
     * starts the built-in DHCP server for it. */
    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, NULL));

    const char *pass = CONFIG_PSPP_AP_PASSWORD;
    wifi_config_t wc = {0};
    strlcpy((char *)wc.ap.ssid, CONFIG_PSPP_AP_SSID, sizeof(wc.ap.ssid));
    wc.ap.ssid_len = strlen(CONFIG_PSPP_AP_SSID);
    wc.ap.channel = CONFIG_PSPP_AP_CHANNEL;
    wc.ap.max_connection = CONFIG_PSPP_MAX_CLIENTS;
    wc.ap.authmode = (pass && pass[0]) ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    if (pass && pass[0]) {
        strlcpy((char *)wc.ap.password, pass, sizeof(wc.ap.password));
    }

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());

    /* Apply configured TX power cap after esp_wifi_start(). On ESP32-WROOM-32
     * 60 (15.0 dBm) balances range and USB power rail headroom; on ESP32-C3
     * SuperMini boards keep it at 34 (8.5 dBm) to avoid RF distortion.
     * The driver snaps to its internal table, so read back what was applied. */
    esp_err_t perr = esp_wifi_set_max_tx_power((int8_t)CONFIG_PSPP_TX_POWER_QDBM);
    int8_t applied = 0;
    if (perr == ESP_OK && esp_wifi_get_max_tx_power(&applied) == ESP_OK) {
        ESP_LOGI(TAG, "max tx power: requested %.2f dBm, driver reports %.2f dBm",
                 CONFIG_PSPP_TX_POWER_QDBM / 4.0, applied / 4.0);
    } else {
        ESP_LOGW(TAG, "max tx power not set (%s); using board default",
                 esp_err_to_name(perr));
    }

    xEventGroupWaitBits(s_wifi_events, WIFI_CONNECTED_BIT,
                        pdFALSE, pdTRUE, pdMS_TO_TICKS(5000));
    ESP_LOGI(TAG, "AP '%s' up on channel %d (%s), gateway " PSPP_GW_IP,
             CONFIG_PSPP_AP_SSID, CONFIG_PSPP_AP_CHANNEL,
             (pass && pass[0]) ? "WPA2" : "open");
}