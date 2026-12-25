/*
 * apk_store.c — the `launcher` data partition, mmap'd for serving.
 *
 * tools/build_and_flash.py --apk flashes the verified Vulcan launcher APK
 * raw at the partition offset (esptool write_flash 0x300000). esptool pads
 * the remainder of the partition with 0xFF, so the served length is taken
 * from the ZIP's end-of-central-directory record, not the partition size.
 *
 * An unflashed (blank) partition reads as 0xFF everywhere; the ZIP magic
 * check at init disables serving in that case and /launcher.apk 404s.
 */
#include <string.h>

#include "esp_log.h"
#include "esp_partition.h"

#include "apk_store.h"

static const char *TAG = "apk";

/* partitions.csv: launcher, data, 0x20, 0x300000, 0x100000 */
#define LAUNCHER_SUBTYPE 0x20

/* EOCD: 22-byte minimum record, comment up to 65535. */
#define EOCD_MIN_LEN 22
#define EOCD_SCAN_MAX (65535 + EOCD_MIN_LEN)

static const esp_partition_t *s_part;
static const uint8_t *s_mmap;
static size_t s_len;

static bool looks_like_zip(const uint8_t *p, size_t len)
{
    /* PK\x03\x04 — every .apk starts with this local file header. */
    return len >= 4 && p[0] == 'P' && p[1] == 'K' && p[2] == 0x03 && p[3] == 0x04;
}

/* Exact archive length from the end-of-central-directory record, or 0 when
 * no valid EOCD exists. Because esptool pads the remainder of the 1 MiB
 * partition with 0xFF, the EOCD may sit far earlier than `len - 65557`, so
 * scan backwards across the partition and verify both the Central Directory
 * offset/size alignment and its "PK\x01\x02" header. */
static size_t zip_total_size(const uint8_t *p, size_t len)
{
    if (len < EOCD_MIN_LEN) {
        return 0;
    }
    for (size_t i = len - EOCD_MIN_LEN; ; i--) {
        if (p[i] == 'P' && p[i + 1] == 'K' && p[i + 2] == 0x05 && p[i + 3] == 0x06) {
            uint32_t cd_size = (uint32_t)p[i + 12] | ((uint32_t)p[i + 13] << 8) |
                               ((uint32_t)p[i + 14] << 16) | ((uint32_t)p[i + 15] << 24);
            uint32_t cd_off = (uint32_t)p[i + 16] | ((uint32_t)p[i + 17] << 8) |
                              ((uint32_t)p[i + 18] << 16) | ((uint32_t)p[i + 19] << 24);
            uint32_t comment = (uint32_t)p[i + 20] | ((uint32_t)p[i + 21] << 8);
            uint64_t total = (uint64_t)i + EOCD_MIN_LEN + comment;
            if ((uint64_t)cd_off + cd_size == i && total <= len &&
                cd_off + 4 <= len &&
                p[cd_off] == 'P' && p[cd_off + 1] == 'K' &&
                p[cd_off + 2] == 0x01 && p[cd_off + 3] == 0x02) {
                return (size_t)total;
            }
        }
        if (i == 0) {
            break;
        }
    }
    return 0;
}

void apk_store_init(void)
{
    const esp_partition_t *p =
        esp_partition_find_first(ESP_PARTITION_TYPE_DATA, LAUNCHER_SUBTYPE, "launcher");
    if (!p) {
        ESP_LOGW(TAG, "no 'launcher' partition in table; /launcher.apk will 404");
        return;
    }

    uint8_t head[4] = {0};
    esp_err_t err = esp_partition_read(p, 0, head, sizeof(head));
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "launcher partition unreadable (%s); serving disabled",
                 esp_err_to_name(err));
        return;
    }
    if (!looks_like_zip(head, sizeof(head))) {
        ESP_LOGI(TAG, "launcher partition blank; /launcher.apk will 404 "
                      "(flash with build_and_flash.py --apk)");
        return;
    }

    const void *mmap = NULL;
    esp_partition_mmap_handle_t mmap_handle;
    err = esp_partition_mmap(p, 0, p->size, ESP_PARTITION_MMAP_DATA,
                             &mmap, &mmap_handle);
    if (err != ESP_OK || !mmap) {
        ESP_LOGE(TAG, "mmap of launcher partition failed (%s)",
                 esp_err_to_name(err));
        return;
    }

    size_t len = zip_total_size((const uint8_t *)mmap, p->size);
    if (len == 0) {
        ESP_LOGE(TAG, "launcher partition content has no valid ZIP directory; "
                      "serving disabled");
        return;
    }

    s_part = p;
    s_mmap = (const uint8_t *)mmap;
    s_len = len;
    ESP_LOGI(TAG, "launcher APK present: %u bytes (partition '%s' @ 0x%" PRIX32 ")",
             (unsigned)len, p->label, p->address);
}

bool apk_store_present(void)
{
    return s_part != NULL && s_len > 0;
}

size_t apk_store_size(void)
{
    return apk_store_present() ? s_len : 0;
}

const uint8_t *apk_store_data(void)
{
    return apk_store_present() ? s_mmap : NULL;
}