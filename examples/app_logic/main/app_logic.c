#include "app_logic.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_chip_info.h"
#include "esp_err.h"
#include "esp_flash.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "pn5180-14443.h"
#include "pn5180-15693.h"
#include "pn5180-ndef.h"
#include "pn5180.h"
#include "sdkconfig.h"
#include <ctype.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#define ARRAY_SIZE(arr) (sizeof(arr) / sizeof((arr)[0]))

static const char *TAG = "main";

enum
{
    PN5180_RST  = GPIO_NUM_4,
    PN5180_SCK  = GPIO_NUM_6,
    PN5180_MOSI = GPIO_NUM_7,
    PN5180_MISO = GPIO_NUM_8,
    PN5180_NSS  = GPIO_NUM_9,
    PN5180_BUSY = GPIO_NUM_5,
    PN5180_FREQ = 7000000,
};

static const uint8_t mifare_keys[][6] = {
    {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF},
    {0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0},
    {0xA1, 0xB1, 0xC1, 0xD1, 0xE1, 0xF1},
    {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5},
    {0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5},
    {0x4D, 0x3A, 0x99, 0xC3, 0x51, 0xDD},
    {0x1A, 0x98, 0x2C, 0x7E, 0x45, 0x9A},
    {0x00, 0x00, 0x00, 0x00, 0x00, 0x00},
    {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF},
    {0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7},
    {0x71, 0x4C, 0x5C, 0x88, 0x6E, 0x97},
    {0x58, 0x7E, 0xE5, 0xF9, 0x35, 0x0F},
    {0xA0, 0x47, 0x8C, 0xC3, 0x90, 0x91},
    {0x53, 0x3C, 0xB6, 0xC7, 0x23, 0xF6},
    {0x8F, 0xD0, 0xA4, 0xF2, 0x56, 0xE9},
};
static const uint8_t key_types[] = {PN5180_MIFARE_CLASSIC_KEYA, PN5180_MIFARE_CLASSIC_KEYB};

static const char *get_card_type_name(pn5180_card_type_t subtype)
{
    switch (subtype) {
    case PN5180_MIFARE_CLASSIC_1K:
        return "MIFARE Classic 1K";
    case PN5180_MIFARE_CLASSIC_MINI:
        return "MIFARE Classic Mini";
    case PN5180_MIFARE_CLASSIC_4K:
        return "MIFARE Classic 4K";
    case PN5180_MIFARE_ULTRALIGHT:
        return "MIFARE Ultralight";
    case PN5180_MIFARE_ULTRALIGHT_C:
        return "MIFARE Ultralight C";
    case PN5180_MIFARE_ULTRALIGHT_EV1:
        return "MIFARE Ultralight EV1";
    case PN5180_MIFARE_NTAG213:
        return "NTAG213";
    case PN5180_MIFARE_NTAG215:
        return "NTAG215";
    case PN5180_MIFARE_NTAG216:
        return "NTAG216";
    case PN5180_MIFARE_NTAG210:
        return "NTAG210";
    case PN5180_MIFARE_NTAG212:
        return "NTAG212";
    case PN5180_MIFARE_PLUS_2K:
        return "MIFARE Plus 2K";
    case PN5180_MIFARE_PLUS_4K:
        return "MIFARE Plus 4K";
    case PN5180_MIFARE_DESFIRE:
        return "MIFARE DESFire";
    case PN5180_15693:
        return "ISO15693";
    default:
        return "Unknown";
    }
}

static bool requires_authentication(pn5180_card_type_t subtype)
{
    return (subtype == PN5180_MIFARE_CLASSIC_1K || subtype == PN5180_MIFARE_CLASSIC_MINI || subtype == PN5180_MIFARE_CLASSIC_4K ||
            subtype == PN5180_MIFARE_PLUS_2K || subtype == PN5180_MIFARE_PLUS_4K);
}

static int get_sector_from_block(pn5180_card_type_t subtype, int block)
{
    if (subtype == PN5180_MIFARE_CLASSIC_4K && block >= 128) {
        return 32 + (block - 128) / 16;
    } else {
        return block / 4;
    }
}

static int get_sector_first_block(pn5180_card_type_t subtype, int sector)
{
    if (subtype == PN5180_MIFARE_CLASSIC_4K && sector >= 32) {
        return 128 + (sector - 32) * 16;
    } else {
        return sector * 4;
    }
}

typedef enum
{
    AUTH_RESULT_OK,
    AUTH_RESULT_FAIL,
    AUTH_RESULT_NO_CARD,
} auth_result_t;

// One authentication per key. A failed authentication leaves the card out of the active state: it
// is selected again before the next key is tried. A wrong key and a card that left the field look
// alike, as a card that cannot verify the reader's answer stays silent (status NO_ANSWER); the new
// select tells them apart. A card that does not answer it has left, and the next key would not
// reach it either.
static auth_result_t authenticate_sector_with_key(pn5180_proto_t *proto, pn5180_uid_t *uid, int sector_block, const uint8_t *key, uint8_t key_type)
{
    if (!proto || !proto->authenticate) return AUTH_RESULT_FAIL;

    // Feed WDT before potentially long operations
    vTaskDelay(pdMS_TO_TICKS(10));

    if (proto->authenticate(proto, key, key_type, uid, sector_block)) {
        return AUTH_RESULT_OK;
    }
    if (proto->pn5180->iso14443_last_auth_status < 0) {
        return AUTH_RESULT_NO_CARD; // nothing was sent, or the PN5180 could not be driven
    }
    if (proto->select_by_uid == NULL || !proto->select_by_uid(proto, uid)) {
        return AUTH_RESULT_NO_CARD;
    }
    return AUTH_RESULT_FAIL;
}

static bool authenticate_sector(pn5180_proto_t *proto, pn5180_uid_t *uid, int sector_block)
{
    if (proto->authenticate == NULL) {
        return false;
    }

    // Iterate through known keys to find a match
    for (size_t ki = 0; ki < ARRAY_SIZE(mifare_keys); ki++) {
        for (size_t kt = 0; kt < ARRAY_SIZE(key_types); kt++) {
            auth_result_t result = authenticate_sector_with_key(proto, uid, sector_block, mifare_keys[ki], key_types[kt]);
            if (result == AUTH_RESULT_OK) {
                int sector = get_sector_from_block(uid->subtype, sector_block);
                ESP_LOGI(TAG, "Sector %2d authenticated with key %zu (%s)", sector, ki, (key_types[kt] == PN5180_MIFARE_CLASSIC_KEYA) ? "KeyA" : "KeyB");
                return true;
            }
            if (result == AUTH_RESULT_NO_CARD) {
                return false;
            }
        }
    }
    return false;
}

static void print_block_data(int block, const uint8_t *data, int size)
{
    printf("    Block %3d: ", block);
    for (int i = 0; i < size; i++) {
        printf("%02X ", data[i]);
    }
    printf(" | ");
    for (int i = 0; i < size; i++) {
        printf("%c", isprint(data[i]) ? data[i] : '.');
    }
    printf("\n");
}

static void read_card_blocks(pn5180_proto_t *proto, pn5180_uid_t *uid, int blocks_count, int block_size)
{
    if (blocks_count <= 0 || block_size <= 0 || proto->block_read == NULL) {
        return;
    }

    printf("  Reading all blocks:\n");
    uint8_t  small_block_data[16];
    uint8_t *block_data = block_size < 16 ? small_block_data : malloc(block_size);
    if (block_data == NULL) {
        ESP_LOGE(TAG, "Failed to allocate memory for block data");
        return;
    }

    bool needs_auth          = requires_authentication(uid->subtype);
    int  current_sector      = -1;
    bool stop_after_fail     = false;
    int  continuous_failures = 0;

    for (int block = 0; block < blocks_count; block++) {
        if (stop_after_fail || continuous_failures >= 5) {
            break;
        }

        if (needs_auth) {
            int sector = get_sector_from_block(uid->subtype, block);

            if (sector != current_sector) {
                int sector_block = get_sector_first_block(uid->subtype, sector);

                if (!authenticate_sector(proto, uid, sector_block)) {
                    ESP_LOGI(TAG, "Block %3d: Authentication failed (keys unknown)", block);
                    stop_after_fail = true;
                    continue;
                }
                current_sector = sector;
            }
        }

        if (proto->block_read(proto, block, block_data, block_size)) {
            print_block_data(block, block_data, block_size);
        } else {
            ESP_LOGI(TAG, "Block %3d: Read failed", block);
            // A card that refused the command (NAK) is no longer selected: select it again before the retry.
            if (proto->halt != NULL) {
                proto->halt(proto);
            }
            if (!proto->select_by_uid(proto, uid)) {
                ESP_LOGI(TAG, "Block %3d: Reselect failed, the card has left - stopping", block);
                break;
            }
            if (needs_auth) {
                current_sector = -1;
                --block; // authenticate the sector again and repeat this block
                if (++continuous_failures >= 5) {
                    break;
                }
                continue;
            }
            if (proto->block_read(proto, block, block_data, block_size)) {
                ESP_LOGI(TAG, "Block %3d: Read succeeded on retry", block);
                print_block_data(block, block_data, block_size);
            } else {
                ++continuous_failures;
                ESP_LOGI(TAG, "Block %3d: Read failed on retry - skipping block", block);
                if (needs_auth) {
                    current_sector = -1;
                }
                pn5180_delay_ms(5);
            }
        }
    }
    if (block_data != small_block_data) free(block_data);
}

static void process_card(pn5180_proto_t *proto, pn5180_uid_t *uid)
{
    printf("UID Length=%d, UID=", uid->uid_length);
    for (int j = 0; j < uid->uid_length; j++) {
        printf("%02X ", uid->uid[j]);
    }
    printf("\n");

    if (!proto->select_by_uid(proto, uid)) {
        // As a rule the card left the field after the poll: no fault.
        ESP_LOGI(TAG, "Card not selected, it has left the field");
        return;
    }

    int  blocks_count   = 0;
    int  block_size     = 0;
    bool needs_reselect = proto->detect_card_type_and_capacity(proto->pn5180, uid, &blocks_count, &block_size);

    if (needs_reselect) {
        if (!proto->select_by_uid(proto, uid)) {
            ESP_LOGI(TAG, "Card not selected after type detection, it has left the field");
            return;
        }
    }

    printf("  Type: %s\n", get_card_type_name(uid->subtype));
    printf("  Blocks: %d, Block size: %d bytes\n", blocks_count, block_size);

    // The NDEF mapping (Type 2, MIFARE Classic, Type 4 or Type 5) is chosen from the detected card type.
    pn5180_ndef_message_parsed_t *msg    = NULL;
    pn5180_ndef_result_t          result = pn5180_ndef_read_card_auto(proto, uid, &msg);

    if (result != PN5180_NDEF_OK) {
        ESP_LOGI(TAG, "No NDEF message read: %s", pn5180_ndef_result_to_string(result));
        if (uid->subtype != PN5180_MIFARE_DESFIRE && uid->subtype != PN5180_MIFARE_UNKNOWN) {
            // The NDEF attempt may have left the card unselected.
            if (proto->halt != NULL) {
                proto->halt(proto);
            }
            if (proto->select_by_uid(proto, uid)) {
                read_card_blocks(proto, uid, blocks_count, block_size);
            }
        }
        return;
    }
    ESP_LOGI(TAG, "Successfully read NDEF message:");
    ESP_LOGI(TAG, "  Raw data length: %zu bytes", msg->raw_data_len);
    ESP_LOGI(TAG, "  Record count: %zu", msg->record_count);
    for (size_t i = 0; i < msg->record_count; i++) {
        pn5180_ndef_record_t *rec = &msg->records[i];

        ESP_LOGI(TAG, "\nRecord %zu:", i + 1);
        ESP_LOGI(TAG, "  TNF: 0x%02X", (unsigned)rec->tnf);
        ESP_LOGI(TAG, "  Type length: %u", (unsigned)rec->type_len);
        ESP_LOGI(TAG, "  Payload length: %" PRIu32, rec->payload_len);

        if (rec->type_len > 0) {
            ESP_LOG_BUFFER_HEX_LEVEL(TAG, rec->type, rec->type_len, ESP_LOG_INFO);
        }

        if (rec->tnf == PN5180_NDEF_TNF_WELL_KNOWN && rec->type_len == 1 && rec->type[0] == 'T') {

            ESP_LOGI(TAG, "  Type: Text RTD");

            if (rec->payload_len > 1) {
                uint8_t status   = rec->payload[0];
                uint8_t lang_len = status & 0x3F;
                bool    is_utf16 = (status & 0x80) != 0;

                if (lang_len + 1 <= rec->payload_len) {
                    char lang[64] = {0};
                    memcpy(lang, rec->payload + 1, lang_len);
                    ESP_LOGI(TAG, "  Language: %s", lang);
                    ESP_LOGI(TAG, "  Encoding: %s", is_utf16 ? "UTF-16" : "UTF-8");

                    size_t text_len = rec->payload_len - lang_len - 1;
                    if (text_len > 0 && !is_utf16) {
                        char *text = malloc(text_len + 1);
                        if (text) {
                            memcpy(text, rec->payload + lang_len + 1, text_len);
                            text[text_len] = '\0';
                            ESP_LOGI(TAG, "  Text: %s", text);
                            free(text);
                        }
                    }
                }
            }
        }
    }
    pn5180_ndef_free_parsed_message(msg);
}

static bool read_version(pn5180_t *pn5180, uint8_t addr, const char *name)
{
    uint8_t version[2];
    if (!pn5180_read_eeprom(pn5180, addr, version, sizeof(version))) {
        ESP_LOGE(TAG, "Failed to read %s", name);
        return false;
    }

    ESP_LOGI(TAG, "%s: %d.%d", name, version[1], version[0]);

    if (addr == PN5180_PRODUCT_VERSION && version[1] == 0xff) {
        ESP_LOGE(TAG, "Initialization failed - invalid product version");
        return false;
    }

    return true;
}

static bool init_pn5180_hardware(pn5180_t **pn5180_out)
{
    pn5180_spi_t *spi = pn5180_spi_init(SPI3_HOST, PN5180_SCK, PN5180_MISO, PN5180_MOSI, PN5180_FREQ);
    if (spi == NULL) {
        ESP_LOGE(TAG, "Failed to initialize PN5180 SPI");
        return false;
    }

    pn5180_t *pn5180 = pn5180_init(spi, PN5180_NSS, PN5180_BUSY, PN5180_RST);
    if (pn5180 == NULL) {
        ESP_LOGE(TAG, "Failed to initialize PN5180");
        pn5180_spi_deinit(spi, true);
        return false;
    }

    ESP_LOGI(TAG, "PN5180 initialized successfully");

    if (!read_version(pn5180, PN5180_PRODUCT_VERSION, "Product version") || !read_version(pn5180, PN5180_FIRMWARE_VERSION, "Firmware version") ||
        !read_version(pn5180, PN5180_EEPROM_VERSION, "EEPROM version")) {
        pn5180_deinit(pn5180, true);
        return false;
    }

    *pn5180_out = pn5180;
    return true;
}

static void scan_protocol(pn5180_proto_t *proto, const char *label)
{
    ESP_LOGI(TAG, "Scanning for %s cards...", label);

    pn5180_set_rf_off(proto->pn5180);
    // Cards return to their idle state only after the field was off for 5.1 ms.
    pn5180_delay_us(PN5180_RF_OFF_TIME_US);
    if (!proto->setup_rf(proto)) {
        ESP_LOGE(TAG, "Failed to set up RF for %s", label);
        return;
    }

    pn5180_uids_array_t *uids = proto->get_all_uids(proto);
    if (uids == NULL) {
        ESP_LOGI(TAG, "No cards found");
        return;
    }

    ESP_LOGI(TAG, "Found %d card(s)", uids->uids_count);
    for (int i = 0; i < uids->uids_count; i++) {
        printf("Card %d UID: ", i + 1);
        for (int j = 0; j < uids->uids[i].uid_length; j++) {
            printf("%02X ", uids->uids[i].uid[j]);
        }
        printf(" | AGC: %u\n", uids->uids[i].agc);
    }
    for (int i = 0; i < uids->uids_count; i++) {
        printf("Card %d: ", i + 1);
        process_card(proto, &uids->uids[i]);
        // End the session before the next card: an ISO14443-4 card left in it would answer the
        // commands meant for the next one too. The driver closes it on the next select as well.
        if (proto->halt != NULL) {
            proto->halt(proto);
        }
        printf("\n");
    }
    free(uids);
}

void app_run(void)
{
    pn5180_t *pn5180 = NULL;
    if (!init_pn5180_hardware(&pn5180)) {
        ESP_LOGE(TAG, "Hardware initialization failed");
        return;
    }

    pn5180_proto_t *proto_14443 = pn5180_14443_init(pn5180, 0); // 0: default limit of cards per poll
    if (proto_14443 == NULL) {
        ESP_LOGE(TAG, "Failed to initialize ISO14443 protocol");
        pn5180_deinit(pn5180, true);
        return;
    }
    ESP_LOGI(TAG, "ISO14443 protocol initialized successfully");

    pn5180_proto_t *proto_15693 = pn5180_15693_init(pn5180, PN5180_15693_26KASK100);
    if (proto_15693 == NULL) {
        ESP_LOGE(TAG, "Failed to initialize ISO15693 protocol");
        free(proto_14443);
        pn5180_deinit(pn5180, true);
        return;
    }
    ESP_LOGI(TAG, "ISO15693 protocol initialized successfully");

    while (true) {
        scan_protocol(proto_14443, "ISO14443A");
        scan_protocol(proto_15693, "ISO15693");

        // A pause that need not be precise: vTaskDelay() releases the CPU for all of it.
        vTaskDelay(pdMS_TO_TICKS(2000));
    }
}

void app_main(void) {
    app_run();
}
