#pragma once
/**
 * @file sim_cards.h
 * @brief Simulated cards for the host tests
 *
 * Each simulator answers the frames the driver transmits the way the PN5180 would report the
 * card's answer: without CRC bytes, with 4-bit ACK/NAK frames reported as a 1-byte RX error.
 * The behaviour follows the card datasheets (MF0ICU1, MF0ICU2, SL2S2602) and ISO/IEC 14443-3/-4:
 * in particular a card leaves the selected state after a NAK, and ignores REQA/WUPA while selected.
 */
#include "fake_pn5180.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ---- ISO14443A card ---- */

typedef enum
{
    SIM_A_IDLE,
    SIM_A_READY,
    SIM_A_ACTIVE,
    SIM_A_PROTOCOL, /**< ISO14443-4 activated */
    SIM_A_HALT
} sim_a_state_t;

typedef enum
{
    SIM_A_TYPE2,   /**< Ultralight / NTAG memory card */
    SIM_A_CLASSIC, /**< MIFARE Classic */
    SIM_A_ISO_DEP  /**< ISO14443-4 card with a Type 4 NDEF application */
} sim_a_kind_t;

typedef struct
{
    sim_a_kind_t  kind;
    sim_a_state_t state;
    uint8_t       uid[10];
    int           uid_len; /**< 4 or 7 */
    uint8_t       sak;
    uint8_t       atqa[2];
    int           cascade_done; /**< cascade levels selected so far */
    bool          ignores_hlta; /**< misbehaving card: goes back to IDLE instead of HALT */
    int           lost_hlta;    /**< the next N HLTA frames do not reach the card: it stays selected */
    int           damage_anticollision; /**< the next N anticollision answers arrive with a wrong BCC */
    bool          leaves_after_atqa;    /**< the card answers REQA and leaves the field: nothing more comes back */
    bool          reader_fails_after_atqa; /**< after the ATQA the PN5180 can no longer be driven (SPI failure) */
    bool          leaves_after_select;  /**< the card answers its last SELECT and leaves the field */
    bool          gone;                 /**< left the field: answers nothing */

    /* Type 2 */
    uint8_t memory[1024];    /**< pages of 4 bytes */
    int     page_count;      /**< pages that READ decodes */
    bool    has_get_version; /**< answers GET_VERSION (EV1 / NTAG) */
    uint8_t version[8];      /**< GET_VERSION answer */
    int     damage_get_version; /**< the next N GET_VERSION answers arrive with a CRC error */
    bool    is_ultralight_c; /**< answers AUTHENTICATE 1Ah with a challenge */
    bool    compat_write_pending;
    uint8_t compat_write_page;

    /* Classic: 16-byte blocks in memory[], key A per sector */
    uint8_t sector_key_a[40][6];
    int     auth_sector; /**< authenticated sector, -1 if none */
    uint8_t pending_cmd; /**< two-part command waiting for its second frame, 0 if none */
    uint8_t pending_block;
    uint8_t transfer_buffer[16];
    int     nak_read_block; /**< READ of this block fails ... */
    int     nak_read_count; /**< ... this many more times: the frame is lost, the card falls back to IDLE */
    int     auth_no_answer_skip;  /**< authentications answered normally before auth_no_answer_count takes effect */
    int     auth_no_answer_count; /**< then N authentications get no answer (status 2): the card is out of the field for a moment */
    int     auth_count;           /**< authentications the card was asked for */
    bool    auth_no_answer_leaves; /**< the card that misses an authentication has left the field */
    bool    wrong_key_status_1;    /**< a wrong key gives status 1; a real card stays silent: status 2 */

    /* ISO14443-4 */
    uint8_t ats_fsci;     /**< frame size the card announces */
    uint8_t ats_tb1;      /**< TB1 of the ATS (FWI, SFGI); 0 for the default 81h */
    size_t  picc_max_inf; /**< INF bytes per block the card sends */
    uint8_t block_number;
    uint8_t last_tx[300]; /**< last block sent, for retransmission */
    size_t  last_tx_len;
    uint8_t command[600]; /**< command APDU being received (chained) */
    size_t  command_len;
    uint8_t response[600]; /**< response APDU being sent (chained) */
    size_t  response_len;
    size_t  response_offset;
    bool    response_pending_after_wtx;
    int     drop_responses; /**< next N answers are lost on the way to the reader */
    int     drop_commands;  /**< next N commands are not received by the card */
    int     wtx_requests;   /**< the card asks N more times for a waiting time extension before it answers */
    int     deselect_count;
    int     rats_count;
    bool    sends_empty_chain; /**< hostile card: answers everything with chained I-blocks without data */
    /* Type 4 application */
    uint8_t cc_file[15];
    uint8_t ndef_file[600];
    size_t  ndef_file_len;
    int     selected_file; /**< 0 none, 1 CC, 2 NDEF */
    bool    app_selected;
    bool    refuse_select_p2_0c; /**< mapping version 1.0 card: wants P2=00 */
    int     short_select_answers; /**< the next N SELECTs are answered with one byte and no status word */
    bool    refuse_ndef_app;      /**< the card has no NDEF application: its select is answered with 6A82 */
    uint8_t last_apdu[600];      /**< last complete command APDU, for inspection */
    size_t  last_apdu_len;
} sim_a_card_t;

void sim_a_init_ntag213(sim_a_card_t *card);
/** NTAG215: 135 pages, 496 bytes of data area. */
void sim_a_init_ntag215(sim_a_card_t *card);
/** NTAG203: 42 pages, 144 bytes of data area, no GET_VERSION. */
void sim_a_init_ntag203(sim_a_card_t *card);
void sim_a_init_ultralight(sim_a_card_t *card, bool ultralight_c);
void sim_a_init_classic_1k(sim_a_card_t *card);
void sim_a_init_iso_dep(sim_a_card_t *card, uint8_t sak, uint8_t ats_fsci);

/** CRC of a MIFARE Application Directory, over the bytes after the CRC byte itself. */
uint8_t sim_mad_crc(const uint8_t *data, size_t len);
/** Formats a Classic card as NDEF tag: MAD in sector 0, NDEF keys, message in sectors 1.. */
void sim_a_classic_store_ndef(sim_a_card_t *card, const uint8_t *ndef, size_t ndef_len);
/** Stores an NDEF message in the Type 4 NDEF file. */
void sim_a_iso_dep_store_ndef(sim_a_card_t *card, const uint8_t *ndef, size_t ndef_len);

pn5180_rf_result_t sim_a_card(void *ctx, const uint8_t *tx, size_t tx_len, uint8_t tx_last_bits, uint8_t *rx, size_t rx_size, size_t *rx_len,
                              uint32_t timeout_us, uint32_t *rx_status);
int16_t            sim_a_auth(void *ctx, uint8_t blockno, const uint8_t *key, uint8_t key_type, const uint8_t uid[4]);

#define SIM_A_FIELD_MAX_CARDS 32

/** A field with several ISO14443A cards: all answer the anticollision of the level they are on,
 *  which the reader reports as a bit collision. */
typedef struct
{
    sim_a_card_t cards[SIM_A_FIELD_MAX_CARDS];
    int          count; /**< cards in the field */
} sim_a_field_t;

/** Several ISO14443A cards in one field; see sim_a_field_t. */
pn5180_rf_result_t sim_a_field(void *ctx, const uint8_t *tx, size_t tx_len, uint8_t tx_last_bits, uint8_t *rx, size_t rx_size, size_t *rx_len,
                               uint32_t timeout_us, uint32_t *rx_status);

/* ---- ISO15693 tag ---- */

typedef struct
{
    uint8_t uid[8];
    uint8_t memory[1024];
    int     block_size;
    int     block_count;
    bool    quiet;
    bool    selected;
    bool    supports_reset_to_ready;
    int     strength; /**< signal strength at the reader relative to other tags, 0 counts as 1 */
} sim_v_card_t;

void               sim_v_init(sim_v_card_t *card);
pn5180_rf_result_t sim_v_card(void *ctx, const uint8_t *tx, size_t tx_len, uint8_t tx_last_bits, uint8_t *rx, size_t rx_size, size_t *rx_len,
                              uint32_t timeout_us, uint32_t *rx_status);
