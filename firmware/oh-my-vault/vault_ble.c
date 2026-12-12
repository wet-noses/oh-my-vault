#include "vault_ble.h"

#include <stdatomic.h>
#include <string.h>

#include "apdu.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "host/ble_hs.h"
#include "host/ble_sm.h"
#include "host/util/util.h"
#include "nimble/nimble_port.h"
#include "nimble/nimble_port_freertos.h"
#include "nvs_flash.h"
#include "picokeys.h"
#include "random.h"
#include "mbedtls/platform_util.h"
#include "sd_msc.h"
#include "sd_pq.h"
#include "services/gap/ble_svc_gap.h"
#include "services/gatt/ble_svc_gatt.h"
#include "store/config/ble_store_config.h"
#include "tusb.h"
#include "usb.h"
#include "vault_ui.h"

void ble_store_config_init(void);

static const char name[] = "Oh My Vault";
static const ble_uuid128_t service_id = BLE_UUID128_INIT(
    0x7e, 0x52, 0x53, 0x15, 0xc3, 0xbe, 0xfb, 0x87,
    0x50, 0x43, 0xc5, 0x63, 0x01, 0x10, 0x56, 0x17);
static const ble_uuid128_t status_id = BLE_UUID128_INIT(
    0x7e, 0x52, 0x53, 0x15, 0xc3, 0xbe, 0xfb, 0x87,
    0x50, 0x43, 0xc5, 0x63, 0x02, 0x10, 0x56, 0x17);
static const ble_uuid128_t decipher_id = BLE_UUID128_INIT(
    0x7e, 0x52, 0x53, 0x15, 0xc3, 0xbe, 0xfb, 0x87,
    0x50, 0x43, 0xc5, 0x63, 0x03, 0x10, 0x56, 0x17);

enum request_state { REQUEST_IDLE, REQUEST_RECEIVING, REQUEST_PENDING, REQUEST_RUNNING, REQUEST_DONE };
static atomic_bool synced, connected, card_active;
static uint8_t address_type;
static SemaphoreHandle_t request_lock;
static StaticSemaphore_t request_lock_storage;
static struct {
    enum request_state state;
    uint16_t connection, expected, received, status;
    size_t result_size;
    bool discarded;
    uint8_t ciphertext[VAULT_BLE_MAX_CIPHERTEXT];
    uint8_t result[VAULT_BLE_MAX_RESPONSE];
} request;

bool vault_ble_connected(void)
{
    return atomic_load(&connected);
}

bool vault_ble_pairing(void)
{
    return atomic_load(&synced) && ble_gap_adv_active();
}

bool vault_ble_card_active(void)
{
    return atomic_load(&card_active);
}

static bool authenticated(uint16_t connection)
{
    struct ble_gap_conn_desc peer;
    return ble_gap_conn_find(connection, &peer) == 0 &&
           peer.sec_state.encrypted && peer.sec_state.authenticated;
}

static int read_status(uint16_t connection, uint16_t attribute,
                       struct ble_gatt_access_ctxt *context, void *arg)
{
    (void)attribute;
    (void)arg;
    if (!authenticated(connection)) {
        return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
    }
    const uint8_t status[] = {1, (uint8_t)oh_my_vault_sd_status()};
    return os_mbuf_append(context->om, status, sizeof(status)) ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
}

static int decipher_write(uint16_t connection, struct os_mbuf *packet)
{
    uint8_t header[4];
    uint16_t length = OS_MBUF_PKTLEN(packet);
    if (length <= sizeof(header) || os_mbuf_copydata(packet, 0, sizeof(header), header)) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    const uint16_t offset = header[0] | ((uint16_t)header[1] << 8);
    const uint16_t expected = header[2] | ((uint16_t)header[3] << 8);
    const uint16_t bytes = length - sizeof(header);
    if (!expected || expected > sizeof(request.ciphertext) || (uint32_t)offset + bytes > expected) {
        return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
    }
    if (request.state == REQUEST_PENDING || request.state == REQUEST_RUNNING) {
        return BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    if (!offset) {
        mbedtls_platform_zeroize(&request, sizeof(request));
        request.expected = expected;
        request.connection = connection;
        request.state = REQUEST_RECEIVING;
    }
    if (request.state != REQUEST_RECEIVING || request.connection != connection ||
        offset != request.received || expected != request.expected) {
        return BLE_ATT_ERR_INVALID_OFFSET;
    }
    if (os_mbuf_copydata(packet, sizeof(header), bytes, request.ciphertext + offset)) {
        return BLE_ATT_ERR_UNLIKELY;
    }
    request.received += bytes;
    if (request.received == request.expected) {
        unsigned kind = request.ciphertext[0];
        bool rsa = kind == 0 && (expected == 257 || expected == 385 || expected == 513);
        bool ecdh = kind == 0xa6 && expected >= 36 && expected < 256;
        if (!rsa && !ecdh) {
            mbedtls_platform_zeroize(&request, sizeof(request));
            return BLE_ATT_ERR_INVALID_ATTR_VALUE_LEN;
        }
        request.state = REQUEST_PENDING;
    }
    return 0;
}

static int decipher_access(uint16_t connection, uint16_t attribute,
                           struct ble_gatt_access_ctxt *context, void *arg)
{
    (void)attribute;
    (void)arg;
    if (!authenticated(connection)) {
        return BLE_ATT_ERR_INSUFFICIENT_AUTHEN;
    }
    if (xSemaphoreTake(request_lock, 0) != pdTRUE) {
        return BLE_ATT_ERR_INSUFFICIENT_RES;
    }
    int result;
    if (context->op == BLE_GATT_ACCESS_OP_WRITE_CHR) {
        result = decipher_write(connection, context->om);
    } else {
        uint8_t prefix[] = {REQUEST_IDLE, 0, 0};
        size_t body = 0;
        if (connection == request.connection) {
            prefix[0] = request.state == REQUEST_RUNNING ? REQUEST_PENDING : request.state;
            if (request.state == REQUEST_DONE) {
                prefix[1] = request.status >> 8;
                prefix[2] = request.status;
                body = request.result_size;
            }
        }
        result = (os_mbuf_append(context->om, prefix, sizeof(prefix)) ||
                  (body && os_mbuf_append(context->om, request.result, body)))
                 ? BLE_ATT_ERR_INSUFFICIENT_RES : 0;
    }
    xSemaphoreGive(request_lock);
    return result;
}

static const struct ble_gatt_chr_def characteristics[] = {
    {
        .uuid = &status_id.u,
        .access_cb = read_status,
        .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN,
    },
    {
        .uuid = &decipher_id.u,
        .access_cb = decipher_access,
        .flags = BLE_GATT_CHR_F_READ | BLE_GATT_CHR_F_READ_ENC | BLE_GATT_CHR_F_READ_AUTHEN |
                 BLE_GATT_CHR_F_WRITE | BLE_GATT_CHR_F_WRITE_ENC | BLE_GATT_CHR_F_WRITE_AUTHEN,
    },
    {0},
};
static const struct ble_gatt_svc_def services[] = {
    { .type = BLE_GATT_SVC_TYPE_PRIMARY, .uuid = &service_id.u, .characteristics = characteristics },
    {0},
};

static int gap_event(struct ble_gap_event *event, void *arg)
{
    (void)arg;
    switch (event->type) {
    case BLE_GAP_EVENT_CONNECT:
        if (event->connect.status == 0) {
            ble_gap_security_initiate(event->connect.conn_handle);
        }
        break;
    case BLE_GAP_EVENT_PASSKEY_ACTION: {
        struct ble_sm_io io = { .action = event->passkey.params.action };
        if (io.action != BLE_SM_IOACT_DISP || !vault_ui_ready()) {
            ble_gap_terminate(event->passkey.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
            break;
        }
        uint32_t random_value;
        do {
            if (random_fill_buffer(BYTE_ARRAY((uint8_t *)&random_value, sizeof(random_value)))) {
                ble_gap_terminate(event->passkey.conn_handle, BLE_ERR_REM_USER_CONN_TERM);
                return 0;
            }
        } while (random_value >= UINT32_MAX - UINT32_MAX % 1000000);
        io.passkey = random_value % 1000000;
        vault_ui_ble_passkey(io.passkey);
        if (ble_sm_inject_io(event->passkey.conn_handle, &io)) {
            vault_ui_ble_passkey(UINT32_MAX);
        }
        break;
    }
    case BLE_GAP_EVENT_ENC_CHANGE: {
        vault_ui_ble_passkey(UINT32_MAX);
        uint16_t connection = event->enc_change.conn_handle;
        struct ble_gap_conn_desc peer;
        if (event->enc_change.status == 0 &&
            ble_gap_conn_find(connection, &peer) == 0 &&
            peer.sec_state.encrypted && peer.sec_state.authenticated) {
            atomic_store(&connected, true);
        } else {
            ble_gap_terminate(connection, BLE_ERR_REM_USER_CONN_TERM);
        }
        break;
    }
    case BLE_GAP_EVENT_DISCONNECT:
        atomic_store(&connected, false);
        vault_ui_ble_passkey(UINT32_MAX);
        xSemaphoreTake(request_lock, portMAX_DELAY);
        if (request.state == REQUEST_RUNNING) {
            request.discarded = true;
        } else {
            mbedtls_platform_zeroize(&request, sizeof(request));
        }
        xSemaphoreGive(request_lock);
        break;
    default:
        break;
    }
    return 0;
}

// The local SD task and BLE share one internal card interface. Only
// the USB service loop may switch its owner. No BLE buffer holds SD data.
static _Atomic(sd_pq_job_t *) sd_pending;
static bool sd_active;

omv_result_t sd_pq_dispatch(sd_pq_job_t *job)
{
    sd_pq_job_t *empty=NULL;
    job->result=OMV_PQ_ERROR;
    if (!atomic_compare_exchange_strong(&sd_pending,&empty,job)) return OMV_PQ_ERROR;
    // Keep the caller's stack and buffers alive through EV_EXEC_FINISHED.
    while (atomic_load(&sd_pending)) vTaskDelay(pdMS_TO_TICKS(20));
    return job->result;
}

void sd_pq_worker(void)
{
    sd_pq_job_t *job=atomic_load(&sd_pending);
    if (job) job->result=openpgp_sd_keys(job);
}

void vault_ble_service(void)
{
    if (vault_ble_card_active()) {
        if (card_status(ITF_BLE_CARD) == PICOKEYS_OK) {
            card_exit();
            atomic_store(&card_active, false);
            if (sd_active) {
                sd_active=false;
                atomic_store(&sd_pending,NULL);
            }
        }
        return;
    }
    if (atomic_load(&sd_pending)) {
        if (is_busy()) {
            atomic_store(&sd_pending,NULL);
            return;
        }
        atomic_store(&card_active,true);
        if (card_start(ITF_BLE_CARD,apdu_thread)) {
            sd_active=true;
            uint32_t message=EV_LOCAL_SD_KEYS;
            queue_add_blocking(&usb_to_card_q,&message);
        } else {
            atomic_store(&card_active,false);
            atomic_store(&sd_pending,NULL);
        }
        return;
    }
    if (!request_lock) return;
    if (xSemaphoreTake(request_lock, 0) != pdTRUE) {
        return;
    }
    bool start = request.state == REQUEST_PENDING;
    if (start && (tud_mounted() || is_busy() || !vault_ble_connected())) {
        request.status = 0x6985;
        request.state = REQUEST_DONE;
        start = false;
    }
    if (start) {
        request.state = REQUEST_RUNNING;
        atomic_store(&card_active, true);
    }
    xSemaphoreGive(request_lock);
    if (start) {
        if (card_start(ITF_BLE_CARD, apdu_thread)) {
            uint32_t message = EV_BLE_DECIPHER;
            queue_add_blocking(&usb_to_card_q, &message);
        } else {
            xSemaphoreTake(request_lock, portMAX_DELAY);
            request.status = 0x6f00;
            request.state = REQUEST_DONE;
            xSemaphoreGive(request_lock);
            atomic_store(&card_active, false);
        }
    }
}

void vault_ble_decipher_worker(void)
{
    uint8_t ciphertext[VAULT_BLE_MAX_CIPHERTEXT + 1] = {0};
    uint8_t response[VAULT_BLE_MAX_RESPONSE];
    xSemaphoreTake(request_lock, portMAX_DELAY);
    size_t length = request.received;
    memcpy(ciphertext, request.ciphertext, length);
    mbedtls_platform_zeroize(request.ciphertext, sizeof(request.ciphertext));
    bool discarded = request.discarded;
    xSemaphoreGive(request_lock);
    size_t response_size = 0;
    uint16_t status = discarded ? 0x6985 :
                      apdu_ble_decipher(ciphertext, length, response, &response_size);
    mbedtls_platform_zeroize(ciphertext, sizeof(ciphertext));
    xSemaphoreTake(request_lock, portMAX_DELAY);
    if (request.discarded) {
        mbedtls_platform_zeroize(&request, sizeof(request));
    } else {
        request.state = REQUEST_DONE;
        request.status = status;
        // ATT attributes are limited to 512 bytes, including state and ISO status.
        request.result_size = response_size <= VAULT_BLE_MAX_RESPONSE - 3 ? response_size : 0;
        if (response_size && !request.result_size) {
            request.status = 0x6700;
        }
        memcpy(request.result, response, request.result_size);
    }
    xSemaphoreGive(request_lock);
    mbedtls_platform_zeroize(response, sizeof(response));
}

void vault_ble_enable_pairing(void)
{
    if (!atomic_load(&synced) || vault_ble_connected() || ble_gap_adv_active()) {
        return;
    }
    struct ble_hs_adv_fields advert = {
        .flags = BLE_HS_ADV_F_DISC_GEN | BLE_HS_ADV_F_BREDR_UNSUP,
        .uuids128 = &service_id,
        .num_uuids128 = 1,
        .uuids128_is_complete = 1,
    };
    struct ble_hs_adv_fields scan = {
        .name = (const uint8_t *)name, .name_len = sizeof(name) - 1, .name_is_complete = 1,
    };
    struct ble_gap_adv_params parameters = {
        .conn_mode = BLE_GAP_CONN_MODE_UND, .disc_mode = BLE_GAP_DISC_MODE_GEN,
    };
    if (ble_gap_adv_set_fields(&advert) == 0 && ble_gap_adv_rsp_set_fields(&scan) == 0) {
        ble_gap_adv_start(address_type, NULL, 60000, &parameters, gap_event, NULL);
    }
}

static void synchronize(void)
{
    atomic_store(&synced, ble_hs_util_ensure_addr(0) == 0 &&
                 ble_hs_id_infer_auto(0, &address_type) == 0);
}

static void host_task(void *arg)
{
    (void)arg;
    nimble_port_run();
    nimble_port_freertos_deinit();
}

void vault_ble_init(void)
{
    request_lock = xSemaphoreCreateMutexStatic(&request_lock_storage);
    if (nvs_flash_init() != ESP_OK || nimble_port_init() != ESP_OK) {
        ESP_LOGE("vault_ble", "BLE initialization failed");
        return;
    }
    ble_hs_cfg.sync_cb = synchronize;
    ble_hs_cfg.sm_io_cap = BLE_HS_IO_DISPLAY_ONLY;
    ble_hs_cfg.sm_bonding = 1;
    ble_hs_cfg.sm_mitm = 1;
    ble_hs_cfg.sm_sc = 1;
    ble_hs_cfg.sm_our_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.sm_their_key_dist = BLE_SM_PAIR_KEY_DIST_ENC | BLE_SM_PAIR_KEY_DIST_ID;
    ble_hs_cfg.store_status_cb = ble_store_util_status_rr;
    ble_store_config_init();
    ble_svc_gap_init();
    ble_svc_gatt_init();
    if (ble_svc_gap_device_name_set(name) ||
        ble_gatts_count_cfg(services) || ble_gatts_add_svcs(services)) {
        ESP_LOGE("vault_ble", "Unable to register GATT service");
        return;
    }
    nimble_port_freertos_init(host_task);
}
