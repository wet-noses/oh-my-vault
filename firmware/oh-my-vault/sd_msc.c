#include "sd_msc.h"
#include "sd_pq.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#include "board.h"
#include "driver/sdmmc_host.h"
#include "esp_attr.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "picokeys.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "sd_crypto.h"
#include "sdmmc_cmd.h"
#include "tusb.h"

enum { SECTOR_SIZE = SD_BLOCK_SIZE, READ_SECTORS = 4 };
static SemaphoreHandle_t card_lock;
static StaticSemaphore_t card_lock_storage;
static sdmmc_card_t card;
static bool host_active;
static atomic_int status = SD_MSC_UNAVAILABLE;
static atomic_uint progress;
// Only accessed under card_lock. Keep SD DMA independent of TinyUSB's
// endpoint storage, including when a partial request shifts the USB pointer.
// Reserve one full journal group at link time. USB and local I/O are
// mutually exclusive and the independent USB cap remains READ_SECTORS.
static DMA_ATTR uint8_t sector[OMV_GROUP * SECTOR_SIZE];
_Static_assert(sizeof(sector) >= READ_SECTORS * SECTOR_SIZE, "SD staging smaller than USB request");

static uint8_t plain_sector[SECTOR_SIZE];
static sd_crypto_t crypto;
static bool crypto_open;
static sdmmc_cid_t ejected_cid;
static atomic_bool may_encrypt, pq_card;
static bool card_changed; // Only accessed under card_lock.

bool oh_my_vault_sd_is_pq(void) { return atomic_load(&pq_card); }

// Keep only a stage number in RTC memory, never LBAs, codes or data.
// A stage is a diagnostic hint, not proof of the cause of the reset.
enum sd_stage { IDLE, PROBE, LAYOUT, MSC_READ, MSC_WRITE, MSC_BATCH, RELEASE,
                LOCAL_READ, LOCAL_WRITE, STAGES };
static RTC_NOINIT_ATTR volatile uint32_t last_stage;
static char reset_detail[32];
static bool small_local_io;

static void mark_stage(enum sd_stage stage)
{
    last_stage = 0x4f4d5600u | stage;
}

const char *oh_my_vault_sd_reset(void)
{
    return reset_detail;
}

static void note_reset(const char *reason)
{
    static const char *const names[STAGES] = {
        "idle", "probe", "layout", "read", "write", "read 2K",
        "release", "local read", "local write"
    };
    uint32_t index = last_stage ^ 0x4f4d5600u;
    // If a watchdog or panic interrupted local I/O, retry only at the
    // previously used 2 KiB size after the operator chooses Reload.
    if (index==LOCAL_READ || index==LOCAL_WRITE) small_local_io=true;
    snprintf(reset_detail, sizeof(reset_detail), "%s / %s", reason,
             index < STAGES ? names[index] : "unknown");
}

sd_msc_status_t oh_my_vault_sd_status(void)
{
    return atomic_load(&status);
}

unsigned oh_my_vault_sd_progress(void)
{
    return atomic_load(&progress);
}

static bool ready(void)
{
    sd_msc_status_t state = oh_my_vault_sd_status();
    return state == SD_MSC_READY || state == SD_MSC_ENCRYPTED || state == SD_MSC_READ_ONLY;
}

static void release_card(sd_msc_status_t next)
{
    if (crypto_open) {
        sd_crypto_close(&crypto);
        crypto_open = false;
        mbedtls_platform_zeroize(plain_sector, sizeof(plain_sector));
        mbedtls_platform_zeroize(sector, sizeof(sector));
    }
    if (host_active) {
        mark_stage(RELEASE);
        sdmmc_host_deinit();
        mark_stage(IDLE);
        host_active = false;
    }
    atomic_store(&status, next);
}

static bool init_card(void)
{
    sdmmc_host_t host = SDMMC_HOST_DEFAULT();
    host.slot = SDMMC_HOST_SLOT_1;
    sdmmc_slot_config_t slot = SDMMC_SLOT_CONFIG_DEFAULT();
    slot.width = 4;
    slot.flags = SDMMC_SLOT_FLAG_INTERNAL_PULLUP;
    slot.clk = BOARD_SD_CLK;
    slot.cmd = BOARD_SD_CMD;
    slot.d0 = BOARD_SD_D0;
    slot.d1 = BOARD_SD_D1;
    slot.d2 = BOARD_SD_D2;
    slot.d3 = BOARD_SD_D3;
    if (sdmmc_host_init() != ESP_OK) {
        return false;
    }
    host_active = true;
    memset(&card, 0, sizeof(card));
    return sdmmc_host_init_slot(host.slot, &slot) == ESP_OK &&
           sdmmc_card_init(&host, &card) == ESP_OK &&
           card.csd.sector_size == SECTOR_SIZE &&
           card.csd.capacity > SD_HEADER_BLOCKS && card.csd.capacity <= UINT32_MAX;
}

static bool probe_card(void)
{
    mark_stage(PROBE);
    bool ok = init_card();
    mark_stage(IDLE);
    return ok;
}

static bool read_header(unsigned copy, sd_header_t *header)
{
    if (sdmmc_read_sectors(&card, sector, copy, 1) != ESP_OK) {
        return false;
    }
    memcpy(header, sector, sizeof(*header));
    return true;
}

// The conversion task owns card_lock. Keep only the first driver failure,
// including when a subsequent status probe also fails.
static const char *io_op;
static esp_err_t io_code;
static bool write_attempted;
static char error_message[48];

const char *oh_my_vault_sd_error(void)
{
    return error_message;
}

static bool io_result(const char *op, esp_err_t code)
{
    if (code != ESP_OK && !io_op) {
        io_op = op;
        io_code = code;
    }
    return code == ESP_OK;
}

_Static_assert(OMV_GROUP % READ_SECTORS == 0, "SD read check needs whole chunks");
static uint64_t read_us, write_us;

static unsigned local_limit(void)
{
    return small_local_io ? READ_SECTORS : OMV_GROUP;
}

static bool read_blocks(uint32_t pos, unsigned n, uint8_t *out)
{
    // Probes read directly into the shared area. Never split an aliased
    // request since the second chunk would overwrite the first.
    if (out==sector && n>READ_SECTORS) return false;
    const unsigned limit=local_limit();
    int64_t start=esp_timer_get_time();
    mark_stage(LOCAL_READ);
    bool ok=true;
    for (unsigned i=0;i<n && ok;) {
        unsigned count=n-i;
        if (count>limit) count=limit;
        ok=io_result("Read",sdmmc_read_sectors(&card,sector,pos+i,count));
        if (ok && out!=sector) memcpy(out+i*SECTOR_SIZE,sector,count*SECTOR_SIZE);
        i+=count;
    }
    mark_stage(IDLE);
    read_us+=esp_timer_get_time()-start;
    return ok;
}

static bool write_blocks(uint32_t pos, unsigned n, const uint8_t *data)
{
    const unsigned limit=local_limit();
    int64_t start=esp_timer_get_time();
    mark_stage(LOCAL_WRITE);
    bool ok=true;
    for (unsigned i=0;i<n && ok;) {
        unsigned count=n-i;
        if (count>limit) count=limit;
        memcpy(sector,data+i*SECTOR_SIZE,count*SECTOR_SIZE);
        write_attempted=true;
        ok=io_result("Write",sdmmc_write_sectors(&card,sector,pos+i,count));
        i+=count;
    }
    mark_stage(IDLE);
    write_us+=esp_timer_get_time()-start;
    return ok;
}

// Check the wide transfer against four short reads before any conversion
// writes. The card lock excludes MSC and the card identity was rechecked.
// A discrepancy stops this attempt. Only an explicit retry can proceed.
static bool check_local_io(uint8_t *work)
{
    if (small_local_io) return true;
    if (!read_blocks(0,OMV_GROUP,work)) return false;
    for (unsigned i=0; i<OMV_GROUP; i+=READ_SECTORS) {
        if (!read_blocks(i,READ_SECTORS,sector)) return false;
        if (memcmp(sector,work+i*SECTOR_SIZE,READ_SECTORS*SECTOR_SIZE)) {
            io_op="8K compare";
            return false;
        }
    }
    return true;
}

static atomic_bool paused;
static atomic_uint rate, eta, read_pct, write_pct, io_kib;
unsigned oh_my_vault_sd_read_pct(void) { return atomic_load(&read_pct); }
unsigned oh_my_vault_sd_write_pct(void) { return atomic_load(&write_pct); }
unsigned oh_my_vault_sd_io_kib(void) { return atomic_load(&io_kib); }
static int64_t started_us;
static uint64_t processed;
void oh_my_vault_sd_pause(void) { atomic_store(&paused,true); }
static bool pause_requested(void) { return atomic_load(&paused); }
unsigned oh_my_vault_sd_rate(void) { return atomic_load(&rate); }
unsigned oh_my_vault_sd_eta(void) { return atomic_load(&eta); }

static void report(unsigned done, unsigned total, unsigned sectors)
{
    if (!total) { atomic_store(&progress,10000); return; }
    int64_t now_us=esp_timer_get_time();
    // Exclude the PIN KDF, bitmap restore and first group from timing.
    if (!started_us) {
        started_us=now_us;
        read_us=write_us=0;
    } else processed+=sectors;
    uint64_t elapsed=now_us-started_us, ms=elapsed/1000;
    atomic_store(&progress,(uint64_t)done*9999/total);
    if (ms>=1000 && done>1) {
        atomic_store(&read_pct,(unsigned)(read_us*100/elapsed));
        atomic_store(&write_pct,(unsigned)(write_us*100/elapsed));
        atomic_store(&rate,(unsigned)(processed*500/ms));
        atomic_store(&eta,(unsigned)((ms*(total-done)/(done-1)+59999)/60000));
    }
    static TickType_t last;
    TickType_t now=xTaskGetTickCount();
    if (now-last>=pdMS_TO_TICKS(250)) {
        vTaskDelay(1);
        last=now;
    }
}

static sd_msc_status_t identify_card(void)
{
    sd_header_t header;
    omv_disk_t probe = {.sectors = card.csd.capacity, .read = read_blocks, .scratch = sector};
    bool pq=false;
    omv_state_t state=omv_probe_format(&probe,&pq);
    atomic_store(&pq_card,pq);
    switch (state) {
    case OMV_FORWARD: return SD_MSC_PAUSED_ENC;
    case OMV_REVERSE: return SD_MSC_PAUSED_DEC;
    case OMV_SEALED: return SD_MSC_SEALED;
    case OMV_DAMAGED: return SD_MSC_DAMAGED;
    case OMV_READ_ERROR: return SD_MSC_IO_ERROR;
    case OMV_PLAIN: break;
    }
    bool found = false;
    bool failed = false;
    for (unsigned copy = 0; copy < SD_HEADER_BLOCKS; copy++) {
        if (!read_header(copy, &header)) {
            failed = true;
            continue;
        }
        found |= sd_header_present(&header);
        if (sd_header_ready(&header, card.csd.capacity - SD_HEADER_BLOCKS)) {
            return SD_MSC_LOCKED;
        }
    }
    if (found) {
        return SD_MSC_INCOMPLETE;
    }
    return failed ? SD_MSC_IO_ERROR : SD_MSC_READY;
}

static sd_msc_status_t card_type(void)
{
    mark_stage(LAYOUT);
    sd_msc_status_t type = identify_card();
    mark_stage(IDLE);
    return type;
}

void oh_my_vault_sd_reload(bool read_only)
{
    if (!card_lock || xSemaphoreTake(card_lock, 0) != pdTRUE) {
        return;
    }
    if (!ready() || !tud_mounted()) {
        may_encrypt = false;
        release_card(SD_MSC_UNAVAILABLE);
        if (probe_card()) {
            sd_msc_status_t type = card_type();
            if (read_only && type == SD_MSC_READY) type = SD_MSC_READ_ONLY;
            atomic_store(&status, type);
        } else {
            release_card(SD_MSC_UNAVAILABLE);
        }
    }
    xSemaphoreGive(card_lock);
}

void oh_my_vault_sd_init(void)
{
    card_lock = xSemaphoreCreateMutexStatic(&card_lock_storage);
    // A failed enumeration must not turn into a reboot loop. Leave the
    // display and CCID available. Reload is the explicit retry.
    esp_reset_reason_t reset = esp_reset_reason();
    switch (reset) {
    case ESP_RST_PANIC:
    case ESP_RST_CPU_LOCKUP:
        note_reset("Crash");
        atomic_store(&status, SD_MSC_PANIC);
        break;
    case ESP_RST_WDT:
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
        note_reset(reset == ESP_RST_INT_WDT ? "INT WDT" :
                   reset == ESP_RST_TASK_WDT ? "TASK WDT" : "WDT");
        atomic_store(&status, SD_MSC_WATCHDOG);
        break;
    case ESP_RST_BROWNOUT:
    case ESP_RST_PWR_GLITCH:
        atomic_store(&status, SD_MSC_POWER);
        break;
    default:
        oh_my_vault_sd_reload(false);
        break;
    }
    mark_stage(IDLE);
}

bool oh_my_vault_sd_unlock(const uint8_t *pin, size_t pin_size)
{
    if (!card_lock || xSemaphoreTake(card_lock, 0) != pdTRUE) {
        return false;
    }
    sd_header_t header;
    uint8_t key[SD_KEY_SIZE];
    bool success = false;
    if (oh_my_vault_sd_status() == SD_MSC_LOCKED) {
        for (unsigned copy = 0; copy < SD_HEADER_BLOCKS; copy++) {
            if (read_header(copy, &header) &&
                sd_header_ready(&header, card.csd.capacity - SD_HEADER_BLOCKS) &&
                sd_header_unwrap(&header, pin, pin_size, key) == 0 &&
                sd_crypto_open(&crypto, key) == 0) {
                crypto_open = true;
                atomic_store(&status, SD_MSC_ENCRYPTED);
                success = true;
                break;
            }
        }
    }
    mbedtls_platform_zeroize(key, sizeof(key));
    xSemaphoreGive(card_lock);
    return success;
}

bool oh_my_vault_sd_can_encrypt(void)
{
    sd_msc_status_t s = oh_my_vault_sd_status();
    return s == SD_MSC_PAUSED_ENC || (s == SD_MSC_EJECTED && may_encrypt) ||
           (s == SD_MSC_READY && !tud_mounted()) || s == SD_MSC_RESTORED;
}

// Called with card_lock held. Re-enumerate after the potentially long
// PIN/UIF wait and compare the CID before allowing any sector writes.
omv_result_t sd_pq_request(sd_pq_job_t *job)
{
    sdmmc_cid_t cid=card.cid;
    uint32_t sectors=card.csd.capacity;
    omv_result_t rc=sd_pq_dispatch(job);
    release_card(oh_my_vault_sd_status());
    if (!probe_card() || sectors!=card.csd.capacity || memcmp(&cid,&card.cid,sizeof(cid))) {
        card_changed=true;
        io_op="Card changed";
        return OMV_IO;
    }
    return rc;
}

omv_result_t oh_my_vault_sd_convert(bool decrypt, bool undo, const uint8_t *pin, size_t pin_size)
{
    if (!card_lock || xSemaphoreTake(card_lock, 0) != pdTRUE) return OMV_WRONG_STATE;
    sd_msc_status_t s = oh_my_vault_sd_status();
    omv_result_t result = OMV_WRONG_STATE;
    if (undo ? (s != SD_MSC_PAUSED_ENC || !decrypt) : decrypt ? (s != SD_MSC_SEALED && s != SD_MSC_PAUSED_DEC)
                : !oh_my_vault_sd_can_encrypt()) goto out;

    omv_state_t expected = undo ? OMV_FORWARD : decrypt ? (s == SD_MSC_SEALED ? OMV_SEALED : OMV_REVERSE)
                                   : (s == SD_MSC_PAUSED_ENC ? OMV_FORWARD : OMV_PLAIN);
    sdmmc_cid_t cid = (s == SD_MSC_EJECTED || s == SD_MSC_RESTORED) ? ejected_cid : card.cid;
    may_encrypt = false;
    io_op = NULL;
    card_changed = false;
    io_code = ESP_OK;
    write_attempted = false;
    started_us=0;
    processed=0;
    atomic_store(&paused,false);
    atomic_store(&read_pct,0);
    atomic_store(&write_pct,0);
    atomic_store(&io_kib,0);
    atomic_store(&rate,0);
    atomic_store(&eta,0);
    atomic_store(&progress, 0);
    release_card(decrypt ? SD_MSC_DECRYPTING : SD_MSC_ENCRYPTING);
    if (!probe_card()) {
        result = OMV_IO;
        io_op = "Card init";
        release_card(SD_MSC_IO_ERROR);
        goto out;
    }
    if (memcmp(&cid, &card.cid, sizeof(cid))) {
        release_card(SD_MSC_IO_ERROR);
        goto out;
    }
    sd_msc_status_t actual = card_type();
    if (actual != (expected == OMV_PLAIN ? SD_MSC_READY : s)) {
        if (actual == SD_MSC_IO_ERROR) {
            result = OMV_IO;
            if (!io_op) io_op = "Header read";
        }
        if (actual == SD_MSC_DAMAGED) result = OMV_CORRUPT;
        release_card(SD_MSC_IO_ERROR);
        goto out;
    }
    // Both buffers are allocated before the first write. Do not expose a
    // partially transformed disk to MSC, even if USB connects during the job.
    const size_t size = SECTOR_SIZE * OMV_GROUP;
    omv_disk_t d = { .sectors = card.csd.capacity, .read = read_blocks,
        .write = write_blocks, .progress = report, .pause=pause_requested,
        .data = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT),
        .scratch = heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT) };
    atomic_store(&io_kib,local_limit()*SECTOR_SIZE/1024);
    if (!d.data || !d.scratch) result=OMV_NO_MEMORY;
    else if (!check_local_io(d.data)) result=OMV_IO;
    else if (undo) result=omv_undo(&d,pin,pin_size);
    else result=omv_convert(&d,expected,pin,pin_size);
    if (result==OMV_IO) small_local_io=true;
    mbedtls_platform_zeroize(sector, sizeof(sector));
    if (d.data) mbedtls_platform_zeroize(d.data,size);
    if (d.scratch) mbedtls_platform_zeroize(d.scratch,size);
    heap_caps_free(d.data);
    heap_caps_free(d.scratch);
    if (result == OMV_SUCCESS && decrypt) {
        // Wait for explicit Reload before publishing plaintext over USB.
        ejected_cid = card.cid;
        release_card(SD_MSC_RESTORED);
    } else if (card_changed) {
        release_card(SD_MSC_IO_ERROR);
    } else if (result == OMV_LAYOUT || (!write_attempted && expected==OMV_PLAIN && result!=OMV_IO)) {
        ejected_cid = card.cid;
        may_encrypt = true;
        release_card(SD_MSC_EJECTED);
    } else {
        if (result == OMV_IO && !io_op) io_op = "Verify";
        sd_msc_status_t after = card_type();
        if (result==OMV_PAUSED && after!=(decrypt ? SD_MSC_PAUSED_DEC : SD_MSC_PAUSED_ENC))
            result=OMV_IO;
        if (result == OMV_SUCCESS && after != SD_MSC_SEALED) result = OMV_IO;
        if (result == OMV_SUCCESS) {
            release_card(SD_MSC_SEALED);
        } else if (after == SD_MSC_READY || after == SD_MSC_IO_ERROR) {
            release_card(SD_MSC_IO_ERROR);
        } else {
            atomic_store(&status, after);
        }
    }
out:
    if (result == OMV_IO) {
        const char *phase = !write_attempted ? "No writes" :
            oh_my_vault_sd_status() == SD_MSC_PAUSED_ENC ? "Resume Encrypt" :
            oh_my_vault_sd_status() == SD_MSC_PAUSED_DEC ? "Resume Decrypt" : "Check SD";
        if (io_code != ESP_OK)
            snprintf(error_message, sizeof(error_message), "%s 0x%x\n%s", io_op,
                     (unsigned)io_code, phase);
        else
            snprintf(error_message, sizeof(error_message), "%s failed\n%s",
                     io_op ? io_op : "Verify", phase);
    }
    xSemaphoreGive(card_lock);
    return result;
}

bool tud_msc_test_unit_ready_cb(uint8_t lun)
{
    if (lun == 0 && ready()) {
        return true;
    }
    tud_msc_set_sense(lun, SCSI_SENSE_NOT_READY, 0x3a, 0x00);
    return false;
}

void tud_msc_inquiry_cb(uint8_t lun, uint8_t vendor[8], uint8_t product[16], uint8_t revision[4])
{
    (void)lun;
    memcpy(vendor, "OMV     ", 8);
    memcpy(product, "microSD reader  ", 16);
    memcpy(revision, "1.0 ", 4);
}

void tud_msc_capacity_cb(uint8_t lun, uint32_t *blocks, uint16_t *block_size)
{
    *blocks = 0;
    *block_size = SECTOR_SIZE;
    if (lun == 0 && card_lock && xSemaphoreTake(card_lock, pdMS_TO_TICKS(100)) == pdTRUE) {
        if (ready()) {
            *blocks = card.csd.capacity - (crypto_open ? SD_HEADER_BLOCKS : 0);
        }
        xSemaphoreGive(card_lock);
    }
}

bool tud_msc_is_writable_cb(uint8_t lun)
{
    sd_msc_status_t s = oh_my_vault_sd_status();
    return lun == 0 && (s == SD_MSC_READY || s == SD_MSC_ENCRYPTED);
}

bool tud_msc_start_stop_cb(uint8_t lun, uint8_t power, bool start, bool load_eject)
{
    (void)power;
    if (lun != 0) {
        return false;
    }
    if (load_eject && !start) {
        if (!card_lock || xSemaphoreTake(card_lock, pdMS_TO_TICKS(100)) != pdTRUE) {
            return false;
        }
        if (ready()) {
            may_encrypt = oh_my_vault_sd_status() == SD_MSC_READY;
            if (may_encrypt) {
                ejected_cid = card.cid;
            }
            release_card(SD_MSC_EJECTED);
        }
        xSemaphoreGive(card_lock);
    }
    return true;
}

static int32_t transfer(uint8_t lun, uint32_t lba, uint32_t offset,
                        void *buffer, uint32_t size, bool write)
{
    if (lun != 0 || !card_lock ||
        xSemaphoreTake(card_lock, pdMS_TO_TICKS(250)) != pdTRUE) {
        tud_msc_set_sense(lun, SCSI_SENSE_NOT_READY, 0x3a, 0);
        return -1;
    }

    int32_t result = -1;
    uint64_t position = (uint64_t)lba * SECTOR_SIZE + offset;
    uint8_t *bytes = buffer;
    size_t reserved = crypto_open ? SD_HEADER_BLOCKS : 0;
    const bool read_only = oh_my_vault_sd_status() == SD_MSC_READ_ONLY;
    if (write && read_only) {
        tud_msc_set_sense(lun, SCSI_SENSE_DATA_PROTECT, 0x27, 0);
    } else if (!ready()) {
        tud_msc_set_sense(lun, SCSI_SENSE_NOT_READY, 0x3a, 0);
    } else if (position + size > (uint64_t)(card.csd.capacity - reserved) * SECTOR_SIZE ||
               size > INT32_MAX) {
        tud_msc_set_sense(lun, SCSI_SENSE_ILLEGAL_REQUEST, 0x21, 0);
    } else {
        const bool batch_read = !write && !crypto_open;
        mark_stage(batch_read ? MSC_BATCH : (write ? MSC_WRITE : MSC_READ));
        result = size;
        for (size_t left = size; left > 0;) {
            size_t block = position / SECTOR_SIZE;
            size_t within = position % SECTOR_SIZE;
            size_t count;
            esp_err_t error = ESP_OK;
            if (batch_read && within == 0 && left >= SECTOR_SIZE) {
                size_t blocks = left / SECTOR_SIZE;
                if (blocks > READ_SECTORS) blocks = READ_SECTORS;
                count = blocks * SECTOR_SIZE;
                error = sdmmc_read_sectors(&card, sector, block, blocks);
                if (error == ESP_OK) memcpy(bytes, sector, count);
            } else {
                // Partial sectors need read/modify/write. Legacy v1 unlocked
                // volumes still have a header offset and a per-LBA XTS tweak.
                count = SECTOR_SIZE - within;
                if (count > left) count = left;
                if (!write || count != SECTOR_SIZE) {
                    error = sdmmc_read_sectors(&card, sector, block + reserved, 1);
                    if (error == ESP_OK && crypto_open &&
                        sd_crypto_sector(&crypto, false, block, sector, plain_sector) != 0) {
                        error = ESP_FAIL;
                    }
                }
                if (error == ESP_OK) {
                    uint8_t *data = crypto_open ? plain_sector : sector;
                    if (write) {
                        memcpy(data + within, bytes, count);
                        if (crypto_open && sd_crypto_sector(&crypto, true, block, data, sector) != 0) {
                            error = ESP_FAIL;
                        } else {
                            error = sdmmc_write_sectors(&card, sector, block + reserved, 1);
                        }
                    } else {
                        memcpy(bytes, data + within, count);
                    }
                }
            }
            if (error != ESP_OK) {
                release_card(write ? SD_MSC_USB_WRITE_ERROR : SD_MSC_USB_READ_ERROR);
                tud_msc_set_sense(lun, SCSI_SENSE_MEDIUM_ERROR, write ? 0x0c : 0x11, 0);
                result = -1;
                break;
            }
            left -= count;
            bytes += count;
            position += count;
        }
        mark_stage(IDLE);
    }
    if (crypto_open) {
        mbedtls_platform_zeroize(plain_sector, sizeof(plain_sector));
    }
    xSemaphoreGive(card_lock);
    return result;
}

int32_t tud_msc_read10_cb(uint8_t lun, uint32_t lba, uint32_t offset, void *buffer, uint32_t size)
{
    return transfer(lun, lba, offset, buffer, size, false);
}

int32_t tud_msc_write10_cb(uint8_t lun, uint32_t lba, uint32_t offset, uint8_t *buffer, uint32_t size)
{
    return transfer(lun, lba, offset, buffer, size, true);
}

int32_t tud_msc_scsi_cb(uint8_t lun, const uint8_t command[16], void *buffer, uint16_t size)
{
    (void)buffer;
    (void)size;
    if (lun == 0 && (command[0] == 0x35 || command[0] == 0x1e)) {
        return 0; // Writes complete synchronously. The card slot has no removal latch.
    }
    tud_msc_set_sense(lun, SCSI_SENSE_ILLEGAL_REQUEST, 0x20, 0);
    return -1;
}
