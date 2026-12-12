#include "vault_ui.h"

#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#include "board.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/spi_master.h"
#include "esp_lcd_jd9853.h"
#include "esp_lcd_panel_io.h"
#include "esp_lcd_panel_ops.h"
#include "esp_lcd_touch_axs5106.h"
#include "esp_log.h"
#include "esp_lvgl_port.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lvgl.h"
#include "mbedtls/platform_util.h"
#include "sd_msc.h"
#include "vault_ble.h"

// RGB565, two DMA buffers of 16 rows instead of 32. The 11,008 bytes
// saved cover the 6,144 additional bytes reserved for SDMMC staging.
enum { DRAW_ROWS = 16 };
enum { MAX_PIN_LENGTH = 32, PAIRING_CODE_HIDDEN = 1000000, PIN_PRESENT_TIMEOUT_MS = 2000,
       PIN_SUBMITTED_NOTICE_MS = 1000, PIN_DELETE = 10 };
enum pin_state { PIN_IDLE, PIN_REQUESTED, PIN_ENTRY, PIN_SUBMITTED, PIN_CANCELLED };
enum sd_action { SD_ACTION_UNLOCK, SD_ACTION_ENCRYPT, SD_ACTION_DECRYPT, SD_ACTION_UNDO };

static atomic_bool display_ready;
static atomic_bool usb_mounted;
static atomic_bool touch_pending;
static atomic_uint pairing_code = PAIRING_CODE_HIDDEN;
static atomic_bool sd_running;
static _Atomic(const char *) notice;
static enum sd_action selected_action;
static sd_msc_status_t selected_state;
static lv_obj_t *encrypt_button, *decrypt_button, *reload_button;
static lv_obj_t *confirm_title, *confirm_detail;
static SemaphoreHandle_t pin_lock;
static StaticSemaphore_t pin_lock_storage;
static struct {
    enum pin_state state;
    const char *title;
    TickType_t displayed_at;
    uint8_t digits[MAX_PIN_LENGTH];
    uint8_t count, minimum, maximum;
} pin;

static bool confirming_sd;
static lv_obj_t *home, *modal, *pin_title, *pin_mask, *warning;
static lv_obj_t *pin_hint, *pin_submit;
static lv_indev_t *touch_input;
static bool show_pin_submission;
static uint32_t pin_submission_tick;
static lv_obj_t *usb_status, *sd_status, *ble_status;
static lv_obj_t *sd_action_button, *read_only_button, *undo_button, *pause_button;

static void read_touch(lv_indev_t *input, lv_indev_data_t *data)
{
    static bool pressed;
    static bool wait_for_release;
    esp_lcd_touch_handle_t touch = lv_indev_get_driver_data(input);
    esp_lcd_touch_point_data_t point;
    uint8_t count = 0;
    data->state = LV_INDEV_STATE_RELEASED;

    if (esp_lcd_touch_read_data(touch) != ESP_OK ||
        esp_lcd_touch_get_data(touch, &point, &count, 1) != ESP_OK ||
        (count && (point.x >= BOARD_LCD_WIDTH || point.y >= BOARD_LCD_HEIGHT))) {
        if (pressed) {
            // Cancel the gesture so a bad sample cannot accept the current button.
            lv_indev_reset(input, NULL);
            wait_for_release = true;
        }
        pressed = false;
        return;
    }

    if (!count) {
        wait_for_release = false;
        pressed = false;
    } else if (!wait_for_release) {
        data->point.x = point.x;
        data->point.y = point.y;
        data->state = LV_INDEV_STATE_PRESSED;
        pressed = true;
    }
}

static esp_err_t init_display(void)
{
    const spi_bus_config_t spi = {
        .sclk_io_num = BOARD_LCD_SCLK, .mosi_io_num = BOARD_LCD_MOSI,
        .miso_io_num = -1, .quadwp_io_num = -1, .quadhd_io_num = -1,
        .max_transfer_sz = BOARD_LCD_WIDTH * DRAW_ROWS * 2,
    };
    esp_err_t error = spi_bus_initialize(SPI2_HOST, &spi, SPI_DMA_CH_AUTO);
    if (error != ESP_OK) {
        return error;
    }

    esp_lcd_panel_io_handle_t io;
    esp_lcd_panel_io_spi_config_t spi_io =
        JD9853_PANEL_IO_SPI_CONFIG(BOARD_LCD_CS, BOARD_LCD_DC, NULL, NULL);
    spi_io.pclk_hz = 40 * 1000 * 1000;
    error = esp_lcd_new_panel_io_spi((esp_lcd_spi_bus_handle_t)SPI2_HOST, &spi_io, &io);
    if (error != ESP_OK) {
        return error;
    }
    esp_lcd_panel_handle_t panel;
    const esp_lcd_panel_dev_config_t display = {
        .reset_gpio_num = BOARD_LCD_RESET, .rgb_ele_order = LCD_RGB_ELEMENT_ORDER_RGB,
        .bits_per_pixel = 16,
    };
    if ((error = esp_lcd_new_panel_jd9853(io, &display, &panel)) != ESP_OK ||
        (error = esp_lcd_panel_reset(panel)) != ESP_OK ||
        (error = esp_lcd_panel_init(panel)) != ESP_OK ||
        (error = esp_lcd_panel_set_gap(panel, BOARD_LCD_COLUMN_OFFSET, 0)) != ESP_OK ||
        (error = esp_lcd_panel_invert_color(panel, true)) != ESP_OK ||
        (error = esp_lcd_panel_disp_on_off(panel, true)) != ESP_OK) {
        return error;
    }

    i2c_master_bus_handle_t bus;
    const i2c_master_bus_config_t i2c = {
        .i2c_port = I2C_NUM_0, .sda_io_num = BOARD_I2C_SDA, .scl_io_num = BOARD_I2C_SCL,
        .clk_source = I2C_CLK_SRC_DEFAULT, .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    if ((error = i2c_new_master_bus(&i2c, &bus)) != ESP_OK) {
        return error;
    }
    i2c_master_dev_handle_t touch_io;
    const i2c_device_config_t device = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = ESP_LCD_TOUCH_IO_I2C_AXS5106_ADDRESS,
        .scl_speed_hz = 400000,
    };
    if ((error = i2c_master_bus_add_device(bus, &device, &touch_io)) != ESP_OK) {
        return error;
    }
    esp_lcd_touch_handle_t touch;
    const esp_lcd_touch_config_t touchscreen = {
        .x_max = BOARD_LCD_WIDTH - 1, .y_max = BOARD_LCD_HEIGHT - 1,
        .rst_gpio_num = BOARD_TOUCH_RESET, .int_gpio_num = GPIO_NUM_NC,
        .flags.mirror_y = true,
    };
    if ((error = esp_lcd_touch_new_i2c_axs5106(touch_io, &touchscreen, &touch)) != ESP_OK) {
        return error;
    }

    const lvgl_port_cfg_t port = ESP_LVGL_PORT_INIT_CONFIG();
    if ((error = lvgl_port_init(&port)) != ESP_OK) {
        return error;
    }
    const lvgl_port_display_cfg_t display_cfg = {
        .io_handle = io, .panel_handle = panel, .buffer_size = BOARD_LCD_WIDTH * DRAW_ROWS,
        .double_buffer = true, .hres = BOARD_LCD_WIDTH, .vres = BOARD_LCD_HEIGHT,
        .color_format = LV_COLOR_FORMAT_RGB565,
        // Portrait with USB-C at the top. The touch controller uses its own axes.
        .rotation = { .mirror_x = true, .mirror_y = true },
        .flags = { .buff_dma = true, .swap_bytes = true },
    };
    lv_display_t *screen = lvgl_port_add_disp(&display_cfg);
    if (!screen) {
        return ESP_FAIL;
    }
    if (!lvgl_port_lock(1000)) {
        return ESP_ERR_TIMEOUT;
    }
    // Sample the contact and its release even if the controller does not raise an IRQ.
    lv_indev_t *input = lv_indev_create();
    if (!input) {
        lvgl_port_unlock();
        return ESP_FAIL;
    }
    lv_indev_set_type(input, LV_INDEV_TYPE_POINTER);
    lv_indev_set_disp(input, screen);
    lv_indev_set_driver_data(input, touch);
    lv_indev_set_read_cb(input, read_touch);
    lv_timer_set_period(lv_indev_get_read_timer(input), 20);
    touch_input = input;
    lvgl_port_unlock();
    if ((error = gpio_set_direction(BOARD_LCD_BACKLIGHT, GPIO_MODE_OUTPUT)) != ESP_OK) {
        return error;
    }
    return gpio_set_level(BOARD_LCD_BACKLIGHT, 1);
}

bool vault_ui_ready(void)
{
    return atomic_load(&display_ready);
}

void oh_my_vault_ui_card_state(bool usb_ready, bool confirmation_pending)
{
    atomic_store(&usb_mounted, usb_ready);
    atomic_store(&touch_pending, confirmation_pending);
}

void vault_ui_ble_passkey(uint32_t passkey)
{
    atomic_store(&pairing_code, passkey);
}

size_t vault_ui_read_pin(const char *title, uint8_t minimum, uint8_t maximum,
                         uint8_t *output, unsigned timeout_seconds)
{
    if (!vault_ui_ready() || !output || !minimum || maximum > MAX_PIN_LENGTH ||
        minimum > maximum || !timeout_seconds) {
        return 0;
    }
    xSemaphoreTake(pin_lock, portMAX_DELAY);
    if (pin.state != PIN_IDLE) {
        xSemaphoreGive(pin_lock);
        return 0;
    }
    pin.state = PIN_REQUESTED;
    pin.title = title;
    pin.minimum = minimum;
    pin.maximum = maximum;
    xSemaphoreGive(pin_lock);

    const TickType_t requested_at = xTaskGetTickCount();
    size_t count = 0;
    for (;;) {
        xSemaphoreTake(pin_lock, portMAX_DELAY);
        const TickType_t now = xTaskGetTickCount();
        const bool waiting = (pin.state == PIN_REQUESTED &&
                              now - requested_at < pdMS_TO_TICKS(PIN_PRESENT_TIMEOUT_MS)) ||
                             (pin.state == PIN_ENTRY &&
                              now - pin.displayed_at < pdMS_TO_TICKS(timeout_seconds * 1000));
        if (!waiting) {
            if (pin.state == PIN_SUBMITTED) {
                count = pin.count;
                memcpy(output, pin.digits, count);
            }
            mbedtls_platform_zeroize(&pin, sizeof(pin));
            xSemaphoreGive(pin_lock);
            return count;
        }
        xSemaphoreGive(pin_lock);
        vTaskDelay(pdMS_TO_TICKS(40));
    }
}

static lv_obj_t *label(lv_obj_t *parent, int y, const char *text)
{
    lv_obj_t *object = lv_label_create(parent);
    lv_obj_set_pos(object, 10, y);
    lv_obj_set_width(object, BOARD_LCD_WIDTH - 20);
    lv_label_set_long_mode(object, LV_LABEL_LONG_WRAP);
    lv_label_set_text(object, text);
    return object;
}

static void reload_worker(void *arg)
{
    oh_my_vault_sd_reload((uintptr_t)arg != 0);
    atomic_store(&notice, NULL);
    atomic_store(&sd_running, false);
    vTaskDelete(NULL);
}

static void reload_sd(lv_event_t *event)
{
    if (atomic_exchange(&sd_running, true)) return;
    atomic_store(&notice, "Checking card...");
    if (xTaskCreatePinnedToCore(reload_worker, "sd_probe", 8192,
                                lv_event_get_user_data(event), 4, NULL, 0) != pdPASS) {
        atomic_store(&notice, "Not enough memory");
        atomic_store(&sd_running, false);
    }
}

static void pair_ble(lv_event_t *event)
{
    (void)event;
    vault_ble_enable_pairing();
}

static lv_obj_t *button_at(lv_obj_t *screen, int x, int y, int width, int height,
                           const char *text, lv_event_cb_t event, void *argument)
{
    lv_obj_t *object = lv_button_create(screen);
    lv_obj_set_pos(object, x, y);
    lv_obj_set_size(object, width, height);
    lv_obj_t *title = lv_label_create(object);
    lv_label_set_text(title, text);
    lv_obj_center(title);
    lv_obj_add_event_cb(object, event, LV_EVENT_CLICKED, argument);
    return object;
}

static lv_obj_t *button(lv_obj_t *screen, int y, const char *text, lv_event_cb_t event)
{
    return button_at(screen, 10, y, BOARD_LCD_WIDTH - 20, 42, text, event, NULL);
}

static void pause_sd(lv_event_t *event)
{
    (void)event;
    oh_my_vault_sd_pause();
    lv_obj_add_state(pause_button,LV_STATE_DISABLED);
}

static void run_sd_action(void *arg)
{
    enum sd_action action = (enum sd_action)(uintptr_t)arg;
    uint8_t code[MAX_PIN_LENGTH]={0};
    const char *message = "Cancelled";
    bool fresh = action == SD_ACTION_ENCRYPT && selected_state != SD_MSC_PAUSED_ENC;
    bool pq=fresh || (action!=SD_ACTION_UNLOCK && oh_my_vault_sd_is_pq());
    // PQ PIN is requested only by the local smartcard worker after preflight.
    size_t count=pq ? 0 : vault_ui_read_pin("Legacy SD code",16,MAX_PIN_LENGTH,code,120);
    if ((count || pq) && oh_my_vault_sd_status() != selected_state) {
        message = "Card changed";
    } else if (count && action == SD_ACTION_UNLOCK) {
        message = oh_my_vault_sd_unlock(code, count) ? NULL : "Unlock failed";
    } else if (count || pq) {
        bool undo=action==SD_ACTION_UNDO;
        bool decrypt = undo || action == SD_ACTION_DECRYPT;
        atomic_store(&notice, NULL);
        switch (oh_my_vault_sd_convert(decrypt, undo, pq ? NULL : code, count)) {
        case OMV_PAUSED: message = decrypt ? "Paused: Decrypt" : "Paused: Encrypt"; break;
        case OMV_SUCCESS: message = decrypt ? "Decrypted.\nSafe to remove" : "Encrypted.\nSafe to remove"; break;
        case OMV_CANCELLED: break;
        case OMV_PIN_ERROR: message = "Check OpenPGP PIN"; break;
        case OMV_PIN_BLOCKED: message = "OpenPGP PIN blocked"; break;
        case OMV_PQ_ERROR: message = "Check PQ key / busy"; break;
        case OMV_SETUP_ABORT: message = "Setup interrupted\nUse Undo Encrypt"; break;
        case OMV_BAD_CODE: message = "Check SD code"; break;
        case OMV_LAYOUT: message = "Check exFAT / gap"; break;
        case OMV_CORRUPT: message = "SD metadata error"; break;
        case OMV_NO_MEMORY: message = "Low RAM\nNo writes"; break;
        case OMV_RANDOM_FAIL: message = "RNG failed\nNo writes"; break;
        case OMV_WRAP_FAIL: message = "Key setup failed\nNo writes"; break;
        case OMV_AUTH_FAIL: message = "HMAC failed\nNo writes"; break;
        case OMV_XTS_FAIL: message = "XTS failed"; break;
        case OMV_IO: message = oh_my_vault_sd_error(); break;
        default: message = "Check card / eject"; break;
        }
    }
    mbedtls_platform_zeroize(code, sizeof(code));
    atomic_store(&notice, message);
    atomic_store(&sd_running, false);
    vTaskDelete(NULL);
}

static void confirm_sd(lv_event_t *event)
{
    (void)event;
    confirming_sd = false;
    if (selected_state != oh_my_vault_sd_status()) {
        atomic_store(&notice, "Card changed");
        return;
    }
    if (atomic_exchange(&sd_running, true)) return;
    atomic_store(&notice, "Checking code...");
    if (xTaskCreate(run_sd_action, "sd_action", 12288, (void *)(uintptr_t)selected_action,
                    4, NULL) != pdPASS) {
        atomic_store(&notice, "Not enough memory");
        atomic_store(&sd_running, false);
    }
}

static void select_sd_action(lv_event_t *event)
{
    if (atomic_load(&sd_running)) return;
    selected_state = oh_my_vault_sd_status();
    selected_action = (enum sd_action)(uintptr_t)lv_event_get_user_data(event);
    if (selected_action == SD_ACTION_UNLOCK) {
        if (selected_state == SD_MSC_LOCKED) confirm_sd(NULL);
        return;
    }
    if (selected_action==SD_ACTION_UNDO) {
        if (selected_state!=SD_MSC_PAUSED_ENC) return;
        lv_label_set_text(confirm_title,"Undo Encrypt?");
        lv_label_set_text(confirm_detail,oh_my_vault_sd_is_pq() ?
                          "Restore with this PQ key and OpenPGP PIN." :
                          "Restore with the original SD code.");
        confirming_sd=true;
        return;
    }
    bool dec = selected_action == SD_ACTION_DECRYPT;
    if (dec ? (selected_state != SD_MSC_SEALED && selected_state != SD_MSC_PAUSED_DEC)
            : !oh_my_vault_sd_can_encrypt()) return;
    bool resume = selected_state == SD_MSC_PAUSED_ENC || selected_state == SD_MSC_PAUSED_DEC;
    bool pq=(!dec && !resume) || oh_my_vault_sd_is_pq();
    lv_label_set_text(confirm_title, resume ? "Resume conversion?" :
                      dec ? "Decrypt microSD?" : "PQ Encrypt exFAT?");
    lv_label_set_text(confirm_detail, pq && (resume || dec) ?
                      (resume ? "Use this PQ key and OpenPGP PIN." : "OpenPGP PIN. Files will become readable.") :
                      resume ? "Use the same SD code to continue." :
                      dec ? "Files will be readable without a code." :
                      "Keep this PQ key. Deleted data may stay readable.");
    confirming_sd = true;
}

static void cancel_sd(lv_event_t *event)
{
    (void)event;
    confirming_sd = false;
}

static void refresh_pin_entry(void)
{
    char mask[13];
    size_t visible = pin.count < sizeof(mask) ? pin.count : sizeof(mask) - 1;
    memset(mask, '*', visible);
    mask[visible] = 0;
    lv_label_set_text_fmt(pin_mask, "%s  (%u)", mask, (unsigned)pin.count);
    if (pin.count >= pin.minimum) {
        lv_label_set_text_static(pin_hint, "Ready to submit");
        lv_obj_remove_state(pin_submit, LV_STATE_DISABLED);
    } else {
        unsigned remaining = pin.minimum - pin.count;
        lv_label_set_text_fmt(pin_hint, "%u more digit%s", remaining, remaining == 1 ? "" : "s");
        lv_obj_add_state(pin_submit, LV_STATE_DISABLED);
    }
}

static void input_key(lv_event_t *event)
{
    unsigned key = (uintptr_t)lv_event_get_user_data(event);
    xSemaphoreTake(pin_lock, portMAX_DELAY);
    if (pin.state == PIN_ENTRY) {
        if (key == PIN_DELETE) {
            if (pin.count) {
                pin.digits[--pin.count] = 0;
            }
        } else if (key <= 9 && pin.count < pin.maximum) {
            pin.digits[pin.count++] = (uint8_t)('0' + key);
        }
        refresh_pin_entry();
    }
    xSemaphoreGive(pin_lock);
}

static void submit_pin(lv_event_t *event)
{
    (void)event;
    xSemaphoreTake(pin_lock, portMAX_DELAY);
    if (pin.state == PIN_ENTRY && pin.count >= pin.minimum) {
        pin.state = PIN_SUBMITTED;
        lv_label_set_text_static(pin_mask, "");
        lv_label_set_text_static(pin_hint, "PIN submitted");
        lv_obj_add_state(pin_submit, LV_STATE_DISABLED);
        pin_submission_tick = lv_tick_get();
        show_pin_submission = true;
    }
    xSemaphoreGive(pin_lock);
}

static void cancel_pin(lv_event_t *event)
{
    (void)event;
    xSemaphoreTake(pin_lock, portMAX_DELAY);
    if (pin.state == PIN_ENTRY) {
        pin.state = PIN_CANCELLED;
    }
    xSemaphoreGive(pin_lock);
}

static void refresh(lv_timer_t *timer)
{
    (void)timer;
    xSemaphoreTake(pin_lock, portMAX_DELAY);
    if (pin.state == PIN_REQUESTED) {
        show_pin_submission = false;
        lv_obj_remove_flag(modal, LV_OBJ_FLAG_HIDDEN);
        lv_label_set_text(pin_title, pin.title);
        lv_indev_wait_release(touch_input);
        pin.displayed_at = xTaskGetTickCount();
        pin.state = PIN_ENTRY;
        refresh_pin_entry();
    }
    if (show_pin_submission && lv_tick_elaps(pin_submission_tick) >= PIN_SUBMITTED_NOTICE_MS) {
        show_pin_submission = false;
    }
    bool showing_pin = pin.state == PIN_ENTRY || show_pin_submission;
    xSemaphoreGive(pin_lock);
    lv_obj_set_flag(modal, LV_OBJ_FLAG_HIDDEN, !showing_pin);
    lv_obj_set_flag(warning, LV_OBJ_FLAG_HIDDEN, showing_pin || !confirming_sd);

    lv_label_set_text(usb_status, atomic_load(&touch_pending) ? "Release BOOT to confirm" :
                      atomic_load(&usb_mounted) ? "USB connected" : "Waiting for USB");
    sd_msc_status_t state = oh_my_vault_sd_status();
    const char *sd_text[] = {
        [SD_MSC_UNAVAILABLE] = "microSD: no card",
        [SD_MSC_READY] = "microSD: reader active",
        [SD_MSC_EJECTED] = "microSD: ejected",
        [SD_MSC_IO_ERROR] = "SD probe error",
        [SD_MSC_USB_READ_ERROR] = "USB read error",
        [SD_MSC_USB_WRITE_ERROR] = "USB write error",
        [SD_MSC_LOCKED] = "microSD: locked",
        [SD_MSC_ENCRYPTED] = "microSD: unlocked",
        [SD_MSC_INCOMPLETE] = "Legacy SD incomplete",
        [SD_MSC_SEALED] = "microSD: encrypted",
        [SD_MSC_PAUSED_ENC] = "Resume Encrypt",
        [SD_MSC_PAUSED_DEC] = "Resume Decrypt",
        [SD_MSC_PANIC] = oh_my_vault_sd_reset(),
        [SD_MSC_WATCHDOG] = oh_my_vault_sd_reset(),
        [SD_MSC_POWER] = "Check power",
        [SD_MSC_READ_ONLY] = "microSD: read only",
        [SD_MSC_DAMAGED] = "Damaged SD header",
        [SD_MSC_RESTORED] = "Decrypted.\nSafe to remove",
    };
    bool busy = atomic_load(&sd_running);
    bool enc = oh_my_vault_sd_can_encrypt();
    bool dec = state == SD_MSC_SEALED || state == SD_MSC_PAUSED_DEC;
    const char *message = atomic_load(&notice);
    bool converting=state==SD_MSC_ENCRYPTING || state==SD_MSC_DECRYPTING;
    lv_obj_set_flag(undo_button,LV_OBJ_FLAG_HIDDEN,busy || state!=SD_MSC_PAUSED_ENC);
    lv_obj_set_flag(pause_button,LV_OBJ_FLAG_HIDDEN,!converting);
    if (!converting) lv_obj_remove_state(pause_button,LV_STATE_DISABLED);
    if (converting) {
        unsigned v=oh_my_vault_sd_progress(), speed=oh_my_vault_sd_rate();
        const char *verb=state==SD_MSC_ENCRYPTING ? "Encrypt" : "Decrypt";
        if (speed) {
            unsigned minutes=oh_my_vault_sd_eta();
            lv_label_set_text_fmt(sd_status,"%s %u.%02u%%\n%u KiB/s ~%u:%02u",
                                  verb,v/100,v%100,speed,minutes/60,minutes%60);
        } else lv_label_set_text_fmt(sd_status,"%s %u.%02u%%\nPreparing...",verb,v/100,v%100);
    } else {
        lv_label_set_text(sd_status, message ? message :
            state == SD_MSC_READY && !enc ? "Eject USB disk first" :
            state == SD_MSC_SEALED && oh_my_vault_sd_is_pq() ? "microSD: PQ locked" : sd_text[state]);
    }
    lv_obj_set_state(encrypt_button, LV_STATE_DISABLED, busy || !enc);
    lv_obj_set_state(decrypt_button, LV_STATE_DISABLED, busy || !dec);
    lv_obj_set_state(reload_button, LV_STATE_DISABLED, busy);
    bool idle = state == SD_MSC_UNAVAILABLE || state == SD_MSC_EJECTED;
    lv_obj_set_flag(read_only_button, LV_OBJ_FLAG_HIDDEN, !idle || busy);
    lv_obj_set_flag(sd_action_button, LV_OBJ_FLAG_HIDDEN, state != SD_MSC_LOCKED || busy);
    unsigned passkey = atomic_load(&pairing_code);
    if (passkey < PAIRING_CODE_HIDDEN) {
        lv_label_set_text_fmt(ble_status, "BLE code %06u", passkey);
    } else if (converting && oh_my_vault_sd_rate()) {
        lv_label_set_text_fmt(ble_status,"R%u%% W%u%% %uK",
            oh_my_vault_sd_read_pct(),oh_my_vault_sd_write_pct(),oh_my_vault_sd_io_kib());
    } else {
        lv_label_set_text(ble_status, vault_ble_connected() ? "BLE connected" :
                          vault_ble_pairing() ? "BLE pairing..." : "Bluetooth LE");
    }
}

void oh_my_vault_ui_init(void)
{
    pin_lock = xSemaphoreCreateMutexStatic(&pin_lock_storage);
    esp_err_t error = init_display();
    if (error != ESP_OK || !lvgl_port_lock(1000)) {
        ESP_LOGE("vault_ui", "Display or touch initialization failed: %s", esp_err_to_name(error));
        return;
    }
    home = lv_screen_active();
    lv_obj_remove_flag(home, LV_OBJ_FLAG_SCROLLABLE);
    label(home, 6, "OMV 3.3 SD PQ");
    usb_status = label(home, 29, "");
    ble_status = label(home, 63, "");
    sd_status = label(home, 88, "");
    encrypt_button = button_at(home, 5, 128, 79, 44, "Encrypt", select_sd_action,
                               (void *)(uintptr_t)SD_ACTION_ENCRYPT);
    decrypt_button = button_at(home, 88, 128, 79, 44, "Decrypt", select_sd_action,
                               (void *)(uintptr_t)SD_ACTION_DECRYPT);
    reload_button = button(home, 178, "Reload microSD", reload_sd);
    button(home, 225, "Pair phone", pair_ble);
    sd_action_button = button(home, 272, "Unlock legacy SD", select_sd_action);

    undo_button=button_at(home,10,272,BOARD_LCD_WIDTH-20,42,"Undo Encrypt",
                          select_sd_action,(void *)(uintptr_t)SD_ACTION_UNDO);
    pause_button=button(home,272,"Pause",pause_sd);
    read_only_button = button_at(home, 10, 272, BOARD_LCD_WIDTH - 20, 42,
                                 "Read only", reload_sd, (void *)(uintptr_t)1);

    // Use full-screen overlays. Hiding the parentless root crashes some
    // LVGL versions when the confirmation dialog is dismissed.
    warning = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(warning);
    lv_obj_remove_flag(warning, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(warning, BOARD_LCD_WIDTH, BOARD_LCD_HEIGHT);
    lv_obj_set_style_bg_color(warning, lv_obj_get_style_bg_color(home, LV_PART_MAIN), 0);
    lv_obj_set_style_bg_opa(warning, LV_OPA_COVER, 0);
    confirm_title = label(warning, 16, "");
    confirm_detail = label(warning, 55, "");
    label(warning, 132, "Keep power on and leave the card in until finished.");
    button(warning, 210, "Continue", confirm_sd);
    button(warning, 263, "Cancel", cancel_sd);

    modal = lv_obj_create(lv_layer_top());
    lv_obj_remove_style_all(modal);
    lv_obj_remove_flag(modal, LV_OBJ_FLAG_SCROLLABLE);
    lv_obj_set_size(modal, BOARD_LCD_WIDTH, BOARD_LCD_HEIGHT);
    lv_obj_set_style_bg_color(modal, lv_obj_get_style_bg_color(home, LV_PART_MAIN), 0);
    lv_obj_set_style_bg_opa(modal, LV_OPA_COVER, 0);
    pin_title = label(modal, 12, "OpenPGP PIN");
    pin_mask = label(modal, 41, "");
    pin_hint = label(modal, 63, "");
    static const char *const keys[] = {
        "1", "2", "3", "4", "5", "6", "7", "8", "9", "Del", "0",
    };
    for (unsigned index = 0; index < sizeof(keys) / sizeof(keys[0]); ++index) {
        unsigned value = index < 9 ? index + 1 : index == 9 ? PIN_DELETE : 0;
        button_at(modal, 9 + (index % 3) * 53, 89 + (index / 3) * 42, 48, 37,
                  keys[index], input_key, (void *)(uintptr_t)value);
    }
    pin_submit = button_at(modal, 90, 270, 72, 41, "OK", submit_pin, NULL);
    lv_obj_add_state(pin_submit, LV_STATE_DISABLED);
    button_at(modal, 10, 270, 72, 41, "Cancel", cancel_pin, NULL);
    refresh(NULL);
    lv_timer_create(refresh, 120, NULL);
    atomic_store(&display_ready, true);
    lvgl_port_unlock();
}
