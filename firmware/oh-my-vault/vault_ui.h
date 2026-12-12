#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

void oh_my_vault_ui_init(void);
void oh_my_vault_ui_card_state(bool usb_ready, bool confirmation_pending);
void vault_ui_ble_passkey(uint32_t passkey);
bool vault_ui_ready(void);
size_t vault_ui_read_pin(const char *title, uint8_t minimum, uint8_t maximum,
                         uint8_t *output, unsigned timeout_seconds);
