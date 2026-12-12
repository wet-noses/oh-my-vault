#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { VAULT_BLE_MAX_CIPHERTEXT = 513, VAULT_BLE_MAX_RESPONSE = 512 };
void vault_ble_enable_pairing(void);
void vault_ble_init(void);
bool vault_ble_connected(void);
bool vault_ble_pairing(void);
bool vault_ble_card_active(void);
void vault_ble_service(void);
void vault_ble_decipher_worker(void);
