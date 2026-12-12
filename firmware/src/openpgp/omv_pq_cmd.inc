// Included in openpgp.c for private access to PIN session cleanup.
#include "omv_pq.h"
#ifdef ESP_PLATFORM
#include "vault_ui.h"
#include "esp_bt.h"
#include "esp_random.h"
#include "tusb.h"
#endif

static int cmd_omv_pq(void) {
    const unsigned op = P1(apdu);
    const bool create = op == 1, unwrap = op == 3;
    if (CLA(apdu) != 0x80 || op < 1 || op > 3 || P2(apdu) != (create ? 0x83 : 0x82))
        return SW_WRONG_P1P2();
    if (apdu.nc != (unwrap ? OMV_WRAP : 0) || apdu.ne != (unwrap ? 32 : OMV_PK))
        return SW_WRONG_LENGTH();
    file_t *slot = file_search_by_fid(EF_OMV_PQ,NULL,SPECIFY_EF);
    file_t *key = file_search_by_fid(EF_PK_DEC,NULL,SPECIFY_EF);
    file_t *algo = file_search_by_fid(EF_ALGO_PRIV2,NULL,SPECIFY_EF);
    file_t *kdf = file_search_by_fid(EF_KDF,NULL,SPECIFY_EF);
    file_t *pw = file_search_by_fid(create ? EF_PW3 : EF_PW1,NULL,SPECIFY_EF);
    if (!slot || !key || !file_has_data(key) || !pw || !file_has_data(pw) ||
        !algo || !file_has_data(algo) || file_get_data(algo)[0] != ALGO_ECDH)
        return SW_REFERENCE_NOT_FOUND();
    if (!tud_mounted() || !kdf || !file_has_data(kdf) ||
        file_get_size(kdf) != sizeof(openpgp_kdf_off) ||
        memcmp(file_get_data(kdf),openpgp_kdf_off,sizeof(openpgp_kdf_off)) ||
        esp_bt_controller_get_status() != ESP_BT_CONTROLLER_STATUS_ENABLED)
        return SW_CONDITIONS_NOT_SATISFIED();
    if (create && file_has_data(slot)) return set_res_sw(0x69,0x86);
    if (!create && (!file_has_data(slot) || file_get_size(slot) != OMV_RECORD))
        return set_res_sw(0x6a,0x88);
    uint8_t pin[32] = {0}, seed[64] = {0}, record[OMV_RECORD] = {0}, pub[65], result[32] = {0};
    mbedtls_ecp_keypair k;
    mbedtls_ecp_keypair_init(&k);
    int status = 0x6985;
    openpgp_kdf_clear_auth();
    size_t n = vault_ui_read_pin(create ? "PQ init: admin PIN" :
                         unwrap ? "PQ unlock: PIN" : "PQ public: PIN",
                         create ? 8 : 6,32,pin,60);
    if (!n || !tud_mounted()) goto cleanup;
    status = check_pin(pw,pin,n);
    mbedtls_platform_zeroize(pin,sizeof(pin));
    if (status != 0x9000) goto cleanup;
    status = 0x6985;
    if ((create ? !has_pw3 : !has_pw2) || wait_button_pressed_fid(EF_UIF_DEC) ||
        !tud_mounted()) goto cleanup;
    status = 0x6400;
    if (load_private_key_ecdsa(&k,key,true) != PICOKEYS_OK ||
        k.grp.id != MBEDTLS_ECP_DP_SECP256R1 ||
        mbedtls_ecp_point_write_binary(&k.grp,&k.Q,MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &n,pub,sizeof(pub)) || n != 65 ||
        load_dek() != PICOKEYS_OK) goto cleanup;
    if (create) {
        if (esp_bt_controller_get_status() != ESP_BT_CONTROLLER_STATUS_ENABLED) goto cleanup;
        esp_fill_random(seed,sizeof(seed));
        esp_fill_random(record,12);
    } else {
        memcpy(record,file_get_data(slot),sizeof(record));
    }
    if (omv_pq_seed(create,dek+IV_SIZE,pub,record,seed)) goto cleanup;
    release_dek();
    openpgp_kdf_clear_auth();
    if (unwrap) {
        if (omv_pq_open(seed,&k,pub,apdu.data,result,random_fill_iterator) || !tud_mounted())
            goto cleanup;
        memcpy(res_APDU,result,sizeof(result));
        res_APDU_size = sizeof(result);
    } else {
        if (omv_pq_public(seed,pub,res_APDU) || !tud_mounted()) goto cleanup;
        if (create) {
            if (file_has_data(slot) ||
                file_put_data(slot,CONST_BYTE_ARRAY(record,sizeof(record))) != PICOKEYS_OK)
                goto cleanup;
            if (!flash_commit_sync(5000u)) goto cleanup;
            if (!file_has_data(slot) || file_get_size(slot) != sizeof(record) ||
                memcmp(record,file_get_data(slot),sizeof(record))) goto cleanup;
        }
        res_APDU_size = OMV_PK;
    }
    signal_private_key_use(EF_UIF_DEC);
    status = 0x9000;
cleanup:
    mbedtls_ecp_keypair_free(&k);
    release_dek();
    openpgp_kdf_clear_auth();
    mbedtls_platform_zeroize(seed,sizeof(seed));
    mbedtls_platform_zeroize(pin,sizeof(pin));
    mbedtls_platform_zeroize(result,sizeof(result));
    return set_res_sw(status >> 8,status & 255);
}

// Called exclusively by the local SD event on the card task. Never accept
// key requests or PINs for this path from an APDU or a BLE peer.
static int sd_rng(void *arg, unsigned char *p, size_t n) {
    (void)arg;
    if (esp_bt_controller_get_status()!=ESP_BT_CONTROLLER_STATUS_ENABLED) return -1;
    esp_fill_random(p,n);
    return 0;
}

omv_result_t openpgp_sd_keys(sd_pq_job_t *job) {
    file_t *slot=file_search_by_fid(EF_OMV_PQ,NULL,SPECIFY_EF);
    file_t *key=file_search_by_fid(EF_PK_DEC,NULL,SPECIFY_EF);
    file_t *algo=file_search_by_fid(EF_ALGO_PRIV2,NULL,SPECIFY_EF);
    file_t *pw=file_search_by_fid(EF_PW1,NULL,SPECIFY_EF);
    file_t *kdf=file_search_by_fid(EF_KDF,NULL,SPECIFY_EF);
    uint8_t pin[32]={0}, seed[64]={0}, pub[65], record[OMV_RECORD];
    mbedtls_ecp_keypair k;
    mbedtls_ecp_keypair_init(&k);
    omv_result_t result=OMV_PQ_ERROR;
    openpgp_kdf_clear_auth();
    if (!slot || !file_has_data(slot) || file_get_size(slot)!=sizeof(record) ||
        !key || !file_has_data(key) || !pw || !file_has_data(pw) ||
        !algo || !file_has_data(algo) || file_get_data(algo)[0]!=ALGO_ECDH ||
        !kdf || !file_has_data(kdf) || file_get_size(kdf)!=sizeof(openpgp_kdf_off) ||
        memcmp(file_get_data(kdf),openpgp_kdf_off,sizeof(openpgp_kdf_off)) ||
        esp_bt_controller_get_status()!=ESP_BT_CONTROLLER_STATUS_ENABLED) goto done;
    size_t n=vault_ui_read_pin("SD: OpenPGP PIN",6,32,pin,60);
    if (!n) { result=OMV_CANCELLED; goto done; }
    int sw=check_pin(pw,pin,n);
    mbedtls_platform_zeroize(pin,sizeof(pin));
    if (sw!=0x9000) {
        result=(sw==0x6983 || sw==0x63c0) ? OMV_PIN_BLOCKED : OMV_PIN_ERROR;
        goto done;
    }
    if (!has_pw2 || wait_button_pressed_fid(EF_UIF_DEC) ||
        load_private_key_ecdsa(&k,key,true)!=PICOKEYS_OK ||
        k.grp.id!=MBEDTLS_ECP_DP_SECP256R1 ||
        mbedtls_ecp_point_write_binary(&k.grp,&k.Q,MBEDTLS_ECP_PF_UNCOMPRESSED,
                                       &n,pub,sizeof(pub)) || n!=65 ||
        load_dek()!=PICOKEYS_OK) goto done;
    memcpy(record,file_get_data(slot),sizeof(record));
    if (omv_pq_seed(0,dek+IV_SIZE,pub,record,seed)) goto done;
    release_dek();
    openpgp_kdf_clear_auth();
    if (!omv_pq_sd(seed,&k,pub,job,sd_rng)) {
        signal_private_key_use(EF_UIF_DEC);
        result=OMV_SUCCESS;
    }
done:
    mbedtls_ecp_keypair_free(&k);
    release_dek();
    openpgp_kdf_clear_auth();
    mbedtls_platform_zeroize(seed,sizeof(seed));
    mbedtls_platform_zeroize(pin,sizeof(pin));
    return result;
}
