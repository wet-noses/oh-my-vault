set(PICOKEYS_SDK_DIR ${CMAKE_CURRENT_LIST_DIR}/../../../..)

set(PICOKEYS_INCLUDE_DIRS
    ${PICOKEYS_SDK_DIR}/src
    ${PICOKEYS_SDK_DIR}/src/fs
    ${PICOKEYS_SDK_DIR}/src/otp
    ${PICOKEYS_SDK_DIR}/src/rng
    ${PICOKEYS_SDK_DIR}/src/usb
    ${PICOKEYS_SDK_DIR}/src/led
    ${PICOKEYS_SDK_DIR}/third-party/mbedtls/include
)

set(PICOKEYS_REQUIRES
    bootloader_support
    app_update
    esp_partition
    spi_flash
    esp_driver_sdmmc
    esp_driver_spi
    esp_driver_i2c
    esp_lcd
    esp_lcd_jd9853
    esp_lcd_touch_axs5106
    sdmmc
    bt
    nvs_flash
    esp_tinyusb
    efuse
    mbedtls
)
if(USB_ITF_HID)
    list(APPEND PICOKEYS_REQUIRES
        tinycbor
    )
endif()

if (USB_ITF_LWIP)
    list(APPEND PICOKEYS_REQUIRES
        lwip
        cjson
    )
endif()

if(ENABLE_PQC)
    list(APPEND PICOKEYS_INCLUDE_DIRS
        ${PICOKEYS_SDK_DIR}/third-party/mlkem/mlkem
        ${PICOKEYS_SDK_DIR}/config/mlkem
        ${PICOKEYS_SDK_DIR}/third-party/mldsa/mldsa
        ${PICOKEYS_SDK_DIR}/config/mldsa
    )
    list(APPEND PICOKEYS_REQUIRES
        mlkem512
        mlkem768
        mlkem1024
        mldsa44
        mldsa65
        mldsa87
    )
endif()

idf_component_register(
    SRCS ${PICOKEYS_SOURCES}
         ${PICOKEYS_SDK_DIR}/../oh-my-vault/sd_msc.c
         ${PICOKEYS_SDK_DIR}/../oh-my-vault/sd_crypto.c
         ${PICOKEYS_SDK_DIR}/../oh-my-vault/sd_xts_batch.c
         ${PICOKEYS_SDK_DIR}/../oh-my-vault/sd_convert.c
         ${PICOKEYS_SDK_DIR}/../oh-my-vault/sd_exfat.c
         ${PICOKEYS_SDK_DIR}/../oh-my-vault/vault_ui.c
         ${PICOKEYS_SDK_DIR}/../oh-my-vault/vault_ble.c
    INCLUDE_DIRS ${PICOKEYS_INCLUDE_DIRS}
    PRIV_INCLUDE_DIRS ${PICOKEYS_SDK_DIR}/../oh-my-vault
    REQUIRES ${PICOKEYS_REQUIRES}
)

idf_component_set_property(${COMPONENT_NAME} WHOLE_ARCHIVE ON)

set_source_files_properties(${PICOKEYS_SDK_DIR}/../oh-my-vault/sd_xts_batch.c PROPERTIES COMPILE_OPTIONS "-O2")
