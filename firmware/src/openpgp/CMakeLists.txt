idf_component_register(
    SRCS ${SOURCES} omv_pq.c omv_mlkem.c
    PRIV_INCLUDE_DIRS ../../pico-keys-sdk/third-party/mlkem/mlkem ../../oh-my-vault
    PRIV_REQUIRES bt esp_tinyusb
    INCLUDE_DIRS . ../piv
    REQUIRES mbedtls efuse pico-keys-sdk
)
if(OPENPGP_TEST_INIT_LEGACY_PIN)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE OPENPGP_TEST_INIT_LEGACY_PIN=1)
endif()
if(ENABLE_ADMINLESS_MODE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE ENABLE_ADMINLESS_MODE=1)
endif()
idf_component_set_property(${COMPONENT_NAME} WHOLE_ARCHIVE ON)

set_source_files_properties(omv_mlkem.c omv_pq.c PROPERTIES COMPILE_OPTIONS "-O2;-fstack-usage")
