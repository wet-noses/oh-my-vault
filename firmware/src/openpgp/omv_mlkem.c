// Fixed ML-KEM-768 portable build. Keep all large temporaries off the APDU stack.
#include <stdlib.h>
#include "mbedtls/platform_util.h"
#ifdef ESP_PLATFORM
#include "esp_heap_caps.h"
#define OMV_ALLOC(a,n) heap_caps_aligned_alloc(a,n,MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT)
#else
#define OMV_ALLOC(a,n) aligned_alloc(a,n)
#endif
#define MLK_CONFIG_PARAMETER_SET 768
#define MLK_CONFIG_NAMESPACE_PREFIX omv_mlkem
#define MLK_CONFIG_NO_RANDOMIZED_API
#define MLK_CONFIG_CUSTOM_ALLOC_FREE
#define MLK_CUSTOM_ALLOC(v,T,N) T *(v) = OMV_ALLOC(MLK_DEFAULT_ALIGN, MLK_ALIGN_UP(sizeof(T)*(N)))
#define MLK_CUSTOM_FREE(v,T,N) do { if (v) { mbedtls_platform_zeroize(v,sizeof(T)*(N)); free(v); } } while (0)
#include "mlkem_native.c"
