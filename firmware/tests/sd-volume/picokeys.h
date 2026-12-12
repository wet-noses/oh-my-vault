#include <stdint.h>
#include <stddef.h>
typedef struct { uint8_t *data; size_t len; } byte_array_t;
#define BYTE_ARRAY(data, len) ((byte_array_t){data, len})
