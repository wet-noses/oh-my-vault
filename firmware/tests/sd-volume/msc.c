// Host-only harness for the exact TinyUSB callbacks in sd_msc.c.
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdbool.h>
#include <string.h>

enum { OMV_GROUP=16, SECTOR_SIZE=512, READ_SECTORS=4, SD_HEADER_BLOCKS=2, BLOCKS=40, ESP_OK=0, ESP_FAIL=-1,
       pdTRUE=1, SD_MSC_IO_ERROR=7, SD_MSC_USB_READ_ERROR, SD_MSC_USB_WRITE_ERROR };
typedef int esp_err_t;
static struct { struct { unsigned capacity; } csd; } card={{BLOCKS}};
static uint8_t media[BLOCKS*SECTOR_SIZE], sector[OMV_GROUP*SECTOR_SIZE], plain_sector[512];
static uint8_t local_buffer[OMV_GROUP*SECTOR_SIZE];
static int64_t esp_timer_get_time(void) { static int64_t us; return ++us; }
static bool crypto_open, present=true, fail, local_test, corrupt_wide;
static int reads, writes, codec, card_lock=1, crypto, last;
#define ready() present
#define xSemaphoreTake(lock, timeout) (lock)
#define xSemaphoreGive(lock) ((void)(lock))
#define tud_msc_set_sense(...) ((void)0)
#define mbedtls_platform_zeroize(p,n) memset(p,0,n)
static int released;
static void release_card(int s) { released=s; present=false; }
static int sdmmc_read_sectors(void *c, void *p, size_t block, size_t n)
{
    assert(c==&card && block+n<=BLOCKS && n && p==sector && n<=(local_test ? OMV_GROUP : READ_SECTORS));
    ++reads; last=n;
    if (fail) return ESP_FAIL;
    memcpy(p,media+block*512,n*512);
    if (corrupt_wide && n>READ_SECTORS) ((uint8_t*)p)[n*512-1]^=1;
    return ESP_OK;
}
static int sdmmc_write_sectors(void *c, const void *p, size_t block, size_t n)
{
    assert(c==&card && block+n<=BLOCKS && n && p==sector && n<=(local_test ? OMV_GROUP : READ_SECTORS));
    ++writes; last=n;
    if (fail) return ESP_FAIL;
    memcpy(media+block*512,p,n*512);
    return ESP_OK;
}
static int sd_crypto_sector(int *ctx, bool write, unsigned lba, uint8_t *in, uint8_t *out)
{
    (void)write;
    assert(ctx==&crypto);
    ++codec;
    for (unsigned i=0;i<512;i++) out[i]=in[i]^(lba+1);
    return ESP_OK;
}

enum { ESP_RST_PANIC=1, ESP_RST_CPU_LOCKUP, ESP_RST_WDT, ESP_RST_INT_WDT,
       ESP_RST_TASK_WDT, ESP_RST_BROWNOUT, ESP_RST_PWR_GLITCH,
       SD_MSC_PANIC, SD_MSC_WATCHDOG, SD_MSC_POWER };
static int reason, status, reloads;
#define xSemaphoreCreateMutexStatic(x) 1
#define esp_reset_reason() reason
#define atomic_store(p,n) (*(p)=(n))
#define oh_my_vault_sd_reload(test) (++reloads)
#define oh_my_vault_sd_status() status
#define RTC_NOINIT_ATTR
typedef int esp_reset_reason_t;
typedef int sd_msc_status_t;
enum { SD_MSC_READ_ONLY=20, SD_MSC_READY, SD_MSC_ENCRYPTED };
#include "trace.inc"
#include "local.inc"
#include "writable.inc"
#include "startup.inc"
#include "callbacks.inc"

int main(void)
{
    for (reason=ESP_RST_PANIC;reason<=ESP_RST_PWR_GLITCH;++reason) {
        mark_stage(MSC_READ);
        oh_my_vault_sd_init();
        if (reason==ESP_RST_INT_WDT) assert(!strcmp(oh_my_vault_sd_reset(),"INT WDT / read"));
        if (reason==ESP_RST_TASK_WDT) assert(!strcmp(oh_my_vault_sd_reset(),"TASK WDT / read"));
        if (reason==ESP_RST_WDT) assert(!strcmp(oh_my_vault_sd_reset(),"WDT / read"));
        assert(!reloads);
        assert(status==(reason<=ESP_RST_CPU_LOCKUP ? SD_MSC_PANIC :
                        reason<=ESP_RST_TASK_WDT ? SD_MSC_WATCHDOG : SD_MSC_POWER));
    }
    reason=0;
    oh_my_vault_sd_init();
    assert(reloads==1);
    uint8_t buf[8192], ref[sizeof(media)];
    for (unsigned i=0;i<sizeof(media);i++) media[i]=i%239;
    status=SD_MSC_READY;
    assert(tud_msc_is_writable_cb(0));
    assert(tud_msc_read10_cb(0,4,0,buf,4096)==4096);
    assert(reads==2 && last==4 && !memcmp(buf,media+2048,4096));
    assert(tud_msc_write10_cb(0,12,512,buf,4096)==4096);
    assert(reads==2 && writes==8 && last==1 && !memcmp(buf,media+13*512,4096));
    status=SD_MSC_READ_ONLY;
    assert(!tud_msc_is_writable_cb(0));
    reads=writes=0;
    assert(tud_msc_read10_cb(0,4,0,buf,sizeof(buf))==8192);
    assert(reads==4 && last==4 && !codec && !memcmp(buf,media+2048,8192));
    assert(tud_msc_write10_cb(0,12,512,buf,sizeof(buf))==-1);
    assert(tud_msc_write10_cb(0,12,13,buf,11)==-1 && !writes);
    assert(tud_msc_read10_cb(0,1,13,buf,8192)==8192);
    assert(!memcmp(buf,media+525,8192));
    status=SD_MSC_READY;
    memcpy(ref,media,sizeof(media));
    for (unsigned off=0;off<1024;off+=13) {
        for (unsigned n=1;n<=sizeof(buf);n=n*2) {
            memset(buf,off+n,n);
            memcpy(ref+512+off,buf,n);
            assert(tud_msc_write10_cb(0,1,off,buf,n)==(int)n);
            assert(!memcmp(media,ref,sizeof(ref)));
            memset(buf,0,n);
            assert(tud_msc_read10_cb(0,1,off,buf,n)==(int)n);
            assert(!memcmp(buf,ref+512+off,n));
        }
    }
    assert(codec==0);
    reads=writes=0;
    assert(transfer(0,BLOCKS-1,0,buf,513,true)==-1);
    assert(transfer(0,UINT32_MAX,0,buf,512,false)==-1);
    assert(transfer(1,0,0,buf,512,false)==-1);
    present=false;
    assert(transfer(0,0,0,buf,8192,true)==-1 && !reads && !writes);
    present=true;
    crypto_open=true;
    memset(buf,0x55,8192);
    assert(transfer(0,0,0,buf,8192,true)==8192);
    assert(codec==16 && writes==16 && last==1 && !memcmp(media,ref,1024));
    assert(media[1024]==0x54 && media[1536]==0x57);
    memset(buf,0,8192);
    assert(transfer(0,0,0,buf,8192,false)==8192 && codec==32);
    for (unsigned i=0;i<8192;i++) assert(buf[i]==0x55);
    crypto_open=false; fail=true;
    assert(transfer(0,0,0,buf,8192,false)==-1 && !present && released==SD_MSC_USB_READ_ERROR);
    present=true;
    assert(transfer(0,0,0,buf,8192,true)==-1 && !present && released==SD_MSC_USB_WRITE_ERROR);
    reads=writes=0;
    local_test=true;
    assert(!small_local_io && local_limit()==16);
    assert(!check_local_io(local_buffer) && reads==1);
    assert(!write_attempted && !strcmp(io_op,"Read") && io_code==ESP_FAIL);
    io_op=NULL;
    assert(!write_blocks(0,16,local_buffer) && writes==1);
    assert(write_attempted && !strcmp(io_op,"Write") && io_code==ESP_FAIL);
    fail=false;
    io_op=NULL;
    write_attempted=false;
    reads=writes=0;
    corrupt_wide=true;
    assert(!check_local_io(local_buffer) && reads==5 && !writes && !write_attempted);
    assert(!strcmp(io_op,"8K compare"));
    corrupt_wide=false;
    io_op=NULL;
    reads=0;
    assert(check_local_io(local_buffer) && reads==5 && !writes);
    assert(!memcmp(local_buffer,media,sizeof(local_buffer)));
    small_local_io=true;
    assert(check_local_io(local_buffer) && reads==5);
    assert(read_blocks(2,1,sector) && !memcmp(sector,media+1024,512));
    reads=writes=0;
    for (unsigned i=0;i<sizeof(media);++i) media[i]=i%239;
    assert(read_blocks(7,16,local_buffer) && reads==4 && last==4);
    assert(!memcmp(local_buffer,media+7*512,sizeof(local_buffer)));
    assert(read_blocks(25,15,local_buffer) && reads==8 && last==3);
    assert(!memcmp(local_buffer,media+25*512,15*512));
    memcpy(ref,media,sizeof(media));
    memcpy(ref+2*512,local_buffer,sizeof(local_buffer));
    assert(write_blocks(2,16,local_buffer) && writes==4 && last==4);
    assert(!memcmp(ref,media,sizeof(media)));
    small_local_io=false;
    reads=writes=0;
    assert(read_blocks(7,16,local_buffer) && reads==1 && last==16);
    assert(!memcmp(local_buffer,media+7*512,sizeof(local_buffer)));
    assert(read_blocks(2,1,sector) && !memcmp(sector,media+1024,512));
    assert(!read_blocks(0,16,sector));
    memcpy(ref+24*512,local_buffer,sizeof(local_buffer));
    assert(write_blocks(24,16,local_buffer) && writes==1 && last==16);
    assert(!memcmp(ref,media,sizeof(media)));
    assert(read_us && write_us);
    note_reset("WDT");
    assert(!small_local_io);
    mark_stage(LOCAL_WRITE);
    note_reset("WDT");
    assert(small_local_io && local_limit()==4);
    reads=writes=0;
    assert(read_blocks(0,16,local_buffer) && reads==4 && last==4);
    assert(write_blocks(0,16,local_buffer) && writes==4 && last==4);
    puts("MSC: reset guard, WDT stages, 8K local R/W + 2K fallback, USB 2K reads / 512 B writes, read-only, partial I/O, bounds, legacy XTS and errors OK");
}
