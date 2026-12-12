// Host-only simulation of device I/O around the real APDU handler.
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "omv_pq.h"
enum {EF_OMV_PQ, EF_PK_DEC, EF_ALGO_PRIV2, EF_KDF, EF_PW3, EF_PW1, EF_UIF_DEC};
enum {SPECIFY_EF, PICOKEYS_OK=0, IV_SIZE=16, ESP_BT_CONTROLLER_STATUS_ENABLED=1, ALGO_ECDH=18};
typedef struct { uint8_t bytes[OMV_RECORD]; size_t len; } file_t;
static file_t files[7];
static const uint8_t openpgp_kdf_off[]={0x81,1,0};
static struct { int cla,p1,p2,nc,ne; uint8_t data[OMV_WRAP]; } apdu;
static uint8_t res_APDU[OMV_PK],dek[IV_SIZE+32];
static size_t res_APDU_size;
static int checks,writes;
static bool has_pw2,has_pw3,cancel,wrong,offline,noentropy,write_error,commit_error;
#define CLA(a) (a).cla
#define P1(a) (a).p1
#define P2(a) (a).p2
#define SW_WRONG_P1P2() 0x6a86
#define SW_WRONG_LENGTH() 0x6700
#define SW_REFERENCE_NOT_FOUND() 0x6a88
#define SW_CONDITIONS_NOT_SATISFIED() 0x6985
#define set_res_sw(a,b) (((a)<<8)|(b))
#define file_search_by_fid(f,p,s) (&files[f])
#define file_has_data(f) ((f)->len!=0)
#define file_get_data(f) ((f)->bytes)
#define file_get_size(f) ((f)->len)
#define tud_mounted() (!offline)
#define esp_bt_controller_get_status() (!noentropy)
#define wait_button_pressed_fid(f) false
#define signal_private_key_use(f) ((void)0)
#define flash_commit_sync(ms) (!commit_error)
#define CONST_BYTE_ARRAY(a,n) a,n
#define esp_fill_random(a,n) arc4random_buf(a,n)
static void openpgp_kdf_clear_auth(void){has_pw2=has_pw3=false;}
static void release_dek(void){memset(dek,0,sizeof(dek));}
static int load_dek(void){assert(has_pw2||has_pw3);memset(dek,5,sizeof(dek));return 0;}
static int random_fill_iterator(void *arg,unsigned char *p,size_t n){(void)arg;arc4random_buf(p,n);return 0;}
static int file_put_data(file_t *f,const uint8_t *p,size_t n){
    assert(f==&files[EF_OMV_PQ] && !f->len && n==OMV_RECORD);
    if(write_error)return -1;
    memcpy(f->bytes,p,n);f->len=n;writes++;return 0;
}
static size_t vault_ui_read_pin(const char *title,int lo,int hi,uint8_t *out,int secs){
    assert(title && lo==(apdu.p1==1?8:6) && hi==32 && secs==60);
    memset(out,1,lo);
    return cancel?0:(size_t)lo;
}
static int check_pin(file_t *f,const uint8_t *p,size_t n){
    checks++;
    assert(p[0]==1 && n>=6 && !has_pw2 && !has_pw3);
    if(wrong)return 0x63c2;
    has_pw2=f==&files[EF_PW1];has_pw3=f==&files[EF_PW3];
    return 0x9000;
}
static int load_private_key_ecdsa(mbedtls_ecp_keypair *k,file_t *f,bool encrypted){
    assert((has_pw2||has_pw3) && encrypted && f==&files[EF_PK_DEC]);
    uint8_t d[32]={0};d[31]=7;
    assert(!mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1,k,d,sizeof(d)));
    return mbedtls_ecp_mul(&k->grp,&k->Q,&k->d,&k->grp.G,random_fill_iterator,NULL);
}
#include "omv_pq_cmd.inc"
static void command(int op,int expected){
    apdu.cla=0x80;apdu.p1=op;apdu.p2=op==1?0x83:0x82;
    apdu.ne=op==3?32:OMV_PK;apdu.nc=op==3?OMV_WRAP:0;
    res_APDU_size=0;
    assert(cmd_omv_pq()==expected);
    assert(!has_pw2 && !has_pw3);
    for(size_t i=0;i<sizeof(dek);i++)assert(dek[i]==0);
    assert(res_APDU_size==(expected==0x9000?(size_t)apdu.ne:0));
}
int main(void){
    for(int i=1;i<=5;i++)files[i].len=1;
    files[EF_ALGO_PRIV2].bytes[0]=ALGO_ECDH;
    memcpy(files[EF_KDF].bytes,openpgp_kdf_off,3);files[EF_KDF].len=3;
    command(2,0x6a88);
    offline=true;command(1,0x6985);offline=false;
    noentropy=true;command(1,0x6985);noentropy=false;
    cancel=true;command(1,0x6985);cancel=false;
    assert(!checks&&!writes);
    wrong=true;command(1,0x63c2);wrong=false;
    assert(checks==1&&!writes);
    write_error=true;command(1,0x6400);write_error=false;
    command(1,0x9000);
    uint8_t saved[OMV_PK];memcpy(saved,res_APDU,OMV_PK);
    command(1,0x6986);
    assert(writes==1 && checks==3);
    command(2,0x9000);
    assert(!memcmp(saved,res_APDU,OMV_PK));
    apdu.nc=1;assert(cmd_omv_pq()==0x6700);
    apdu.p2=0x83;assert(cmd_omv_pq()==0x6a86);
    has_pw2=true;cancel=true;command(3,0x6985);cancel=false;
    command(3,0x6400);
    uint8_t ct[SD_CAPSULE],xts[64],mac[32],savexts[64],savemac[32];
    sd_pq_job_t job={.op=SD_CREATE,.capsule=ct,.xts=xts,.mac=mac};
    offline=true;
    cancel=true;assert(openpgp_sd_keys(&job)==OMV_CANCELLED);cancel=false;
    wrong=true;assert(openpgp_sd_keys(&job)==OMV_PIN_ERROR);wrong=false;
    noentropy=true;assert(openpgp_sd_keys(&job)==OMV_PQ_ERROR);noentropy=false;
    assert(openpgp_sd_keys(&job)==OMV_SUCCESS);
    memcpy(savexts,xts,64);memcpy(savemac,mac,32);
    memset(xts,0,64);memset(mac,0,32);
    job.op=SD_OPEN;
    assert(openpgp_sd_keys(&job)==OMV_SUCCESS && !memcmp(savexts,xts,64) && !memcmp(savemac,mac,32));
    ct[0]^=1;
    assert(openpgp_sd_keys(&job)==OMV_SUCCESS && memcmp(savexts,xts,64));
    ct[1088]=0;
    assert(openpgp_sd_keys(&job)==OMV_PQ_ERROR);
    job.op=SD_CLEAN;
    assert(openpgp_sd_keys(&job)==OMV_SUCCESS && !memcmp(savemac,mac,32));
    assert(!has_pw2 && !has_pw3 && !res_APDU_size);
    for(size_t i=0;i<sizeof(dek);i++)assert(!dek[i]);
    offline=false;
    files[EF_OMV_PQ].bytes[13]^=1;command(2,0x6400);
    assert(openpgp_sd_keys(&job)==OMV_PQ_ERROR);
    puts("Standalone SD PQ: PIN, cancel, entropy, create, open, tamper, cleanup OK");
    assert(writes==1);
    memset(&files[EF_OMV_PQ],0,sizeof(file_t));commit_error=true;
    command(1,0x6400);
    puts("APDU simulation: PIN, cancel, storage failure, repeat init, tamper OK");
}
