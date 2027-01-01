/* SPDX-License-Identifier: MIT */
#ifndef NATIVE_ADRENO_SCANOUT_H
#define NATIVE_ADRENO_SCANOUT_H
#include "../AdrenoPM4/AdrenoPM4.h"
#include <stddef.h>
#include <stdint.h>

/* One unscaled, linear layer to a linear BGRX8888 panel with the A6XX 2D engine (CP_BLIT): registers and order of Mesa turnip's r2d_*
 * functions (tu_clear_blit.cc), CCU in its sysmem place as for every blit there. Plain C, the host test builds the same stream. */
typedef struct {
    uint64_t source,target,scratch;          /* GPU addresses; scratch: 4 writable bytes for the cache event */
    uint32_t source_stride,target_stride;    /* bytes, multiples of 64 */
    uint32_t surface_width,surface_height;   /* the source texture */
    uint32_t source_x,source_y,target_x,target_y,width,height;
    uint32_t half_float;                     /* 1: RGBA16F, clamped to 0..1; 0: BGRA8888 */
} NativeAdrenoScanoutBlit;
enum {NativeAdrenoScanoutWords=64, NativeAdrenoScanoutMaxBlits=4}; /* above, left, right and below the pointer */

static inline size_t NativeAdrenoScanoutPacket(uint32_t *words,size_t at,int registers,uint32_t id,const uint32_t *payload,uint32_t count)
{
    const AdrenoPM4Status status=registers?AdrenoPM4Type4(id,count,&words[at]):AdrenoPM4Type7(id,count,&words[at]);
    if(status!=AdrenoPM4Success)return 0;
    for(uint32_t i=0;i<count;++i)words[at+1+i]=payload[i];
    return at+1+count;
}
/* Returns the number of words, 0 for a blit the engine cannot do as asked. */
static inline size_t NativeAdrenoScanoutStream(const NativeAdrenoScanoutBlit *b,uint32_t words[NativeAdrenoScanoutWords])
{
    const uint32_t cpp=b->half_float?8:4,edge=16384;
    if(!b->width || !b->height || b->surface_width>edge || b->surface_height>edge || b->source_x>b->surface_width ||
        b->width>b->surface_width-b->source_x || b->source_y>b->surface_height || b->height>b->surface_height-b->source_y ||
        b->target_x>=edge || b->width>edge-b->target_x || b->target_y>=edge || b->height>edge-b->target_y ||
        ((b->source_stride|b->target_stride)&63) || b->source_stride/cpp<b->surface_width || b->source_stride>=(1u<<21) ||
        b->target_stride/4<b->target_x+b->width || b->target_stride>=(1u<<22) || (b->source&63) || (b->target&63) || (b->scratch&3))return 0;
    enum {Marker=0x65,Event=0x46,Wait=0x26,Blit=0x2c,Rgba8=0x30,Rgba16F=0x62};
    const uint32_t control=0xfu<<20|Rgba8<<8;   /* all channels, 8-bit UNORM intermediate */
    const uint32_t marker=12,zero=0,label=0x3f,scale=3,ccu=0x30u<<23 /* RB_CCU_CNTL: colour cache behind 3 * 64 KiB of depth cache */;
    const uint32_t output=0xfu<<12|Rgba8<<3|(b->half_float?1u:0u);
    const uint32_t target[4]={Rgba8|1u<<10,(uint32_t)b->target,(uint32_t)(b->target>>32),b->target_stride>>6};   /* B first */
    const uint32_t source[5]={(b->half_float?(uint32_t)Rgba16F:(Rgba8|1u<<10))|1u<<20|1u<<22,b->surface_height<<15|b->surface_width,
        (uint32_t)b->source,(uint32_t)(b->source>>32),b->source_stride>>6<<9};
    const uint32_t from[4]={b->source_x<<8,(b->source_x+b->width-1)<<8,b->source_y<<8,(b->source_y+b->height-1)<<8};
    const uint32_t to[2]={b->target_y<<16|b->target_x,(b->target_y+b->height-1)<<16|(b->target_x+b->width-1)};
    const uint32_t flush[4]={0x1d /* PC_CCU_FLUSH_COLOR_TS */,(uint32_t)b->scratch,(uint32_t)(b->scratch>>32),0};
    const struct {int registers;uint32_t id;const uint32_t *payload;uint32_t count;} packets[]={
        {0,Marker,&marker,1},{0,Wait,&zero,0},{1,0x8e07,&ccu,1},{1,0x8c01,&zero,1},{1,0x8c00,&control,1},{1,0x8400,&control,1},
        {1,0xacc0,&output,1},{1,0x8c17,target,4},{1,0xb4c0,source,5},{1,0x8401,from,4},{1,0x8405,to,2},{0,Event,&label,1},
        {0,Blit,&scale,1},{0,Event,flush,4},{0,Wait,&zero,0}};
    size_t at=0;
    for(size_t i=0;i<sizeof packets/sizeof packets[0];++i) {
        if(at+1+packets[i].count>NativeAdrenoScanoutWords)return 0;
        at=NativeAdrenoScanoutPacket(words,at,packets[i].registers,packets[i].id,packets[i].payload,packets[i].count);
        if(!at)return 0;
    }
    return at;
}
#endif
