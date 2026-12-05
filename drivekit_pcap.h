#ifndef DRIVEKIT_PCAP_H
#define DRIVEKIT_PCAP_H
/* Pass 011: offline PCAPNG / USBPcap / Bulk-Only Transport. MIT.
 * New in Pass 011:
 *  - ANSI/VT color throughout the interactive browser (enabled via
 *    SetConsoleMode ENABLE_VIRTUAL_TERMINAL_PROCESSING on Windows 10+)
 *  - Color scheme: cyan headers, green GOOD, red FAILED, yellow INCOMPLETE,
 *    magenta firmware commands, dim timestamps, colored sense decode,
 *    WB trigger/chunk highlighted, hex-dump address/ascii styled
 * Pass 010 features retained:
 *  - Relative timestamps, sense decode, WB annotation, FW reconstruction
 * Payload previews are bounded; captured byte counts are not inferred.
 * No hardware access. Call dk_pcap_analyze(path, opcode, output).
 * opcode=-1 selects all commands. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h>
#if defined(_WIN32) && !defined(DKPC_NO_WIN32)
#include <conio.h>
#include <windows.h>
#include <io.h>
#endif
#define DKPC_MAX_BLOCK (64u*1024u*1024u)
#define DKPC_PREVIEW 256u

/* ── ANSI colour macros ──────────────────────────────────────────────────── */
#define C_RESET   "\x1b[0m"
#define C_BOLD    "\x1b[1m"
#define C_DIM     "\x1b[2m"
#define C_RED     "\x1b[31m"
#define C_GREEN   "\x1b[32m"
#define C_YELLOW  "\x1b[33m"
#define C_BLUE    "\x1b[34m"
#define C_MAGENTA "\x1b[35m"
#define C_CYAN    "\x1b[36m"
#define C_WHITE   "\x1b[37m"
#define C_BRED    "\x1b[1;31m"
#define C_BGREEN  "\x1b[1;32m"
#define C_BYELLOW "\x1b[1;33m"
#define C_BBLUE   "\x1b[1;34m"
#define C_BMAGENTA "\x1b[1;35m"
#define C_BCYAN   "\x1b[1;36m"
#define C_BWHITE  "\x1b[1;37m"
#define C_SEL     "\x1b[1;37;44m"   /* bold white on blue — selected row */
#define C_HDR     "\x1b[1;36m"      /* bold cyan — section headers       */
#define C_HINT    "\x1b[2;37m"      /* dim white — key-hints bar         */

typedef struct dkpc_tx {
 unsigned bus,dev,ep,in,clen; uint32_t tag,want; uint64_t frame,got;
 uint64_t ts_usec; /* capture timestamp in microseconds */
 unsigned char cdb[16],preview[DKPC_PREVIEW]; size_t used; unsigned char *full; size_t full_n;
 int gap; struct dkpc_tx *next;
} dkpc_tx;
static uint32_t dkpc_u32(const unsigned char *p,int be){return be?((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]:((uint32_t)p[3]<<24)|((uint32_t)p[2]<<16)|((uint32_t)p[1]<<8)|p[0];}
static unsigned dkpc_u16(const unsigned char *p,int be){return be?(p[0]<<8)|p[1]:(p[1]<<8)|p[0];}
static unsigned dkpc_be24(const unsigned char *p){return ((unsigned)p[0]<<16)|((unsigned)p[1]<<8)|p[2];}
static uint64_t dkpc_u64le(const unsigned char *p){return (uint64_t)p[0]|((uint64_t)p[1]<<8)|((uint64_t)p[2]<<16)|((uint64_t)p[3]<<24)|((uint64_t)p[4]<<32)|((uint64_t)p[5]<<40)|((uint64_t)p[6]<<48)|((uint64_t)p[7]<<56);}
static uint64_t dkpc_u64be(const unsigned char *p){return (uint64_t)p[7]|((uint64_t)p[6]<<8)|((uint64_t)p[5]<<16)|((uint64_t)p[4]<<24)|((uint64_t)p[3]<<32)|((uint64_t)p[2]<<40)|((uint64_t)p[1]<<48)|((uint64_t)p[0]<<56);}

/* Return colour for a SCSI opcode (firmware-related = magenta, r/w = blue, other = white) */
static const char *dkpc_op_color(unsigned op){
 switch(op){
 case 0x3b: case 0x3c: return C_BMAGENTA; /* WRITE/READ BUFFER */
 case 0xa3: case 0xa4: return C_MAGENTA;  /* SEND/REPORT KEY */
 case 0x28: case 0x2a: case 0xa8: return C_BCYAN; /* READ/WRITE data */
 case 0x03: return C_YELLOW;  /* REQUEST SENSE */
 case 0x00: return C_DIM;     /* TEST UNIT READY — polling noise */
 case 0x4a: return C_DIM;     /* GET EVENT STATUS */
 default:   return C_WHITE;}}

static const char *dkpc_name(unsigned op){switch(op){
case 0: return "TEST UNIT READY";case 3:return "REQUEST SENSE";case 0x12:return "INQUIRY";case 0x25:return "READ CAPACITY";case 0x28:return "READ(10)";case 0x2a:return "WRITE(10)";case 0x3b:return "WRITE BUFFER";case 0x3c:return "READ BUFFER";case 0x43:return "READ TOC";case 0x46:return "GET CONFIGURATION";case 0x4a:return "GET EVENT STATUS";case 0x4c:return "LOG SELECT";case 0x4d:return "LOG SENSE";case 0x55:return "MODE SELECT(10)";case 0x5a:return "MODE SENSE(10)";case 0xa3:return "SEND KEY";case 0xa4:return "REPORT KEY";case 0xa8:return "READ(12)";case 0xad:return "READ DISC STRUCTURE";default:return "OTHER";}}

/* Sense key / ASC / ASCQ human-readable strings */
static const char *dkpc_sense_key(unsigned sk){
 switch(sk&0xf){
 case 0: return "NO SENSE";       case 1: return "RECOVERED ERROR";
 case 2: return "NOT READY";      case 3: return "MEDIUM ERROR";
 case 4: return "HARDWARE ERROR"; case 5: return "ILLEGAL REQUEST";
 case 6: return "UNIT ATTENTION"; case 7: return "DATA PROTECT";
 case 8: return "BLANK CHECK";    case 9: return "VENDOR SPECIFIC";
 case 0xa:return "COPY ABORTED";  case 0xb:return "ABORTED COMMAND";
 case 0xd:return "VOLUME OVERFLOW";case 0xe:return "MISCOMPARE";
 default: return "RESERVED";}}

/* Colour for a sense key: 0=dim, 1/6=yellow, 2..5/0xb=red, rest=magenta */
static const char *dkpc_sk_color(unsigned sk){
 switch(sk&0xf){
 case 0: return C_DIM;
 case 1: case 6: return C_BYELLOW;
 case 2: case 3: case 4: case 5: case 0xb: return C_BRED;
 default: return C_BMAGENTA;}}

static const char *dkpc_asc(unsigned asc,unsigned ascq){
 switch((asc<<8)|ascq){
 case 0x0000:return "NO ADDITIONAL SENSE";
 case 0x0200:return "NO SEEK COMPLETE";
 case 0x0400:return "NOT READY - CAUSE NOT REPORTABLE";
 case 0x0401:return "NOT READY - IN PROGRESS OF BECOMING READY";
 case 0x0402:return "NOT READY - INITIALIZING COMMAND REQUIRED";
 case 0x0403:return "NOT READY - MANUAL INTERVENTION REQUIRED";
 case 0x0600:return "NO REFERENCE POSITION FOUND";
 case 0x0900:return "TRACK FOLLOWING ERROR";
 case 0x1100:return "UNRECOVERED READ ERROR";
 case 0x1106:return "CIRC UNRECOVERED ERROR";
 case 0x1200:return "ADDRESS MARK NOT FOUND FOR ID FIELD";
 case 0x1400:return "RECORDED ENTITY NOT FOUND";
 case 0x1500:return "RANDOM POSITIONING ERROR";
 case 0x1700:return "RECOVERED DATA WITH NO ERROR CORRECTION";
 case 0x1800:return "RECOVERED DATA WITH RETRIES";
 case 0x1900:return "DEFECT LIST ERROR";
 case 0x1a00:return "PARAMETER LIST LENGTH ERROR";
 case 0x2000:return "INVALID COMMAND OPERATION CODE";
 case 0x2100:return "LOGICAL BLOCK ADDRESS OUT OF RANGE";
 case 0x2400:return "INVALID FIELD IN CDB";
 case 0x2500:return "LOGICAL UNIT NOT SUPPORTED";
 case 0x2600:return "INVALID FIELD IN PARAMETER LIST";
 case 0x2601:return "PARAMETER NOT SUPPORTED";
 case 0x2602:return "PARAMETER VALUE INVALID";
 case 0x2700:return "WRITE PROTECTED";
 case 0x2800:return "NOT READY TO READY CHANGE / MEDIUM MAY HAVE CHANGED";
 case 0x2900:return "POWER ON / RESET / BUS DEVICE RESET";
 case 0x2a00:return "PARAMETERS CHANGED";
 case 0x2a01:return "MODE PARAMETERS CHANGED";
 case 0x2c00:return "COMMAND SEQUENCE ERROR";
 case 0x3000:return "INCOMPATIBLE MEDIUM INSTALLED";
 case 0x3001:return "CANNOT READ MEDIUM - UNKNOWN FORMAT";
 case 0x3002:return "CANNOT READ MEDIUM - INCOMPATIBLE FORMAT";
 case 0x3101:return "FORMAT COMMAND FAILED";
 case 0x3200:return "NO DEFECT SPARE LOCATION AVAILABLE";
 case 0x3700:return "ROUNDED PARAMETER";
 case 0x3900:return "SAVING PARAMETERS NOT SUPPORTED";
 case 0x3a00:return "MEDIUM NOT PRESENT";
 case 0x3b00:return "SEQUENTIAL POSITIONING ERROR";
 case 0x3b0b:return "POSITION PAST BEGINNING OF MEDIUM";
 case 0x3d00:return "INVALID BITS IN IDENTIFY MESSAGE";
 case 0x3f00:return "TARGET OPERATING CONDITIONS HAVE CHANGED";
 case 0x3f01:return "MICROCODE HAS BEEN CHANGED";
 case 0x4000:return "RAM FAILURE";
 case 0x4100:return "DATA PATH FAILURE";
 case 0x4200:return "POWER-ON OR SELF-TEST FAILURE";
 case 0x4400:return "INTERNAL TARGET FAILURE";
 case 0x4700:return "SCSI PARITY ERROR";
 case 0x4800:return "INITIATOR DETECTED ERROR MESSAGE RECEIVED";
 case 0x4900:return "INVALID MESSAGE ERROR";
 case 0x4a00:return "COMMAND PHASE ERROR";
 case 0x4b00:return "DATA PHASE ERROR";
 case 0x4c00:return "LOGICAL UNIT FAILED SELF-CONFIGURATION";
 case 0x4e00:return "OVERLAPPED COMMANDS ATTEMPTED";
 case 0x5100:return "ERASE FAILURE";
 case 0x5200:return "CARTRIDGE FAULT";
 case 0x5300:return "MEDIA LOAD OR EJECT FAILED";
 case 0x5700:return "UNABLE TO RECOVER TABLE OF CONTENTS";
 case 0x5800:return "GENERATION DOES NOT EXIST";
 case 0x5900:return "UPDATED BLOCK READ";
 case 0x5a00:return "OPERATOR REQUEST OR STATE CHANGE INPUT";
 case 0x5a01:return "OPERATOR MEDIUM REMOVAL REQUEST";
 case 0x5b00:return "LOG EXCEPTION";
 case 0x5c00:return "RPL STATUS CHANGE";
 case 0x6300:return "END OF USER AREA ENCOUNTERED ON THIS TRACK";
 case 0x6400:return "ILLEGAL MODE FOR THIS TRACK OR INCOMPATIBLE MEDIUM";
 case 0x6500:return "VOLTAGE FAULT";
 case 0x6900:return "WRITE BUFFER NOT AVAILABLE";
 case 0x6f00:return "COPY PROTECTION KEY EXCHANGE FAILURE - AUTHENTICATION FAILURE";
 case 0x6f01:return "COPY PROTECTION KEY EXCHANGE FAILURE - KEY NOT PRESENT";
 case 0x6f02:return "COPY PROTECTION KEY EXCHANGE FAILURE - KEY NOT ESTABLISHED";
 case 0x6f03:return "READ OF SCRAMBLED SECTOR WITHOUT AUTHENTICATION";
 case 0x6f04:return "MEDIA REGION CODE IS MISMATCHED TO LOGICAL UNIT REGION";
 case 0x6f05:return "DRIVE REGION MUST BE PERMANENT / REGION RESET COUNT ERROR";
 case 0x7200:return "SESSION FIXATION ERROR";
 case 0x7300:return "CD CONTROL ERROR";
 case 0x7304:return "SCSI BUS RESET";
 default: break;}
 switch(asc){
 case 0x40:return "DIAGNOSTIC FAILURE ON COMPONENT";
 case 0x4f:return "FAILED PRIMITIVE INITIATOR COMMAND";
 default: return NULL;}}

/* Annotate WRITE BUFFER payload based on buffer ID */
static void dkpc_wb_annotate(FILE *o,const unsigned char *cdb,size_t clen,const unsigned char *pay,size_t pay_n){
 unsigned bufid,mode,offset;
 if(clen<10||cdb[0]!=0x3b)return;
 mode=cdb[1]&31; bufid=cdb[2]; offset=dkpc_be24(cdb+3);
 if(mode==0x04||mode==0x05){
  if(bufid==0xFF&&pay_n>=0x14){
   char mdl[17]={0}; unsigned i;
   for(i=0;i<16;i++)mdl[i]=(pay[i]>=32&&pay[i]<=126)?pay[i]:'.';
   fprintf(o,C_BMAGENTA"  WB Trigger"C_RESET": model=\""C_BCYAN"%.16s"C_RESET"\"  key="C_BYELLOW"%02X%02X%02X%02X"C_RESET
     " (LE DWORD 0x%02X%02X%02X%02X)\n",
    mdl,pay[0x10],pay[0x11],pay[0x12],pay[0x13],
    pay[0x13],pay[0x12],pay[0x11],pay[0x10]);
   fprintf(o,"  %s\n",mode==0x04?
    C_YELLOW"  -> UNLOCK trigger (mode=04)"C_RESET:
    C_BRED"  -> COMMIT/EXECUTE trigger (mode=05)"C_RESET);
  } else {
   fprintf(o,C_MAGENTA"  WB Trigger"C_RESET" (bufID=%02X mode=%02X)\n",bufid,mode);
  }
 } else if(mode==0x07){
  unsigned len=dkpc_be24(cdb+6);
  if(bufid==0xFE)
   fprintf(o,C_BCYAN"  WB Kernel chunk"C_RESET": offset="C_CYAN"0x%06X"C_RESET" len=%u (0x%X)\n",offset,len,len);
  else if(bufid==0xF0)
   fprintf(o,C_BMAGENTA"  WB Normal FW chunk"C_RESET": offset="C_CYAN"0x%06X"C_RESET" len=%u (0x%X)\n",offset,len,len);
  else
   fprintf(o,C_MAGENTA"  WB Data chunk"C_RESET": bufID=%02X offset=0x%06X len=%u\n",bufid,offset,len);
  (void)pay; (void)pay_n;
 }
}

typedef struct { dkpc_tx tx; int status; uint32_t residue; uint64_t end; } dkpc_record;
typedef struct { dkpc_record *v; size_t n,cap; int failed; } dkpc_index;
static void dkpc_collect(dkpc_index *x,dkpc_tx *t,int status,uint32_t residue,uint64_t end){
 if(x->failed)return;
 if(x->n==x->cap){size_t c=x->cap?x->cap*2:256;dkpc_record *v;
 if(c<x->cap||c>SIZE_MAX/sizeof(*v)){x->failed=1;return;}
 v=(dkpc_record*)realloc(x->v,c*sizeof(*v));if(!v){x->failed=1;return;}x->v=v;x->cap=c;}
 x->v[x->n].tx=*t;t->full=NULL;x->v[x->n].tx.next=NULL;x->v[x->n].status=status;x->v[x->n].residue=residue;x->v[x->n++].end=end;
}
static void dkpc_fields(FILE *o,const unsigned char *c,size_t n){
 if(!n)return;
 fprintf(o,"  "C_DIM"Decoded:"C_RESET" %s%s"C_RESET" (0x%02X)\n",dkpc_op_color(c[0]),dkpc_name(c[0]),c[0]);
 if(n>=10&&(c[0]==0x3b||c[0]==0x3c))fprintf(o,"  Mode=%02X Buffer="C_BCYAN"%02X"C_RESET" Offset="C_CYAN"0x%06X"C_RESET" Length=%u Control=%02X\n",c[1]&31,c[2],dkpc_be24(c+3),dkpc_be24(c+6),c[9]);
 else if(n>=10&&(c[0]==0x28||c[0]==0x2a))fprintf(o,"  LBA="C_CYAN"%" PRIu32 C_RESET" Blocks=%u Control=%02X\n",dkpc_u32(c+2,1),dkpc_u16(c+7,1),c[9]);
 else if(n>=12&&c[0]==0xa8)fprintf(o,"  LBA="C_CYAN"%" PRIu32 C_RESET" Blocks=%" PRIu32 "\n",dkpc_u32(c+2,1),dkpc_u32(c+6,1));
 else if(n>=10&&c[0]==0x4a)fprintf(o,"  Immediate=%u Class mask=%02X Allocation=%u\n",c[1]&1,c[4],dkpc_u16(c+7,1));
 else if(n>=6&&c[0]==0x12)fprintf(o,"  EVPD=%u Page=%02X Allocation=%u\n",c[1]&1,c[2],dkpc_u16(c+3,1));
 else if(n>=6&&c[0]==3)fprintf(o,"  Descriptor=%u Allocation=%u\n",c[1]&1,c[4]);
 else if(n>=10&&(c[0]==0x55||c[0]==0x5a))fprintf(o,"  Flags=%02X Parameter/allocation length=%u\n",c[1],dkpc_u16(c+7,1));
}

static void dkpc_sense_decode(FILE *o,const unsigned char *pay,size_t n){
 unsigned sk,asc,ascq; const char *desc;
 if(!n)return;
 unsigned r=pay[0]&127;
 if((r==0x70||r==0x71)&&n>=14){sk=pay[2]&0xf;asc=pay[12];ascq=pay[13];}
 else if((r==0x72||r==0x73)&&n>=4){sk=pay[1]&0xf;asc=pay[2];ascq=pay[3];}
 else return;
 fprintf(o,"  %sSense:%s SK=%s%02X (%s)%s  ASC=%02X  ASCQ=%02X",
  C_BOLD,C_RESET,dkpc_sk_color(sk),sk,dkpc_sense_key(sk),C_RESET,asc,ascq);
 desc=dkpc_asc(asc,ascq);
 if(desc)fprintf(o,"  "C_BYELLOW"-> %s"C_RESET,desc);
 fprintf(o,"\n");
}

/* Status colour */
static const char *dkpc_status_color(int status){
 if(status==0)return C_BGREEN;
 if(status<0)return C_BYELLOW;
 return C_BRED;}

static void dkpc_emit(FILE *o,dkpc_tx *t,int filter,int status,uint32_t residue,uint64_t end,int detail,uint64_t base_us){
 size_t i,j;
 const char *state=status<0?"INCOMPLETE":status==0?"GOOD":status==1?"FAILED":"PHASE ERROR";
 if(filter>=0 && t->cdb[0]!=filter)return;
 uint64_t rel_us=(t->ts_usec>=base_us)?(t->ts_usec-base_us):0;
 uint64_t rel_ms=rel_us/1000; uint64_t frac=(rel_us%1000)/10;
 /* timestamp dim, opcode coloured, status coloured */
 fprintf(o,C_DIM"%8" PRIu64 " %8" PRIu64 C_RESET
   " "C_DIM"%6" PRIu64 ".%02" PRIu64 "ms"C_RESET
   " %3u:%-3u "
   "%s%02X %-22s"C_RESET
   " %-3s %10" PRIu64 " %10" PRIu32 "  %s%s"C_RESET,
  t->frame,end,rel_ms,frac,t->bus,t->dev,
  dkpc_op_color(t->cdb[0]),t->cdb[0],dkpc_name(t->cdb[0]),
  t->want?(t->in?"IN":"OUT"):"-",t->got,t->want,
  dkpc_status_color(status),state);
 if(t->gap||(status>=0&&(residue>t->want||t->got!=(uint64_t)t->want-residue)))
  fprintf(o,C_BRED" [DATA MISMATCH]"C_RESET);
 if(t->clen>=10&&(t->cdb[0]==0x3b||t->cdb[0]==0x3c))
  fprintf(o,C_DIM"  ID="C_RESET C_BCYAN"%02X"C_RESET C_DIM" mode=%02X offset=%06X len=%u"C_RESET,
   t->cdb[2],t->cdb[1]&31,dkpc_be24(t->cdb+3),dkpc_be24(t->cdb+6));
 if(t->cdb[0]==3&&t->used>=4){
  unsigned r2=t->preview[0]&127; unsigned sk=0,a=0,aq=0;
  if((r2==0x70||r2==0x71)&&t->used>=14){sk=t->preview[2]&15;a=t->preview[12];aq=t->preview[13];}
  else if(r2==0x72||r2==0x73){sk=t->preview[1]&15;a=t->preview[2];aq=t->preview[3];}
  if(a||aq||sk)fprintf(o,"  %sSENSE=%02X/%02X/%02X"C_RESET,dkpc_sk_color(sk),sk,a,aq);
 }
 fprintf(o,"\n"); if(!detail)return;
 fprintf(o,"  Tag: "C_CYAN"%08X"C_RESET"  Residue: ",(unsigned)t->tag);
 if(status<0)fprintf(o,"unknown");else fprintf(o,"%" PRIu32,residue);
 fprintf(o,"  Time: "C_CYAN"+%" PRIu64 ".%02" PRIu64 "ms"C_RESET"\n",rel_ms,frac);
 /* CDB hex */
 fprintf(o,"  "C_DIM"CDB:"C_RESET);
 for(i=0;i<t->clen;i++)fprintf(o," "C_BWHITE"%02X"C_RESET,t->cdb[i]);
 fprintf(o,"\n");
 dkpc_fields(o,t->cdb,t->clen);
 if(t->cdb[0]==0x3b&&t->clen>=10)dkpc_wb_annotate(o,t->cdb,t->clen,t->preview,t->used);
 if(t->cdb[0]==0x03&&t->used>=4)dkpc_sense_decode(o,t->preview,t->used);
 if(t->used){
  fprintf(o,"  "C_DIM"Payload"C_RESET" (%u of "C_DIM"%" PRIu64 C_RESET" captured bytes):\n",(unsigned)t->used,t->got);
  for(i=0;i<t->used;i+=16){
   /* address in cyan */
   fprintf(o,"    "C_CYAN"%04X"C_RESET"  ",(unsigned)i);
   /* hex bytes: printable = white, non-printable = dim */
   for(j=0;j<16;j++){
    if(i+j<t->used){
     unsigned ch=t->preview[i+j];
     if(ch>=32&&ch<=126)fprintf(o,C_WHITE"%02X "C_RESET,ch);
     else fprintf(o,C_DIM"%02X "C_RESET,ch);
    }else fprintf(o,"   ");
   }
   /* ASCII sidecar */
   fprintf(o," "C_DIM"|"C_RESET);
   for(j=0;j<16&&i+j<t->used;j++){
    unsigned ch=t->preview[i+j];
    if(ch>=32&&ch<=126)fprintf(o,C_WHITE"%c"C_RESET,(int)ch);
    else fprintf(o,C_DIM"."C_RESET);
   }
   fprintf(o,C_DIM"|"C_RESET"\n");
  }
 }
 fprintf(o,"\n");
}

/* Firmware transfer reconstruction */
static void dkpc_reconstruct_fw(const dkpc_index *x,unsigned bufid,const char *label){
 typedef struct { uint32_t offset; uint32_t len; size_t idx; } chunk_t;
 chunk_t *chunks=NULL; size_t nchunks=0,cap=0,i; uint32_t total_end=0;
 for(i=0;i<x->n;i++){
  const dkpc_record *r=&x->v[i];
  if(r->tx.cdb[0]!=0x3b||r->tx.clen<10)continue;
  if((r->tx.cdb[1]&31)!=0x07||r->tx.cdb[2]!=bufid)continue;
  if(nchunks==cap){size_t c=cap?cap*2:16;chunk_t *p=(chunk_t*)realloc(chunks,c*sizeof(*p));if(!p){free(chunks);puts("OOM");return;}chunks=p;cap=c;}
  chunks[nchunks].offset=dkpc_be24(r->tx.cdb+3);
  chunks[nchunks].len=dkpc_be24(r->tx.cdb+6);
  chunks[nchunks].idx=i; nchunks++;
 }
 if(!nchunks){printf(C_YELLOW"No mode=07 WRITE BUFFER transactions found for bufID=%02X"C_RESET"\n",bufid);free(chunks);return;}
 {size_t a,b2; for(a=1;a<nchunks;a++){chunk_t tmp=chunks[a];for(b2=a;b2&&chunks[b2-1].offset>tmp.offset;b2--)chunks[b2]=chunks[b2-1];chunks[b2]=tmp;}}
 printf("\n"C_HDR"=== FIRMWARE TRANSFER RECONSTRUCTION: bufID=%02X (%s) ==="C_RESET"\n",bufid,label);
 printf("Chunks: "C_BCYAN"%zu"C_RESET"\n",nchunks);
 for(i=0;i<nchunks;i++){
  const dkpc_record *r=&x->v[chunks[i].idx];
  uint32_t off=chunks[i].offset,len=chunks[i].len;
  printf("  "C_DIM"[%3zu]"C_RESET" frame="C_DIM"%8" PRIu64 C_RESET" offset="C_CYAN"0x%06X"C_RESET" len="C_CYAN"0x%X"C_RESET" captured=%" PRIu64,
   i+1,r->tx.frame,(unsigned)off,(unsigned)len,r->tx.full_n);
  if(i&&off<chunks[i-1].offset+chunks[i-1].len)printf(C_BRED"  ** OVERLAP **"C_RESET);
  else if(i&&off>chunks[i-1].offset+chunks[i-1].len)printf(C_YELLOW"  ** GAP at 0x%06X **"C_RESET,chunks[i-1].offset+chunks[i-1].len);
  puts("");
  if(off+len>total_end)total_end=off+len;
 }
 printf("Reconstructed span: 0x000000 - "C_CYAN"0x%06X"C_RESET" (%u bytes)\n",(unsigned)total_end,(unsigned)total_end);
#ifdef _WIN32
 {char name[128]; printf("Export to file? Enter filename (blank to cancel): ");fflush(stdout);
  if(!fgets(name,sizeof(name),stdin))goto done;
  {char *nl=strchr(name,'\n');if(nl)*nl=0;} if(!name[0])goto done;
  {HANDLE h=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);
   if(h==INVALID_HANDLE_VALUE){puts(C_BRED"Cannot create file (already exists?)"C_RESET);goto done;}
   {unsigned char *buf=(unsigned char*)calloc(total_end,1);
    if(!buf){CloseHandle(h);puts("OOM");goto done;}
    for(i=0;i<nchunks;i++){const dkpc_record *r=&x->v[chunks[i].idx];uint32_t off=chunks[i].offset;size_t take=r->tx.full_n;if(off+take>total_end)take=total_end-off;if(r->tx.full)memcpy(buf+off,r->tx.full,take);}
    {size_t written=0; while(written<total_end){DWORD done=0,w=(DWORD)((total_end-written)>65536?65536:total_end-written);if(!WriteFile(h,buf+written,w,&done,NULL)||done!=w)break;written+=done;}
     puts(written==total_end?C_BGREEN"Exported successfully"C_RESET:C_BRED"Export incomplete (truncated)"C_RESET);}
    free(buf);}
   CloseHandle(h);}}
done:;
#else
 puts("(Export available in Windows build)");
#endif
 free(chunks);
}

static int dkpc_parse(const char *path,int filter,FILE *out,int detail,dkpc_index *index){
 FILE *f;unsigned char h[12],*b=NULL;size_t capacity=0,n;uint32_t len,type,cap,id;
 unsigned links[1024],ni=0,tsres[1024]={0};int be=0,section=0,rc=0;
 uint64_t frame=0,commands=0,completed=0,incomplete=0,counts[256]={0};
 uint64_t base_us=0; int base_set=0;
 dkpc_tx *head=NULL,*t,**slot;
 if((!out&&!index)||filter<-1||filter>255)return 1;
 f=fopen(path,"rb");if(!f){perror(path);return 1;}
 if(out)fprintf(out,C_HDR"=== DRIVEKIT PCAPNG / USB BOT ==="C_RESET"\nCapture: %s\nOrder: completion (unfinished commands last)\n\n",path);
 if(out)fprintf(out,C_DIM"   START      END       TIME DEVICE  OP COMMAND                DIR   CAPTURED   EXPECTED  STATUS / PARAMETERS"C_RESET"\n");
 while((n=fread(h,1,8,f))!=0){size_t prefix=8; if(n!=8){rc=1;break;}
  if(!memcmp(h,"\x0a\x0d\x0d\x0a",4)){
   if(fread(h+8,1,4,f)!=4){rc=1;break;}prefix=12;
   if(!memcmp(h+8,"\x1a\x2b\x3c\x4d",4))be=1;
   else if(!memcmp(h+8,"\x4d\x3c\x2b\x1a",4))be=0;
   else{rc=1;break;}section=1;
  }else if(!section){rc=1;break;}
  len=dkpc_u32(h+4,be);type=dkpc_u32(h,be);
  if(len<prefix+4||len>DKPC_MAX_BLOCK||(len&3)){rc=1;break;}
  if(capacity<len){unsigned char *p=(unsigned char*)realloc(b,len);if(!p){rc=1;break;}b=p;capacity=len;}
  memcpy(b,h,prefix);
  if(fread(b+prefix,1,len-prefix,f)!=len-prefix||dkpc_u32(b+len-4,be)!=len){rc=1;break;}
  if(type==0x0a0d0d0a){
   while(head){t=head;head=t->next;if(index)dkpc_collect(index,t,-1,0,0);if(out)dkpc_emit(out,t,filter,-1,0,0,detail,base_us);free(t->full);free(t);incomplete++;}
   ni=0;memset(tsres,0,sizeof(tsres));continue;
  }
  if(type==1){
   if(len<20||ni==1024){rc=1;break;}
   links[ni]=dkpc_u16(b+8,be);
   tsres[ni]=1000000;
   {size_t off=16; while(off+4<=len-4){
    uint16_t oc=dkpc_u16(b+off,be); uint16_t ol=dkpc_u16(b+off+2,be);
    if(oc==0)break;
    if(oc==9&&ol>=1){unsigned char v=b[off+4];if(v&0x80){unsigned p=v&0x7f;tsres[ni]=1;while(p--)tsres[ni]*=2;}else{unsigned p=v&0x7f;tsres[ni]=1;while(p--)tsres[ni]*=10;}}
    off+=4+((ol+3)&~3u);}}
   ni++;continue;
  }
  if(type!=6)continue;
  frame++;if(len<32){rc=1;break;}
  id=dkpc_u32(b+8,be);cap=dkpc_u32(b+20,be);
  if(id>=ni||cap>len-32){rc=1;break;}
  if(links[id]!=249||cap<27)continue;
  {uint64_t ts_hi=dkpc_u32(b+12,be),ts_lo=dkpc_u32(b+16,be);
   uint64_t ts_ticks=(ts_hi<<32)|ts_lo;
   uint64_t res=tsres[id]?tsres[id]:1000000;
   uint64_t ts_us;
   if(res>=1000000)ts_us=ts_ticks*(res/1000000);
   else ts_us=ts_ticks*1000000/res;
   if(!base_set){base_us=ts_us;base_set=1;}
   {const unsigned char *p=b+28,*d;unsigned hl=dkpc_u16(p,0),bus=dkpc_u16(p+17,0),dev=dkpc_u16(p+19,0),ep=p[21];
    uint32_t dl=dkpc_u32(p+23,0);int in=(ep&128)!=0,truncated=0;
    if(hl<27||hl>cap||p[22]!=3)continue;
    if(dl>cap-hl){dl=cap-hl;truncated=1;}if(!dl)continue;d=p+hl;
    if(((p[16]&1)!=0)!=in)continue;
    slot=&head;while(*slot&&((*slot)->bus!=bus||(*slot)->dev!=dev))slot=&(*slot)->next;t=*slot;
    if(in&&dl==13&&!memcmp(d,"USBS",4)&&t&&dkpc_u32(d+4,0)==t->tag&&d[12]<=2){
     if(index)dkpc_collect(index,t,d[12],dkpc_u32(d+8,0),frame);
     if(out)dkpc_emit(out,t,filter,d[12],dkpc_u32(d+8,0),frame,detail,base_us);
     *slot=t->next;free(t->full);free(t);completed++;continue;}
    if(!in&&dl==31&&!memcmp(d,"USBC",4)&&d[14]>=1&&d[14]<=16&&(d[12]&127)==0&&d[13]<=15&&(!t||t->in||t->got>=t->want)){
     if(t){if(index)dkpc_collect(index,t,-1,0,0);if(out)dkpc_emit(out,t,filter,-1,0,0,detail,base_us);*slot=t->next;free(t->full);free(t);incomplete++;}
     t=(dkpc_tx*)calloc(1,sizeof(*t));if(!t){rc=1;break;}
     t->next=*slot;*slot=t;t->bus=bus;t->dev=dev;t->ep=ep;t->in=(d[12]&128)!=0;
     t->clen=d[14];t->tag=dkpc_u32(d+4,0);t->want=dkpc_u32(d+8,0);t->frame=frame;
     t->ts_usec=ts_us;
     memcpy(t->cdb,d+15,t->clen);commands++;counts[t->cdb[0]]++;continue;}
    if(t&&t->in==(unsigned)in){
     size_t take=dl;if(take>DKPC_PREVIEW-t->used)take=DKPC_PREVIEW-t->used;
     memcpy(t->preview+t->used,d,take);t->used+=take;
     if(index){unsigned char *q=NULL;if(dl<=SIZE_MAX-t->full_n)q=(unsigned char*)realloc(t->full,t->full_n+dl);if(!q){rc=1;break;}t->full=q;memcpy(q+t->full_n,d,dl);t->full_n+=dl;}
     t->got+=dl;if(truncated||dkpc_u32(p+10,0)!=0)t->gap=1;}
   }}
 }
 if(ferror(f)){rc=1;}
 while(head){t=head;head=t->next;if(index)dkpc_collect(index,t,-1,0,0);if(out)dkpc_emit(out,t,filter,-1,0,0,detail,base_us);free(t->full);free(t);incomplete++;}
 if(out){
  fprintf(out,"\n"C_HDR"=== CAPTURE SUMMARY (all opcodes) ==="C_RESET"\n"
   "EPB frames="C_CYAN"%" PRIu64 C_RESET" commands="C_CYAN"%" PRIu64 C_RESET
   " completed="C_BGREEN"%" PRIu64 C_RESET" incomplete="C_BYELLOW"%" PRIu64 C_RESET"\n",
   frame,commands,completed,incomplete);
  for(id=0;id<256;id++)if(counts[id])fprintf(out,"%s%02X"C_RESET" %-24s "C_CYAN"%" PRIu64 C_RESET"\n",dkpc_op_color(id),id,dkpc_name(id),counts[id]);
 }
 if(rc)fprintf(stderr,C_BRED"PCAPNG parse stopped at frame %" PRIu64 C_RESET"\n",frame);
 free(b);fclose(f);return rc||(out&&ferror(out))||(index&&index->failed);
}
static int dk_pcap_analyze(const char *path,int filter,FILE *out,int detail){return dkpc_parse(path,filter,out,detail,NULL);}
static void dkpc_free_index(dkpc_index *x){size_t i;for(i=0;i<x->n;i++)free(x->v[i].tx.full);free(x->v);}
static int dkpc_order(const void *a,const void *b){uint64_t x=((const dkpc_record*)a)->tx.frame,y=((const dkpc_record*)b)->tx.frame;return x<y?-1:x>y;}
static size_t dkpc_menu(const dkpc_index *x,int *ops,size_t *counts){
 size_t i,n=1; memset(counts,0,256*sizeof(*counts));ops[0]=-1;
 for(i=0;i<x->n;i++)counts[x->v[i].tx.cdb[0]]++;
 for(i=0;i<256;i++)if(counts[i])ops[n++]=(int)i;
 return n;
}
static void dkpc_menu_row(int op,size_t count){
 if(op<0)printf(C_BWHITE"ALL"C_RESET"  All commands               "C_CYAN"%zu"C_RESET"\n",count);
 else printf("%s%02X"C_RESET"   %-26s "C_CYAN"%zu"C_RESET"\n",dkpc_op_color((unsigned)op),op,dkpc_name((unsigned)op),count);
}

/* Fixed-length, private working copy. Never writes the capture. */
static void dkpc_workspace(const dkpc_record *r){
 unsigned char cdb[16],*data=NULL,*buf;size_t len,off=0,i,j;int payload=0;char line[128],name[100],extra;unsigned long long addr;unsigned value;
 memcpy(cdb,r->tx.cdb,r->tx.clen);if(r->tx.full_n){data=(unsigned char*)malloc(r->tx.full_n);if(!data){puts("Cannot allocate working copy");return;}memcpy(data,r->tx.full,r->tx.full_n);}
 for(;;){buf=payload?data:cdb;len=payload?r->tx.full_n:r->tx.clen;
 printf("\n"C_HDR"HEX WORKSPACE"C_RESET" (private copy) | %s%s"C_RESET" | %zu bytes | offset %zu\n",
  payload?C_BMAGENTA:C_BCYAN,payload?"PAYLOAD":"CDB",len,off);
 for(i=off;i<len&&i-off<256;i+=16){
  printf(C_CYAN"%08zX"C_RESET"  ",i);
  for(j=0;j<16;j++){if(j<len-i){unsigned ch=buf[i+j];if(ch>=32&&ch<=126)printf(C_WHITE"%02X "C_RESET,ch);else printf(C_DIM"%02X "C_RESET,ch);}else printf("   ");}
  printf(" "C_DIM"|"C_RESET);
  for(j=0;j<16&&j<len-i;j++){unsigned ch=buf[i+j];if(ch>=32&&ch<=126)printf(C_WHITE"%c"C_RESET,(int)ch);else printf(C_DIM"."C_RESET);}
  puts(C_DIM"|"C_RESET);}
 puts(C_HINT"c CDB | p payload | n/b page | g HEXOFFSET | e HEXOFFSET HEXBYTE | s export | q discard/return"C_RESET);fflush(stdout);
 if(!fgets(line,sizeof(line),stdin)||line[0]=='q')break;
 if(line[0]=='c'||line[0]=='p'){payload=line[0]=='p';off=0;}
 else if(line[0]=='n'&&len-off>256)off+=256;else if(line[0]=='b')off=off>=256?off-256:0;
 else if(sscanf(line,"g %llx %c",&addr,&extra)==1&&addr<len)off=(size_t)addr/16*16;
 else if(sscanf(line,"e %llx %x %c",&addr,&value,&extra)==2&&addr<len&&value<=255)buf[(size_t)addr]=(unsigned char)value;
 else if(line[0]=='s'){FILE *f;puts("New output filename (no spaces):");fflush(stdout);if(!fgets(line,sizeof(line),stdin))break;if(sscanf(line,"%99s",name)!=1)continue;
#ifdef _WIN32
 {HANDLE h=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);if(h==INVALID_HANDLE_VALUE){puts(C_BRED"Cannot create new file"C_RESET);continue;}for(i=0;i<len;){DWORD done=0,w=(DWORD)((len-i)>65536?65536:len-i);if(!WriteFile(h,buf+i,w,&done,NULL)||done!=w)break;i+=done;}CloseHandle(h);puts(i==len?C_BGREEN"Exported"C_RESET:C_BRED"Export incomplete"C_RESET);} (void)f;
#else
 (void)f;puts("Export available in Windows build only");
#endif
 }
 }free(data);
}

/* Native Windows console navigation */
#ifdef _WIN32
/* Enable VT processing once at startup */
static void dkpc_vt_init(void){
 HANDLE h=GetStdHandle(STD_OUTPUT_HANDLE);
 DWORD mode=0;
 if(GetConsoleMode(h,&mode))SetConsoleMode(h,mode|0x0004); /* ENABLE_VIRTUAL_TERMINAL_PROCESSING */
}
static void dkpc_clear(void){
 HANDLE h=GetStdHandle(STD_OUTPUT_HANDLE); CONSOLE_SCREEN_BUFFER_INFO b;
 COORD zero={0,0}; DWORD count,done;
 if(!GetConsoleScreenBufferInfo(h,&b))return;
 count=(DWORD)b.dwSize.X*(DWORD)b.dwSize.Y;
 FillConsoleOutputCharacterA(h,' ',count,zero,&done);
 FillConsoleOutputAttribute(h,b.wAttributes,count,zero,&done);
 SetConsoleCursorPosition(h,zero);
}
static int dkpc_key(void){int k=_getch();if(k==0||k==224)return 256+_getch();return k;}

/* Cursor editor: fixed-size private copies, one-byte undo/redo history. */
static void dkpc_cursor_workspace(const dkpc_record *r){
 unsigned char c[16],*p=NULL,*b;const unsigned char *orig;size_t len,at[2]={0,0},i,j,start;int part=0,k,nibble=0,v,undo=0,redo=0,up=0;size_t ua=0;unsigned char old=0,newval=0;
 memcpy(c,r->tx.cdb,r->tx.clen);if(r->tx.full_n){p=(unsigned char*)malloc(r->tx.full_n);if(!p){puts("Allocation failed");return;}memcpy(p,r->tx.full,r->tx.full_n);}
 for(;;){
  b=part?p:c;orig=part?r->tx.full:r->tx.cdb;len=part?r->tx.full_n:r->tx.clen;
  start=at[part]/128*128;dkpc_clear();
  printf(C_HDR"PASS 011"C_RESET" | %s%s"C_RESET" | %zu bytes | cursor "C_CYAN"%08zX"C_RESET" | nibble %d\n",
   part?C_BMAGENTA:C_BCYAN,part?"PAYLOAD":"CDB",len,at[part],nibble+1);
  for(i=start;i<len&&i-start<128;i+=16){
   printf(C_CYAN"%08zX"C_RESET" ",i);
   for(j=0;j<16;j++){
    if(j>=len-i){printf("    ");continue;}
    int sel=(i+j==at[part]);
    int mod=(b[i+j]!=orig[i+j]);
    if(sel) printf(C_SEL"[%02X]"C_RESET,b[i+j]);
    else if(mod) printf(C_BYELLOW" %02X*"C_RESET,b[i+j]);
    else printf(" "C_WHITE"%02X"C_RESET" ",b[i+j]);
   }
   printf(" "C_DIM"|"C_RESET);
   for(j=0;j<16&&j<len-i;j++){
    unsigned ch=b[i+j];
    if(i+j==at[part])printf(C_SEL"%c"C_RESET,ch>=32&&ch<=126?(int)ch:'.');
    else if(ch>=32&&ch<=126)printf(C_WHITE"%c"C_RESET,(int)ch);
    else printf(C_DIM"."C_RESET);
   }
   puts(C_DIM"|"C_RESET);
  }
  if(!part)dkpc_fields(stdout,c,r->tx.clen);
  puts(C_HINT"Arrows move | PgUp/PgDn | Home/End | Tab CDB/payload | 0-9 A-F edit | U undo | Y redo | Esc discard"C_RESET);
  fflush(stdout);k=dkpc_key();if(k==27)break;if(k==9){part=!part;nibble=0;continue;}
  if(k=='u'||k=='U'||k=='y'||k=='Y'){if(((k=='u'||k=='U')&&undo)||((k=='y'||k=='Y')&&redo)){unsigned char *target=up?p:c;target[ua]=undo?old:newval;redo=undo;undo=!undo;part=up;at[part]=ua;nibble=0;}continue;}
  if(!len)continue;
  v=k>='0'&&k<='9'?k-'0':k>='a'&&k<='f'?k-'a'+10:k>='A'&&k<='F'?k-'A'+10:-1;
  if(v>=0){ua=at[part];up=part;old=b[ua];newval=(unsigned char)(nibble?(old&240)|v:(old&15)|(v<<4));b[ua]=newval;undo=1;redo=0;if(nibble&&at[part]+1<len)at[part]++;nibble=!nibble;continue;}
  if(k==331&&at[part])at[part]--;else if(k==333&&at[part]+1<len)at[part]++;else if(k==328&&at[part]>=16)at[part]-=16;else if(k==336&&len-1-at[part]>=16)at[part]+=16;else if(k==329)at[part]=at[part]>=128?at[part]-128:0;else if(k==337)at[part]=len-1-at[part]>=128?at[part]+128:len-1;else if(k==327)at[part]=0;else if(k==335)at[part]=len-1;nibble=0;
 }free(p);
}

static int dkpc_choose(const dkpc_index *x,int current){
 int ops[257],k;size_t counts[256],n=dkpc_menu(x,ops,counts),at=0,i,start;
 for(i=0;i<n;i++)if(ops[i]==current)at=i;
 for(;;){
  dkpc_clear();
  printf(C_HDR"SELECT SCSI COMMAND"C_RESET" - PASS 011 - "C_BGREEN"READ ONLY"C_RESET"\n"C_DIM"Opcode / Command / Count"C_RESET"\n\n");
  start=at/12*12;
  for(i=start;i<n&&i-start<12;i++){
   if(i==at)printf(C_BYELLOW"> "C_RESET);else printf("  ");
   dkpc_menu_row(ops[i],ops[i]<0?x->n:counts[ops[i]]);
  }
  puts(C_HINT"\nUp/Down Select | PgUp/PgDn | Enter/Right Apply | Esc/Left Cancel"C_RESET);
  fflush(stdout);k=dkpc_key();
  if(k==27||k==331||k=='q'||k=='Q')return -2;if(k==13||k==333)return ops[at];
  if(k==328&&at)at--;else if(k==336&&at+1<n)at++;else if(k==329)at=at>=12?at-12:0;else if(k==337)at=n-1-at<12?n-1:at+12;else if(k==327)at=0;else if(k==335)at=n-1;
 }
}

static void dkpc_interactive(const char *path,dkpc_index *x,size_t *view,int opcode,uint64_t base_us){
 size_t n=0,i,at=0,start; int k,errors=0,hide_poll=0;
 if(opcode<0){int selected=dkpc_choose(x,opcode);if(selected==-2)return;opcode=selected;}
 rebuild:
 n=0;at=0;for(i=0;i<x->n;i++)if((opcode<0||x->v[i].tx.cdb[0]==opcode)&&(!errors||x->v[i].status!=0)&&(!hide_poll||x->v[i].tx.cdb[0]!=0x4a))view[n++]=i;
 for(;;){
  dkpc_clear();
  printf(C_HDR"DRIVEKIT PCAP EXPLORER"C_RESET" - "C_BGREEN"READ ONLY"C_RESET"\n"C_DIM"%s"C_RESET"\n"
   C_CYAN"%zu"C_RESET" / "C_DIM"%zu"C_RESET" transactions | filter: ",path,n,x->n);
  if(opcode<0)printf(C_BWHITE"ALL"C_RESET);else printf("%s%02X"C_RESET,dkpc_op_color((unsigned)opcode),opcode);
  printf(" | %s%s"C_RESET"%s\n\n",
   errors?C_BRED:C_DIM,errors?"non-success":"all statuses",
   hide_poll?C_DIM" | polling hidden"C_RESET:"");
  start=at/12*12;
  for(i=start;i<n&&i-start<12;i++){
   dkpc_record *r=&x->v[view[i]];
   int sel=(i==at);
   uint64_t rel_ms=(r->tx.ts_usec>=base_us)?(r->tx.ts_usec-base_us)/1000:0;
   uint64_t frac=((r->tx.ts_usec>=base_us)?(r->tx.ts_usec-base_us):0)%1000/10;
   const char *sc=dkpc_status_color(r->status);
   if(sel)printf(C_SEL);
   printf("%c %5zu %s%8" PRIu64 "%s %s%6" PRIu64 ".%02" PRIu64 "ms%s %s%02X %-22s%s %3s %8" PRIu64 " %s%s"C_RESET"\n",
    sel?'>':' ',i+1,
    sel?"":C_DIM,r->tx.frame,sel?"":C_RESET,
    sel?"":C_DIM,rel_ms,frac,sel?"":C_RESET,
    sel?"":dkpc_op_color(r->tx.cdb[0]),r->tx.cdb[0],dkpc_name(r->tx.cdb[0]),sel?"":C_RESET,
    r->tx.want?(r->tx.in?"IN":"OUT"):"-",r->tx.got,
    sel?"":sc,r->status==0?"GOOD":r->status<0?"INCOMPLETE":"FAILED");
  }
  printf(C_HINT"\nUp/Down | PgUp/PgDn | Home/End | Enter/Right Inspect | Left/Esc Back"C_RESET
   " | "C_BWHITE"F"C_RESET C_HINT" Filter"C_RESET
   " | "C_BMAGENTA"W"C_RESET C_HINT" Write"C_RESET
   " | "C_BCYAN"R"C_RESET C_HINT" Read"C_RESET
   " | "C_DIM"P"C_RESET C_HINT" Poll"C_RESET
   " | "C_BRED"E"C_RESET C_HINT" Errors"C_RESET
   " | "C_BMAGENTA"T"C_RESET C_HINT" Reconstruct"C_RESET
   " | "C_BRED"Q"C_RESET C_HINT" Quit"C_RESET"\n");
  fflush(stdout);k=dkpc_key();
  if(k=='q'||k=='Q')break;
  if(k==27||k==331){int selected=dkpc_choose(x,opcode);if(selected==-2)break;opcode=selected;errors=hide_poll=0;goto rebuild;}
  if(k==328&&at)at--;else if(k==336&&at+1<n)at++;else if(k==329)at=at>=12?at-12:0;else if(k==337&&n)at=n-1-at<12?n-1:at+12;else if(k==327)at=0;else if(k==335&&n)at=n-1;
  else if((k==13||k==333)&&n){
   dkpc_record *r=&x->v[view[at]];
   uint64_t rel_ms=(r->tx.ts_usec>=base_us)?(r->tx.ts_usec-base_us)/1000:0;
   uint64_t frac=((r->tx.ts_usec>=base_us)?(r->tx.ts_usec-base_us):0)%1000/10;
   dkpc_clear();
   printf(C_HDR"Transaction %zu / %zu"C_RESET" - %s%s"C_RESET"  ("C_CYAN"+%" PRIu64 ".%02" PRIu64 "ms"C_RESET")\n\n",
    at+1,n,dkpc_op_color(r->tx.cdb[0]),dkpc_name(r->tx.cdb[0]),rel_ms,frac);
   dkpc_emit(stdout,&r->tx,-1,r->status,r->residue,r->end,1,base_us);
   puts(C_HINT"H: cursor HEX editor | X: command workspace/export | Left/Esc/Enter: return"C_RESET);
   fflush(stdout);do{k=dkpc_key();if(k=='h'||k=='H'){dkpc_cursor_workspace(r);break;}if(k=='x'||k=='X'){dkpc_workspace(r);break;}}while(k!=27&&k!=13&&k!=331);
  }
  else if(k=='w'||k=='W'){opcode=0x3b;goto rebuild;}
  else if(k=='r'||k=='R'){opcode=0x3c;goto rebuild;}
  else if(k=='p'||k=='P'){hide_poll=!hide_poll;goto rebuild;}
  else if(k=='e'||k=='E'){errors=!errors;goto rebuild;}
  else if(k=='f'||k=='F'){int selected=dkpc_choose(x,opcode);if(selected!=-2){opcode=selected;hide_poll=0;errors=0;goto rebuild;}}
  else if(k=='t'||k=='T'){
   dkpc_clear();
   printf(C_HDR"FIRMWARE TRANSFER RECONSTRUCTION"C_RESET"\n\n");
   printf("Select buffer ID:\n");
   printf("  "C_BCYAN"1"C_RESET": 0xFE - Kernel\n");
   printf("  "C_BMAGENTA"2"C_RESET": 0xF0 - Normal firmware\n");
   printf("  "C_WHITE"3"C_RESET": Enter hex bufID\n");
   printf("  "C_DIM"Enter: cancel"C_RESET"\n");
   fflush(stdout);
   {int sel=dkpc_key();
    if(sel=='1'){dkpc_reconstruct_fw(x,0xFE,"Kernel");}
    else if(sel=='2'){dkpc_reconstruct_fw(x,0xF0,"Normal firmware");}
    else if(sel=='3'){
     char buf[8];printf("Buffer ID (hex): ");fflush(stdout);
     if(fgets(buf,sizeof(buf),stdin)){unsigned bid=(unsigned)strtoul(buf,NULL,16);dkpc_reconstruct_fw(x,bid&0xFF,"Custom bufID");}
    }
    if(sel!='1'&&sel!='2'&&sel!='3')goto rebuild;
    puts(C_HINT"\nPress any key to return..."C_RESET);fflush(stdout);dkpc_key();
   }
   goto rebuild;
  }
 }
}
#endif /* _WIN32 */

static int dk_pcap_browse(const char *path,int opcode){
 dkpc_index x={0};size_t *view=NULL,n=0,i,at=0;int failed=0,rc;char line[128];uint64_t base_us=0;
 rc=dkpc_parse(path,-1,NULL,0,&x);if(rc){dkpc_free_index(&x);return 1;}
 if(x.n){qsort(x.v,x.n,sizeof(*x.v),dkpc_order);base_us=x.v[0].tx.ts_usec;}
 if(x.n){view=(size_t*)malloc(x.n*sizeof(*view));if(!view){dkpc_free_index(&x);return 1;}}
#ifdef _WIN32
 if(_isatty(_fileno(stdin))&&_isatty(_fileno(stdout))){dkpc_vt_init();dkpc_interactive(path,&x,view,opcode,base_us);free(view);dkpc_free_index(&x);return 0;}
#endif
 printf(C_HDR"PCAP Explorer PASS 011"C_RESET" (read-only): %s\n",path);
 {int ops[257];size_t counts[256],m=dkpc_menu(&x,ops,counts),j;puts("All captured command types:");for(j=0;j<m;j++)dkpc_menu_row(ops[j],ops[j]<0?x.n:counts[ops[j]]);}
 rebuild:
 n=0;at=0;for(i=0;i<x.n;i++)if((opcode<0||x.v[i].tx.cdb[0]==opcode)&&(!failed||x.v[i].status!=0))view[n++]=i;
 for(;;){size_t start=at/12*12;
  printf("\n"C_HDR"==="C_RESET" "C_CYAN"%zu"C_RESET" matching / "C_DIM"%zu"C_RESET" total | opcode ",n,x.n);
  if(opcode<0)printf(C_BWHITE"ALL"C_RESET);else printf("%s%02X"C_RESET,dkpc_op_color((unsigned)opcode),opcode);
  printf(" | %s%s"C_RESET" "C_HDR"==="C_RESET"\n",failed?C_BRED:C_DIM,failed?"non-success":"all statuses");
  for(i=start;i<n&&i-start<12;i++){dkpc_record *r=&x.v[view[i]];printf("%c %5zu ",i==at?'>':' ',i+1);dkpc_emit(stdout,&r->tx,-1,r->status,r->residue,r->end,0,base_us);}
  printf(C_HINT"n/p next/prev | ]/[ page | d detail | g NUMBER | f menu or HEX/all | e errors | t reconstruct | q quit"C_RESET"\n> ");fflush(stdout);
  if(!fgets(line,sizeof(line),stdin)||line[0]=='q')break;
  if(line[0]=='n'&&at+1<n)at++;else if(line[0]=='p'&&at)at--;else if(line[0]==']'&&start+12<n)at=start+12;else if(line[0]=='['&&start>=12)at=start-12;
  else if((line[0]=='d'||line[0]=='\n'||line[0]=='\r')&&n){dkpc_record *r=&x.v[view[at]];dkpc_emit(stdout,&r->tx,-1,r->status,r->residue,r->end,1,base_us);printf(C_HINT"H for HEX workspace, Enter to return..."C_RESET);fflush(stdout);if(!fgets(line,sizeof(line),stdin))break;if(line[0]=='h')dkpc_workspace(r);}
  else if(line[0]=='g'){char *end;unsigned long v=strtoul(line+1,&end,10);if(v&&v<=n)at=(size_t)v-1;else puts(C_BRED"Invalid row"C_RESET);}
  else if(line[0]=='e'){failed=!failed;goto rebuild;}
  else if(line[0]=='t'){
   printf("Reconstruct: "C_BCYAN"k"C_RESET"=Kernel(FE) "C_BMAGENTA"n"C_RESET"=Normal(F0) or hex bufID: ");fflush(stdout);
   if(!fgets(line,sizeof(line),stdin))break;
   if(line[0]=='k')dkpc_reconstruct_fw(&x,0xFE,"Kernel");
   else if(line[0]=='n')dkpc_reconstruct_fw(&x,0xF0,"Normal firmware");
   else{unsigned bid=(unsigned)strtoul(line,NULL,16);dkpc_reconstruct_fw(&x,bid&0xFF,"Custom bufID");}
  }
  else if(line[0]=='f'&&(line[1]=='\n'||line[1]=='\r'||line[1]==0)){
   int ops[257];size_t counts[256],m=dkpc_menu(&x,ops,counts),j;char *end;unsigned long choice;
   puts(C_HDR"SELECT SCSI COMMAND"C_RESET);for(j=0;j<m;j++){printf("%zu: ",j+1);dkpc_menu_row(ops[j],ops[j]<0?x.n:counts[ops[j]]);}
   printf("Choose number (Enter cancels): ");fflush(stdout);if(!fgets(line,sizeof(line),stdin))break;
   choice=strtoul(line,&end,10);if(choice&&choice<=m&&strspn(end," \t\r\n")==strlen(end)){opcode=ops[choice-1];failed=0;goto rebuild;}
  }
  else if(line[0]=='f'){char arg[16];if(sscanf(line+1,"%15s",arg)==1){if(!strcmp(arg,"all")){opcode=-1;goto rebuild;}if(strlen(arg)<=2&&strspn(arg,"0123456789abcdefABCDEF")==strlen(arg)){opcode=(int)strtoul(arg,NULL,16);goto rebuild;}}puts(C_DIM"Use f HEX or f all"C_RESET);}
 }
 free(view);dkpc_free_index(&x);return 0;
}
#endif /* DRIVEKIT_PCAP_H */
