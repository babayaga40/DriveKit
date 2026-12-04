#ifndef DRIVEKIT_PCAP_H
#define DRIVEKIT_PCAP_H
/* Pass 001: offline PCAPNG / USBPcap / Bulk-Only Transport. MIT.
 * Payload previews are bounded; captured byte counts are not inferred.
 * No hardware access. Call dk_pcap_analyze(path, opcode, output).
 * opcode=-1 selects all commands. */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <inttypes.h>
#ifdef _WIN32
#include <conio.h>
#include <windows.h>
#include <io.h>
#endif
#define DKPC_MAX_BLOCK (64u*1024u*1024u)
#define DKPC_PREVIEW 256u
typedef struct dkpc_tx {
 unsigned bus,dev,ep,in,clen; uint32_t tag,want; uint64_t frame,got;
 unsigned char cdb[16],preview[DKPC_PREVIEW]; size_t used; unsigned char *full; size_t full_n;
 int gap; struct dkpc_tx *next;
} dkpc_tx;
static uint32_t dkpc_u32(const unsigned char *p,int be){return be?((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]:((uint32_t)p[3]<<24)|((uint32_t)p[2]<<16)|((uint32_t)p[1]<<8)|p[0];}
static unsigned dkpc_u16(const unsigned char *p,int be){return be?(p[0]<<8)|p[1]:(p[1]<<8)|p[0];}
static unsigned dkpc_be24(const unsigned char *p){return ((unsigned)p[0]<<16)|((unsigned)p[1]<<8)|p[2];}
static const char *dkpc_name(unsigned op){switch(op){
case 0: return "TEST UNIT READY";case 3:return "REQUEST SENSE";case 0x12:return "INQUIRY";case 0x25:return "READ CAPACITY";case 0x28:return "READ(10)";case 0x2a:return "WRITE(10)";case 0x3b:return "WRITE BUFFER";case 0x3c:return "READ BUFFER";case 0x43:return "READ TOC";case 0x46:return "GET CONFIGURATION";case 0x4a:return "GET EVENT STATUS";case 0x4c:return "LOG SELECT";case 0x4d:return "LOG SENSE";case 0x55:return "MODE SELECT(10)";case 0x5a:return "MODE SENSE(10)";case 0xa3:return "SEND KEY";case 0xa4:return "REPORT KEY";case 0xa8:return "READ(12)";case 0xad:return "READ DISC STRUCTURE";default:return "OTHER";}}
typedef struct { dkpc_tx tx; int status; uint32_t residue; uint64_t end; } dkpc_record;
typedef struct { dkpc_record *v; size_t n,cap; int failed; } dkpc_index;
static void dkpc_collect(dkpc_index *x,dkpc_tx *t,int status,uint32_t residue,uint64_t end){
 if(x->failed)return;
 if(x->n==x->cap){size_t c=x->cap?x->cap*2:256;dkpc_record *v;
 if(c<x->cap||c>SIZE_MAX/sizeof(*v)){x->failed=1;return;}
 v=(dkpc_record*)realloc(x->v,c*sizeof(*v));if(!v){x->failed=1;return;}x->v=v;x->cap=c;}
 x->v[x->n].tx=*t;t->full=NULL;x->v[x->n].tx.next=NULL;x->v[x->n].status=status;x->v[x->n].residue=residue;x->v[x->n++].end=end;
}
/* Decode only fields present in the captured CDB. */
static void dkpc_fields(FILE *o,const unsigned char *c,size_t n){
 if(!n)return;
 fprintf(o,"  Decoded: %s (0x%02X)\n",dkpc_name(c[0]),c[0]);
 if(n>=10&&(c[0]==0x3b||c[0]==0x3c))fprintf(o,"  Mode=%02X Buffer=%02X Offset=0x%06X Length=%u Control=%02X\n",c[1]&31,c[2],dkpc_be24(c+3),dkpc_be24(c+6),c[9]);
 else if(n>=10&&(c[0]==0x28||c[0]==0x2a))fprintf(o,"  LBA=%" PRIu32 " Blocks=%u Control=%02X\n",dkpc_u32(c+2,1),dkpc_u16(c+7,1),c[9]);
 else if(n>=12&&c[0]==0xa8)fprintf(o,"  LBA=%" PRIu32 " Blocks=%" PRIu32 "\n",dkpc_u32(c+2,1),dkpc_u32(c+6,1));
 else if(n>=10&&c[0]==0x4a)fprintf(o,"  Immediate=%u Class mask=%02X Allocation=%u\n",c[1]&1,c[4],dkpc_u16(c+7,1));
 else if(n>=6&&c[0]==0x12)fprintf(o,"  EVPD=%u Page=%02X Allocation=%u\n",c[1]&1,c[2],dkpc_u16(c+3,1));
 else if(n>=6&&c[0]==3)fprintf(o,"  Descriptor=%u Allocation=%u\n",c[1]&1,c[4]);
 else if(n>=10&&(c[0]==0x55||c[0]==0x5a))fprintf(o,"  Flags=%02X Parameter/allocation length=%u\n",c[1],dkpc_u16(c+7,1));
}
static void dkpc_emit(FILE *o,dkpc_tx *t,int filter,int status,uint32_t residue,uint64_t end,int detail){
 size_t i,j; const char *state=status<0?"INCOMPLETE":status==0?"GOOD":status==1?"FAILED":"PHASE ERROR";
 if(filter>=0 && t->cdb[0]!=filter)return;
 fprintf(o,"%8" PRIu64 " %8" PRIu64 " %3u:%-3u %02X %-22s %-3s %10" PRIu64 " %10" PRIu32 "  %s",t->frame,end,t->bus,t->dev,t->cdb[0],dkpc_name(t->cdb[0]),t->want?(t->in?"IN":"OUT"):"-",t->got,t->want,state);
 if(t->gap || (status>=0 && (residue>t->want || t->got!=(uint64_t)t->want-residue)))fprintf(o," [DATA MISMATCH]");
 if(t->clen>=10&&(t->cdb[0]==0x3b||t->cdb[0]==0x3c))fprintf(o,"  ID=%02X mode=%02X offset=%06X len=%u",t->cdb[2],t->cdb[1]&31,dkpc_be24(t->cdb+3),dkpc_be24(t->cdb+6));
 if(t->cdb[0]==3&&t->used>=4){unsigned r=t->preview[0]&127;if((r==0x70||r==0x71)&&t->used>=14)fprintf(o,"  SENSE=%02X/%02X/%02X",t->preview[2]&15,t->preview[12],t->preview[13]);else if(r==0x72||r==0x73)fprintf(o,"  SENSE=%02X/%02X/%02X",t->preview[1]&15,t->preview[2],t->preview[3]);}
 fprintf(o,"\n"); if(!detail)return;
 fprintf(o,"  Tag: %08" PRIX32 "  Residue: ",t->tag);if(status<0)fprintf(o,"unknown");else fprintf(o,"%" PRIu32,residue);
 fprintf(o,"\n  CDB:");for(i=0;i<t->clen;i++)fprintf(o," %02X",t->cdb[i]);fprintf(o,"\n");
 dkpc_fields(o,t->cdb,t->clen);
 if(t->used){fprintf(o,"  Payload (%u of %" PRIu64 " captured bytes):\n",(unsigned)t->used,t->got);
 for(i=0;i<t->used;i+=16){fprintf(o,"    %04X  ",(unsigned)i);for(j=0;j<16;j++){if(i+j<t->used)fprintf(o,"%02X ",t->preview[i+j]);else fprintf(o,"   ");}fprintf(o," |");for(j=0;j<16&&i+j<t->used;j++){unsigned c=t->preview[i+j];fputc(c>=32&&c<=126?(int)c:'.',o);}fprintf(o,"|\n");}}
 fprintf(o,"\n");
}
static int dkpc_parse(const char *path,int filter,FILE *out,int detail,dkpc_index *index){FILE *f;unsigned char h[12],*b=NULL;size_t capacity=0,n;uint32_t len,type,cap,id;unsigned links[1024],ni=0;int be=0,section=0,rc=0;uint64_t frame=0,commands=0,completed=0,incomplete=0,counts[256]={0};dkpc_tx *head=NULL,*t,**slot; if((!out&&!index)||filter < -1||filter>255)return 1;f=fopen(path,"rb");if(!f){perror(path);return 1;}
 if(out)fprintf(out,"=== DRIVEKIT PCAPNG / USB BOT ===\nCapture: %s\nOrder: completion (unfinished commands last)\n\n",path);
 if(out)fprintf(out,"   START      END DEVICE  OP COMMAND                DIR   CAPTURED   EXPECTED  STATUS / PARAMETERS\n");
 while((n=fread(h,1,8,f))!=0){size_t prefix=8; if(n!=8){rc=1;break;} if(!memcmp(h,"\x0a\x0d\x0d\x0a",4)){if(fread(h+8,1,4,f)!=4){rc=1;break;}prefix=12;if(!memcmp(h+8,"\x1a\x2b\x3c\x4d",4))be=1;else if(!memcmp(h+8,"\x4d\x3c\x2b\x1a",4))be=0;else{rc=1;break;}section=1;}else if(!section){rc=1;break;}
 len=dkpc_u32(h+4,be);type=dkpc_u32(h,be);if(len<prefix+4||len>DKPC_MAX_BLOCK||(len&3)){rc=1;break;}if(capacity<len){unsigned char *p=(unsigned char*)realloc(b,len);if(!p){rc=1;break;}b=p;capacity=len;}memcpy(b,h,prefix);if(fread(b+prefix,1,len-prefix,f)!=len-prefix||dkpc_u32(b+len-4,be)!=len){rc=1;break;}
 if(type==0x0a0d0d0a){while(head){t=head;head=t->next;if(index)dkpc_collect(index,t,-1,0,0);if(out)dkpc_emit(out,t,filter,-1,0,0,detail);free(t->full);free(t);incomplete++;}ni=0;continue;}if(type==1){if(len<20||ni==1024){rc=1;break;}links[ni++]=dkpc_u16(b+8,be);continue;}if(type!=6)continue;frame++;if(len<32){rc=1;break;}id=dkpc_u32(b+8,be);cap=dkpc_u32(b+20,be);if(id>=ni||cap>len-32){rc=1;break;}if(links[id]!=249||cap<27)continue;
 {const unsigned char *p=b+28,*d;unsigned hl=dkpc_u16(p,0),bus=dkpc_u16(p+17,0),dev=dkpc_u16(p+19,0),ep=p[21];uint32_t dl=dkpc_u32(p+23,0);int in=(ep&128)!=0,truncated=0; if(hl<27||hl>cap||p[22]!=3)continue;if(dl>cap-hl){dl=cap-hl;truncated=1;}if(!dl)continue;d=p+hl;
 /* USBPcap OUT submissions and IN completions only. */
 if(((p[16]&1)!=0)!=in)continue;
 slot=&head;while(*slot&&((*slot)->bus!=bus||(*slot)->dev!=dev))slot=&(*slot)->next;t=*slot;
 if(in&&dl==13&&!memcmp(d,"USBS",4)&&t&&dkpc_u32(d+4,0)==t->tag&&d[12]<=2){if(index)dkpc_collect(index,t,d[12],dkpc_u32(d+8,0),frame);if(out)dkpc_emit(out,t,filter,d[12],dkpc_u32(d+8,0),frame,detail);*slot=t->next;free(t->full);free(t);completed++;continue;}
 if(!in&&dl==31&&!memcmp(d,"USBC",4)&&d[14]>=1&&d[14]<=16&&(d[12]&127)==0&&d[13]<=15&&(!t||t->in||t->got>=t->want)){if(t){if(index)dkpc_collect(index,t,-1,0,0);if(out)dkpc_emit(out,t,filter,-1,0,0,detail);*slot=t->next;free(t->full);free(t);incomplete++;}t=(dkpc_tx*)calloc(1,sizeof(*t));if(!t){rc=1;break;}t->next=*slot;*slot=t;t->bus=bus;t->dev=dev;t->ep=ep;t->in=(d[12]&128)!=0;t->clen=d[14];t->tag=dkpc_u32(d+4,0);t->want=dkpc_u32(d+8,0);t->frame=frame;memcpy(t->cdb,d+15,t->clen);commands++;counts[t->cdb[0]]++;continue;}
 if(t&&t->in==(unsigned)in){size_t take=dl;if(take>DKPC_PREVIEW-t->used)take=DKPC_PREVIEW-t->used;memcpy(t->preview+t->used,d,take);t->used+=take;if(index){unsigned char *q=NULL;if(dl<=SIZE_MAX-t->full_n)q=(unsigned char*)realloc(t->full,t->full_n+dl);if(!q){rc=1;break;}t->full=q;memcpy(q+t->full_n,d,dl);t->full_n+=dl;}t->got+=dl;if(truncated||dkpc_u32(p+10,0)!=0)t->gap=1;}
 }}
 if(ferror(f)){rc=1;}
 while(head){t=head;head=t->next;if(index)dkpc_collect(index,t,-1,0,0);if(out)dkpc_emit(out,t,filter,-1,0,0,detail);free(t->full);free(t);incomplete++;}if(out){fprintf(out,"\n=== CAPTURE SUMMARY (all opcodes) ===\nEPB frames=%" PRIu64 " commands=%" PRIu64 " completed=%" PRIu64 " incomplete=%" PRIu64 "\n",frame,commands,completed,incomplete);for(id=0;id<256;id++)if(counts[id])fprintf(out,"%02X %-24s %" PRIu64 "\n",id,dkpc_name(id),counts[id]);}if(rc)fprintf(stderr,"PCAPNG parse stopped at frame %" PRIu64 "\n",frame);free(b);fclose(f);return rc||(out&&ferror(out))||(index&&index->failed);}
static int dk_pcap_analyze(const char *path,int filter,FILE *out,int detail){return dkpc_parse(path,filter,out,detail,NULL);}
static void dkpc_free_index(dkpc_index *x){size_t i;for(i=0;i<x->n;i++)free(x->v[i].tx.full);free(x->v);}
static int dkpc_order(const void *a,const void *b){uint64_t x=((const dkpc_record*)a)->tx.frame,y=((const dkpc_record*)b)->tx.frame;return x<y?-1:x>y;}
/* Menu entries are derived from the entire capture, not the current filter. */
static size_t dkpc_menu(const dkpc_index *x,int *ops,size_t *counts){
 size_t i,n=1; memset(counts,0,256*sizeof(*counts));ops[0]=-1;
 for(i=0;i<x->n;i++)counts[x->v[i].tx.cdb[0]]++;
 for(i=0;i<256;i++)if(counts[i])ops[n++]=(int)i;
 return n;
}
static void dkpc_menu_row(int op,size_t count){
 if(op<0)printf("ALL  All commands               %zu\n",count);
 else printf("%02X   %-26s %zu\n",op,dkpc_name((unsigned)op),count);
}
/* Fixed-length, private working copy. Never writes the capture. */
static void dkpc_workspace(const dkpc_record *r){
 unsigned char cdb[16],*data=NULL,*buf;size_t len,off=0,i,j;int payload=0;char line[128],name[100],extra;unsigned long long addr;unsigned value;
 memcpy(cdb,r->tx.cdb,r->tx.clen);if(r->tx.full_n){data=(unsigned char*)malloc(r->tx.full_n);if(!data){puts("Cannot allocate working copy");return;}memcpy(data,r->tx.full,r->tx.full_n);}
 for(;;){buf=payload?data:cdb;len=payload?r->tx.full_n:r->tx.clen;
 printf("\nHEX WORKSPACE (private copy) | %s | %zu bytes | offset %zu\n",payload?"PAYLOAD":"CDB",len,off);
 for(i=off;i<len&&i-off<256;i+=16){printf("%08zX  ",i);for(j=0;j<16;j++)if(j<len-i)printf("%02X ",buf[i+j]);else printf("   ");printf(" |");for(j=0;j<16&&j<len-i;j++)putchar(buf[i+j]>=32&&buf[i+j]<=126?buf[i+j]:'.');puts("|");}
 puts("c CDB | p payload | n/b page | g HEXOFFSET | e HEXOFFSET HEXBYTE | s export | q discard/return");fflush(stdout);
 if(!fgets(line,sizeof(line),stdin)||line[0]=='q')break;
 if(line[0]=='c'||line[0]=='p'){payload=line[0]=='p';off=0;}
 else if(line[0]=='n'&&len-off>256)off+=256;else if(line[0]=='b')off=off>=256?off-256:0;
 else if(sscanf(line,"g %llx %c",&addr,&extra)==1&&addr<len)off=(size_t)addr/16*16;
 else if(sscanf(line,"e %llx %x %c",&addr,&value,&extra)==2&&addr<len&&value<=255)buf[(size_t)addr]=(unsigned char)value;
 else if(line[0]=='s'){FILE *f;puts("New output filename (no spaces):");fflush(stdout);if(!fgets(line,sizeof(line),stdin))break;if(sscanf(line,"%99s",name)!=1)continue;/* Exclusive creation protects existing files, including capture. */
#ifdef _WIN32
 {HANDLE h=CreateFileA(name,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_ATTRIBUTE_NORMAL,NULL);if(h==INVALID_HANDLE_VALUE){puts("Cannot create new file");continue;}for(i=0;i<len;){DWORD done=0,w=(DWORD)((len-i)>65536?65536:len-i);if(!WriteFile(h,buf+i,w,&done,NULL)||done!=w)break;i+=done;}CloseHandle(h);puts(i==len?"Exported":"Export incomplete");} (void)f;
#else
 (void)f;puts("Export available in Windows build only");
#endif
 }
 }free(data);
}
/* Native Windows console navigation; retain line mode for redirected input. */
#ifdef _WIN32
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
 for(;;){b=part?p:c;orig=part?r->tx.full:r->tx.cdb;len=part?r->tx.full_n:r->tx.clen;start=at[part]/128*128;dkpc_clear();printf("PASS 009 | %s | %zu bytes | cursor %08zX | nibble %d\n",part?"PAYLOAD":"CDB",len,at[part],nibble+1);
 for(i=start;i<len&&i-start<128;i+=16){printf("%08zX ",i);for(j=0;j<16;j++){if(j>=len-i){printf("    ");continue;}printf("%c%02X%c",i+j==at[part]?'[':' ',b[i+j],i+j==at[part]?']':b[i+j]!=orig[i+j]?'*':' ');}printf(" |");for(j=0;j<16&&j<len-i;j++)putchar(b[i+j]>=32&&b[i+j]<=126?b[i+j]:'.');puts("|");}
 if(!part)dkpc_fields(stdout,c,r->tx.clen);
 puts("Arrows move | PgUp/PgDn | Home/End | Tab CDB/payload | 0-9 A-F edit | U undo | Y redo | Esc discard");fflush(stdout);k=dkpc_key();if(k==27)break;if(k==9){part=!part;nibble=0;continue;}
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
 for(;;){dkpc_clear();puts("SELECT SCSI COMMAND - PASS 009 - READ ONLY\nOpcode / Command / Count\n");
 start=at/12*12;
 for(i=start;i<n&&i-start<12;i++){printf("%c ",i==at?'>':' ');dkpc_menu_row(ops[i],ops[i]<0?x->n:counts[ops[i]]);}
 puts("\nUp/Down Select | PgUp/PgDn | Enter/Right Apply | Esc/Left Cancel");fflush(stdout);k=dkpc_key();
 if(k==27||k==331||k=='q'||k=='Q')return -2;if(k==13||k==333)return ops[at];
 if(k==328&&at)at--;else if(k==336&&at+1<n)at++;else if(k==329)at=at>=12?at-12:0;else if(k==337)at=n-1-at<12?n-1:at+12;else if(k==327)at=0;else if(k==335)at=n-1;
 }
}
static void dkpc_interactive(const char *path,dkpc_index *x,size_t *view,int opcode){
 size_t n=0,i,at=0,start; int k,errors=0,hide_poll=0;
 if(opcode<0){int selected=dkpc_choose(x,opcode);if(selected==-2)return;opcode=selected;}
 rebuild:
 n=0;at=0;for(i=0;i<x->n;i++)if((opcode<0||x->v[i].tx.cdb[0]==opcode)&&(!errors||x->v[i].status!=0)&&(!hide_poll||x->v[i].tx.cdb[0]!=0x4a))view[n++]=i;
 for(;;){
 dkpc_clear();printf("DRIVEKIT PCAP EXPLORER - READ ONLY\n%s\n%zu / %zu transactions | filter: ",path,n,x->n);
 if(opcode<0)printf("ALL");else printf("%02X",opcode);printf(" | %s%s\n\n",errors?"non-success":"all statuses",hide_poll?" | polling hidden":"");
 start=at/12*12;
 for(i=start;i<n&&i-start<12;i++){dkpc_record *r=&x->v[view[i]];HANDLE h=GetStdHandle(STD_OUTPUT_HANDLE);CONSOLE_SCREEN_BUFFER_INFO b;int hi=i==at&&GetConsoleScreenBufferInfo(h,&b);if(hi)SetConsoleTextAttribute(h,BACKGROUND_BLUE|FOREGROUND_RED|FOREGROUND_GREEN|FOREGROUND_BLUE|FOREGROUND_INTENSITY);printf("%c %5zu %8" PRIu64 " %02X %-22s %3s %8" PRIu64 " %s\n",i==at?'>':' ',i+1,r->tx.frame,r->tx.cdb[0],dkpc_name(r->tx.cdb[0]),r->tx.want?(r->tx.in?"IN":"OUT"):"-",r->tx.got,r->status==0?"GOOD":r->status<0?"INCOMPLETE":"FAILED");if(hi)SetConsoleTextAttribute(h,b.wAttributes);}
 puts("\nUp/Down Select | PgUp/PgDn Page | Home/End | Enter/Right Inspect | Left/Esc Back | F Filter | W Write | R Read | P Poll toggle | E Errors | Q Quit");fflush(stdout);k=dkpc_key();
 if(k=='q'||k=='Q')break;
 if(k==27||k==331){int selected=dkpc_choose(x,opcode);if(selected==-2)break;opcode=selected;errors=hide_poll=0;goto rebuild;}
 if(k==328&&at)at--;else if(k==336&&at+1<n)at++;else if(k==329)at=at>=12?at-12:0;else if(k==337&&n)at=n-1-at<12?n-1:at+12;else if(k==327)at=0;else if(k==335&&n)at=n-1;
 else if((k==13||k==333)&&n){dkpc_record *r=&x->v[view[at]];dkpc_clear();printf("Transaction %zu / %zu - %s\n\n",at+1,n,dkpc_name(r->tx.cdb[0]));dkpc_emit(stdout,&r->tx,-1,r->status,r->residue,r->end,1);puts("H: cursor HEX editor | X: command workspace/export | Left/Esc/Enter: return to list");fflush(stdout);do{k=dkpc_key();if(k=='h'||k=='H'){dkpc_cursor_workspace(r);break;}if(k=='x'||k=='X'){dkpc_workspace(r);break;}}while(k!=27&&k!=13&&k!=331);}
 else if(k=='w'||k=='W'){opcode=0x3b;goto rebuild;}
 else if(k=='r'||k=='R'){opcode=0x3c;goto rebuild;}
 else if(k=='p'||k=='P'){hide_poll=!hide_poll;goto rebuild;}
 else if(k=='e'||k=='E'){errors=!errors;goto rebuild;}
 else if(k=='f'||k=='F'){int selected=dkpc_choose(x,opcode);if(selected!=-2){opcode=selected;hide_poll=0;errors=0;goto rebuild;}}

 }
}
#endif
static int dk_pcap_browse(const char *path,int opcode){
 dkpc_index x={0};size_t *view=NULL,n=0,i,at=0;int failed=0,rc;char line[128];
 rc=dkpc_parse(path,-1,NULL,0,&x);if(rc){dkpc_free_index(&x);return 1;}
 if(x.n)qsort(x.v,x.n,sizeof(*x.v),dkpc_order);
 if(x.n){view=(size_t*)malloc(x.n*sizeof(*view));if(!view){dkpc_free_index(&x);return 1;}}
#ifdef _WIN32
 if(_isatty(_fileno(stdin))&&_isatty(_fileno(stdout))){dkpc_interactive(path,&x,view,opcode);free(view);dkpc_free_index(&x);return 0;}
#endif
 printf("PCAP Explorer PASS 009 (read-only): %s\n",path);
 {int ops[257];size_t counts[256],m=dkpc_menu(&x,ops,counts),j;puts("All captured command types:");for(j=0;j<m;j++)dkpc_menu_row(ops[j],ops[j]<0?x.n:counts[ops[j]]);}
 rebuild:
 n=0;at=0;for(i=0;i<x.n;i++)if((opcode<0||x.v[i].tx.cdb[0]==opcode)&&(!failed||x.v[i].status!=0))view[n++]=i;
 for(;;){size_t start=at/12*12;printf("\n=== %zu matching / %zu total | opcode ",n,x.n);if(opcode<0)printf("ALL");else printf("%02X",opcode);printf(" | %s ===\n",failed?"non-success":"all statuses");
 for(i=start;i<n&&i-start<12;i++){dkpc_record *r=&x.v[view[i]];printf("%c %5zu ",i==at?'>':' ',i+1);dkpc_emit(stdout,&r->tx,-1,r->status,r->residue,r->end,0);}
 printf("n/p next/prev | ]/[ page | d detail | g NUMBER | f menu or HEX/all | e errors | q quit\n> ");fflush(stdout);
 if(!fgets(line,sizeof(line),stdin)||line[0]=='q')break;
 if(line[0]=='n'&&at+1<n)at++;else if(line[0]=='p'&&at)at--;else if(line[0]==']'&&start+12<n)at=start+12;else if(line[0]=='['&&start>=12)at=start-12;
 else if((line[0]=='d'||line[0]=='\n'||line[0]=='\r')&&n){dkpc_record *r=&x.v[view[at]];dkpc_emit(stdout,&r->tx,-1,r->status,r->residue,r->end,1);printf("H for HEX workspace, Enter to return...");fflush(stdout);if(!fgets(line,sizeof(line),stdin))break;if(line[0]=='h')dkpc_workspace(r);}
 else if(line[0]=='g'){char *end;unsigned long v=strtoul(line+1,&end,10);if(v&&v<=n)at=(size_t)v-1;else puts("Invalid row");}
 else if(line[0]=='e'){failed=!failed;goto rebuild;}
 else if(line[0]=='f'&&(line[1]=='\n'||line[1]=='\r'||line[1]==0)){
 int ops[257];size_t counts[256],m=dkpc_menu(&x,ops,counts),j;char *end;unsigned long choice;
 puts("SELECT SCSI COMMAND");for(j=0;j<m;j++){printf("%zu: ",j+1);dkpc_menu_row(ops[j],ops[j]<0?x.n:counts[ops[j]]);}
 printf("Choose number (Enter cancels): ");fflush(stdout);if(!fgets(line,sizeof(line),stdin))break;
 choice=strtoul(line,&end,10);if(choice&&choice<=m&&strspn(end," \t\r\n")==strlen(end)){opcode=ops[choice-1];failed=0;goto rebuild;}
 }
 else if(line[0]=='f'){char arg[16];if(sscanf(line+1,"%15s",arg)==1){if(!strcmp(arg,"all")){opcode=-1;goto rebuild;}if(strlen(arg)<=2&&strspn(arg,"0123456789abcdefABCDEF")==strlen(arg)){opcode=(int)strtoul(arg,NULL,16);goto rebuild;}}puts("Use f HEX or f all");}
 }
 free(view);dkpc_free_index(&x);return 0;
}
#endif
