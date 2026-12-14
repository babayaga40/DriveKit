/* Pass 84: firmware-driven, evidence-only direct-call candidate discovery.
 * Include after drivekit_code_survey.h in drivekit_functions.c. */
#ifndef DRIVEKIT_PASS84_H
#define DRIVEKIT_PASS84_H
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
typedef struct {uint32_t target;unsigned calls;uint32_t first_source;} dk84_hit;
static int dk84_cmp(const void *a,const void *b){
 const dk84_hit *x=(const dk84_hit*)a,*y=(const dk84_hit*)b;
 if(x->calls!=y->calls)return x->calls>y->calls?-1:1;
 return x->target<y->target?-1:x->target>y->target;
}
static int dk84_discover(const unsigned char *b,size_t len,uint32_t base){
 FILE *sites=NULL,*out=NULL,*summary=NULL,*trace=NULL;
 dk84_hit *hits=NULL;size_t used=0,cap=0,off,i;
 unsigned long opcode_sites=0,valid_sites=0,trace_count=0;int ok=0;
 char op[192],line[512];
 sites=fopen("PASS84_DIRECT_CALL_SITES.tsv","wb");
 out=fopen("PASS84_DYNAMIC_CANDIDATES.tsv","wb");
 summary=fopen("PASS84_SUMMARY.txt","wb");
 if(!sites||!out||!summary)goto done;
 fputs("source\ttarget\topcode\tevidence\n",sites);
 /* Even-aligned raw opcode sweep: no prior entry addresses, no firmware-specific seeds.
  * A standalone decode at a raw offset is NOT proof of an instruction boundary. */
 for(off=0;off+4<=len;off+=2){
  uint32_t target;size_t n;
  if(b[off]!=0x5e)continue;
  opcode_sites++;
  n=dk_h8s_decode(b+off,len-off,op,sizeof(op));
  if(n!=4||strstr(op,".BYTE")||strstr(op,"UNIMPLEMENTED"))continue;
  target=((uint32_t)b[off+1]<<16)|((uint32_t)b[off+2]<<8)|b[off+3];
  if(target<base||(uint64_t)target>=(uint64_t)base+len||(target&1u))continue;
  valid_sites++;
  fprintf(sites,"0x%08X\t0x%08X\t5E%02X%02X%02X\tRAW_ALIGNED_DECODE_NOT_CFG_PROVEN\n",(unsigned)((uint64_t)base+off),target,b[off+1],b[off+2],b[off+3]);
  for(i=0;i<used;i++)if(hits[i].target==target)break;
  if(i==used){
   if(used==cap){size_t next=cap?cap*2:256;dk84_hit *p=(dk84_hit*)realloc(hits,next*sizeof(*hits));if(!p)goto done;hits=p;cap=next;}
   hits[used].target=target;hits[used].calls=0;hits[used].first_source=(uint32_t)((uint64_t)base+off);used++;
  }
  hits[i].calls++;
 }
 qsort(hits,used,sizeof(*hits),dk84_cmp);
 fputs("entry\traw_aligned_jsr_sites\tfirst_source\tcfg_status\ttrace_instructions\tpolicy\n",out);
 /* Bound expensive tracing. All entries are still reported, even without RTS. */
 for(i=0;i<used;i++){
  unsigned insns=0;char status[96]="NOT_TRACED_LIMIT";int result=1;
  if(i<128){
   trace=tmpfile();if(!trace)goto done;
   result=dk_p46_export_one(b,len,base,trace,hits[i].target,0,&insns);
   if(!result||fflush(trace)||fseek(trace,0,SEEK_SET))goto done;
   while(fgets(line,sizeof(line),trace))if(!strncmp(line,"; STATUS ",9)){
    size_t k=0;const char *p=line+9;
    while(p[k]&&p[k]!=' '&&p[k]!='\r'&&p[k]!='\n'&&k<sizeof(status)-1){status[k]=p[k];k++;}status[k]=0;
   }
   fclose(trace);trace=NULL;trace_count++;
  }
  fprintf(out,"0x%08X\t%u\t0x%08X\t%s\t%u\tREVIEW_ONLY\n",hits[i].target,hits[i].calls,hits[i].first_source,status,insns);
 }
 fprintf(summary,"DRIVEKIT_PASS84_DYNAMIC_CALL_DISCOVERY\nFIRMWARE_BASE 0x%08X\nFIRMWARE_BYTES %lu\nRAW_ALIGNED_OPCODE_SITES %lu\nIN_IMAGE_DECODED_JSR_SITES %lu\nUNIQUE_IN_IMAGE_TARGETS %lu\nCFG_TRACED_TOP_TARGETS %lu\nPOLICY REVIEW_ONLY NO_AUTOMATIC_PROMOTION\nWARNING RAW_ALIGNMENT_AND_SINGLE_INSTRUCTION_DECODE_DO_NOT_PROVE_REACHABILITY\nNOTE NO_RTS_REQUIRED_FOR_REVIEW\n",base,(unsigned long)len,opcode_sites,valid_sites,(unsigned long)used,trace_count);
 if(ferror(sites)||ferror(out)||ferror(summary))goto done;
 ok=1;
 done:
 if(trace)fclose(trace);if(sites)fclose(sites);if(out)fclose(out);if(summary)fclose(summary);free(hits);
 if(!ok){remove("PASS84_DIRECT_CALL_SITES.tsv");remove("PASS84_DYNAMIC_CANDIDATES.tsv");remove("PASS84_SUMMARY.txt");}
 return ok;
}
#endif
