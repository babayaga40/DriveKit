/* Pass85: strict-seeded decoded instruction starts versus Pass84 raw aligned calls.
 * No firmware-specific entry addresses; accepts current discovery index or registry. */
#ifndef DRIVEKIT_PASS85_H
#define DRIVEKIT_PASS85_H
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
typedef struct {uint32_t addr;uint32_t entry;} dk85_start;
static int dk85_cmp(const void *a,const void *b){const dk85_start *x=(const dk85_start*)a,*y=(const dk85_start*)b;return x->addr<y->addr?-1:x->addr>y->addr?1:0;}
static int dk85_run(const unsigned char *b,size_t len,uint32_t base,const char *seedfile,int registry){
 FILE *seeds=NULL,*trace=NULL,*sites=NULL,*out=NULL,*summary=NULL;
 dk85_start *starts=NULL;size_t used=0,cap=0;char line[4096];unsigned long seeds_read=0,traces=0,raw=0,reachable=0,not_reached=0,unique_targets=0;int ok=0;
 uint32_t *targets=NULL;size_t nt=0,ct=0;
 seeds=fopen(seedfile,"rb");if(!seeds)return 0;
 while(fgets(line,sizeof(line),seeds)){
  char *p=line,*end;unsigned long v;uint32_t entry;unsigned count=0;int result;
  if(registry){if(strncmp(p,"0x",2))continue;}
  else { /* Current Pass44/45 index: only entries emitted as strict CFGs. */
   char *tab=strchr(p,'\t');if(!tab)continue;*tab++=0;
   if(strcmp(p,"CALL_TARGET")&&strcmp(p,"PASS45_AUDIT"))continue;
   p=tab;tab=strchr(p,'\t');if(!tab)continue;*tab++=0;
   if(strncmp(tab,"BOUNDED_CFG",11))continue;
  }
  v=strtoul(p,&end,0);if(end==p||(*end!='\t'&&*end!='\r'&&*end!='\n'&&*end!=0)||v>UINT32_MAX)continue;
  entry=(uint32_t)v;if(entry<base||(uint64_t)entry>=(uint64_t)base+len||(entry&1u))continue;
  seeds_read++;trace=tmpfile();if(!trace)goto done;
  result=dk_p46_export_one(b,len,base,trace,entry,0,&count);
  if(!result||fflush(trace)||fseek(trace,0,SEEK_SET))goto done;
  traces++;
  while(fgets(line,sizeof(line),trace)){
   unsigned a;char *p=line;
   while(*p==' ')p++;
   if(strlen(p)<12||sscanf(p,"%8X",&a)!=1||p[8]!=' '||p[9]!=' ')continue;
   if(a<base||(uint64_t)a>=(uint64_t)base+len)continue;
   if(used==cap){size_t nc=cap?cap*2:4096;dk85_start *q=(dk85_start*)realloc(starts,nc*sizeof(*starts));if(!q)goto done;starts=q;cap=nc;}
   starts[used].addr=a;starts[used].entry=entry;used++;
  }
  fclose(trace);trace=NULL;
 }
 if(ferror(seeds))goto done;
 qsort(starts,used,sizeof(*starts),dk85_cmp);
 sites=fopen("PASS85_CLASSIFIED_CALL_SITES.tsv","wb");out=fopen("PASS85_REACHABLE_TARGETS.tsv","wb");summary=fopen("PASS85_SUMMARY.txt","wb");
 if(!sites||!out||!summary)goto done;
 fputs("source\ttarget\tclassification\tstrict_seed\n",sites);
 for(size_t off=0;off+4<=len;off+=2){
  uint32_t target,addr;size_t lo=0,hi=used;char op[128];
  if(b[off]!=0x5e)continue;
  if(dk_h8s_decode(b+off,len-off,op,sizeof(op))!=4||strstr(op,".BYTE")||strstr(op,"UNIMPLEMENTED"))continue;
  target=((uint32_t)b[off+1]<<16)|((uint32_t)b[off+2]<<8)|b[off+3];
  if(target<base||(uint64_t)target>=(uint64_t)base+len||(target&1u))continue;
  addr=(uint32_t)((uint64_t)base+off);raw++;
  while(lo<hi){size_t m=lo+(hi-lo)/2;if(starts[m].addr<addr)lo=m+1;else hi=m;}
  if(lo<used&&starts[lo].addr==addr){
   reachable++;
   fprintf(sites,"0x%08X\t0x%08X\tSTRICT_SEEDED_DECODED_INSTRUCTION\t0x%08X\n",addr,target,starts[lo].entry);
   size_t i;for(i=0;i<nt;i++)if(targets[i]==target)break;
   if(i==nt){if(nt==ct){size_t nc=ct?ct*2:128;uint32_t *q=(uint32_t*)realloc(targets,nc*sizeof(*targets));if(!q)goto done;targets=q;ct=nc;}targets[nt++]=target;}
  }else{not_reached++;fprintf(sites,"0x%08X\t0x%08X\tRAW_ALIGNED_NOT_STRICT_REACHED\t-\n",addr,target);}
 }
 fputs("target\tclassification\n",out);
 for(size_t i=0;i<nt;i++)fprintf(out,"0x%08X\tSTRICT_SEEDED_DIRECT_CALL_TARGET\n",targets[i]);
 unique_targets=(unsigned long)nt;
 fprintf(summary,"DRIVEKIT_PASS85_REACHABLE_CALL_FILTER\nSTRICT_SEEDS_READ %lu\nSTRICT_TRACES %lu\nDECODED_INSTRUCTION_ROWS %lu\nRAW_ALIGNED_CALL_SITES %lu\nSTRICT_SEEDED_CALL_SITES %lu\nRAW_NOT_STRICT_REACHED %lu\nUNIQUE_STRICT_SEEDED_TARGETS %lu\nPOLICY EVIDENCE_ONLY NO_AUTOMATIC_PROMOTION\nNOTE NONREACHED_DOES_NOT_MEAN_INVALID_OR_KERNEL_UNREACHABLE\n",seeds_read,traces,(unsigned long)used,raw,reachable,not_reached,unique_targets);
 if(ferror(sites)||ferror(out)||ferror(summary))goto done;
 ok=1;
 done:if(seeds)fclose(seeds);if(trace)fclose(trace);if(sites)fclose(sites);if(out)fclose(out);if(summary)fclose(summary);free(starts);free(targets);
 if(!ok){remove("PASS85_CLASSIFIED_CALL_SITES.tsv");remove("PASS85_REACHABLE_TARGETS.tsv");remove("PASS85_SUMMARY.txt");}
 return ok;
}
#endif
