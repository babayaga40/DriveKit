/* Pass 90: dynamic location/function-entry catalog. No firmware-specific addresses.
 * Requires existing dk_p46_export_one from drivekit_code_survey.h. */
#ifndef DRIVEKIT_PASS90_H
#define DRIVEKIT_PASS90_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
typedef struct { uint32_t address; unsigned refs; unsigned is_seed; unsigned is_call; unsigned is_loc; } dk90_item;
static int dk90_add(dk90_item *items,size_t *count,size_t cap,uint32_t addr,unsigned kind){size_t i;for(i=0;i<*count;i++)if(items[i].address==addr)break;if(i==*count){if(*count>=cap)return 0;memset(&items[i],0,sizeof(items[i]));items[i].address=addr;(*count)++;}if(kind==1)items[i].is_seed=1;else if(kind==2){items[i].is_call=1;items[i].refs++;}else if(kind==3){items[i].is_loc=1;items[i].refs++;}return 1;}
static int dk90_cmp(const void *a,const void *b){const dk90_item *x=(const dk90_item*)a,*y=(const dk90_item*)b;return (x->address>y->address)-(x->address<y->address);}
static int dk90_run(const unsigned char *b,size_t len,uint32_t base,const char *seedpath){
 FILE *in=NULL,*out=NULL,*index=NULL,*summary=NULL,*trace=NULL;dk90_item *items=NULL;uint32_t *seeds=NULL;size_t count=0,nseeds=0,i;const size_t cap=131072;char line[4096];unsigned long insns=0,locs=0,calls=0,partial=0;int ok=0;
 if(!b||!len||(uint64_t)base+len>0x100000000ULL)return 0;
 items=(dk90_item*)calloc(cap,sizeof(*items));seeds=(uint32_t*)calloc(4096,sizeof(*seeds));if(!items||!seeds)goto done;
 in=fopen(seedpath,"rb");if(!in)goto done;
 while(fgets(line,sizeof(line),in)){char *p=line,*end;unsigned long v;if(strncmp(p,"0x",2))continue;v=strtoul(p,&end,0);if(end==p||v>UINT32_MAX||(*end!='\t'&&*end!='\r'&&*end!='\n'&&*end))continue;if(v<base||(uint64_t)v>=(uint64_t)base+len||(v&1u))continue;if(!dk90_add(items,&count,cap,(uint32_t)v,1))goto done;if(nseeds<4096){size_t j;for(j=0;j<nseeds;j++)if(seeds[j]==(uint32_t)v)break;if(j==nseeds)seeds[nseeds++]=(uint32_t)v;}}
 if(ferror(in))goto done;
 fclose(in);in=NULL;
 out=fopen("PASS90_LOCATIONS_REVIEW.asm","wb");index=fopen("PASS90_SYMBOL_CATALOG.tsv","wb");summary=fopen("PASS90_SUMMARY.txt","wb");if(!out||!index||!summary)goto done;
 fprintf(out,"; PASS90 REVIEW-ONLY CFG TRACES | BASE 0x%08X | IMAGE_BYTES %lu\n; loc_ = branch destination; sub_ = seed or decoded direct-call target\n; Traces may overlap; labels do not prove distinct function boundaries.\n",base,(unsigned long)len);
 for(i=0;i<nseeds;i++){
  unsigned n=0;trace=tmpfile();if(!trace)goto done;
  if(!dk_p46_export_one(b,len,base,trace,seeds[i],0,&n)||fflush(trace)||fseek(trace,0,SEEK_SET))goto done;
  fprintf(out,"\n; ENTRY 0x%08X (analysis seed; not automatically strict)\nsub_%08X:\n",seeds[i],seeds[i]);
  while(fgets(line,sizeof(line),trace)){
   char *p=line;unsigned a=0;size_t off;int ht=0,ft=0;uint64_t dest=0;size_t width;char op[192];
   if(strncmp(p,"loc_",4)==0){if(sscanf(p,"loc_%8X:",&a)==1){if(!dk90_add(items,&count,cap,a,3))goto done;locs++;}fputs(p,out);continue;}
   while(*p==' ')p++;
   if(strlen(p)>12&&sscanf(p,"%8X",&a)==1&&p[8]==' '&&p[9]==' '&&a>=base&&(uint64_t)a<(uint64_t)base+len){
    off=(size_t)(a-base);width=dk_h8s_decode(b+off,len-off,op,sizeof(op));
    if(width&&width<=len-off&&!strstr(op,".BYTE")&&!strstr(op,"UNIMPLEMENTED")){
     insns++;dk_h8s_flow(b+off,width,base,off,&ht,&dest,&ft);
     if(ht&&dest<=UINT32_MAX&&dest>=base&&dest<(uint64_t)base+len&&!(dest&1u)){
      unsigned kind=(b[off]==0x5e&&width==4)||(b[off]==0x55&&width==2)||(b[off]==0x5c&&width==4)?2:3;
      if(!dk90_add(items,&count,cap,(uint32_t)dest,kind))goto done;
      if(kind==2)calls++;else locs++;
     }
    }
   }
   if(strncmp(p,"; STATUS PARTIAL_",17)==0)partial++;
   fputs(line,out);
  }
  fclose(trace);trace=NULL;
 }
 qsort(items,count,sizeof(*items),dk90_cmp);
 fputs("address\tlabel\tclassification\tseed\tdecoded_call_target\tbranch_target\treference_events\n",index);
 for(i=0;i<count;i++){
  const dk90_item *e=&items[i];int sub=e->is_seed||e->is_call;
  fprintf(index,"0x%08X\t%s_%08X\t%s\t%s\t%s\t%s\t%u\n",e->address,sub?"sub":"loc",e->address,e->is_seed?"ANALYSIS_SEED":e->is_call?"DECODED_CALL_TARGET":"BRANCH_LOCATION",e->is_seed?"YES":"NO",e->is_call?"YES":"NO",e->is_loc?"YES":"NO",e->refs);
 }
 fprintf(summary,"DRIVEKIT_PASS90_DYNAMIC_LOCATIONS\nIMAGE_BASE 0x%08X\nIMAGE_BYTES %lu\nINPUT_SEEDS %lu\nCATALOG_UNIQUE_ADDRESSES %lu\nDECODED_INSTRUCTION_ROWS %lu\nCALL_TARGET_EVENTS %lu\nBRANCH_LOCATION_EVENTS %lu\nPARTIAL_TRACES %lu\nPOLICY REVIEW_ONLY NO_AUTOMATIC_STRICT_PROMOTION\nNOTE loc_ LABELS CAN BE SINGLE-INSTRUCTION BASIC BLOCKS\nNOTE CALL_TARGETS_AND_SEEDS_ARE_PLAUSIBLE_SUB_ENTRIES_NOT_BOUNDARY_PROOF\n",base,(unsigned long)len,(unsigned long)nseeds,(unsigned long)count,insns,calls,locs,partial);
 if(ferror(out)||ferror(index)||ferror(summary))goto done;
 ok=1;
 done:if(in)fclose(in);if(out)fclose(out);if(index)fclose(index);if(summary)fclose(summary);if(trace)fclose(trace);free(items);free(seeds);if(!ok){remove("PASS90_LOCATIONS_REVIEW.asm");remove("PASS90_SYMBOL_CATALOG.tsv");remove("PASS90_SUMMARY.txt");}return ok;
}
#endif
