/* Pass 86: expand decoded reachable calls from externally supplied analysis seeds.
 * No embedded firmware addresses; review only. */
#ifndef DRIVEKIT_PASS86_H
#define DRIVEKIT_PASS86_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint32_t addr;unsigned depth;unsigned parent;} dk86_seed;
static int dk86_has(const dk86_seed *s,size_t n,uint32_t a){size_t i;for(i=0;i<n;i++)if(s[i].addr==a)return 1;return 0;}
static int dk86_run(const unsigned char *b,size_t len,uint32_t base,const char *seedpath,unsigned maxdepth,unsigned maxseeds){
 FILE *in=NULL,*tr=NULL,*out=NULL,*summary=NULL;dk86_seed *seeds=NULL;size_t n=0,processed=0,cap=0;char line[4096];unsigned long rows=0,calls=0,unique=0,invalid=0;int ok=0;
 if(maxseeds<1||maxseeds>4096||maxdepth>8)return 0;
 seeds=(dk86_seed*)calloc(maxseeds,sizeof(*seeds));if(!seeds)return 0;
 in=fopen(seedpath,"rb");if(!in)goto done;
 while(fgets(line,sizeof(line),in)){
  char *p=line,*end;unsigned long v;
  if(strncmp(p,"0x",2))continue;
  v=strtoul(p,&end,0);if(end==p||v>UINT32_MAX||(*end!='\t'&&*end!='\r'&&*end!='\n'&&*end))continue;
  if(v<base||(uint64_t)v>=(uint64_t)base+len||(v&1u)){invalid++;continue;}
  if(!dk86_has(seeds,n,(uint32_t)v)&&n<maxseeds){seeds[n].addr=(uint32_t)v;seeds[n].depth=0;seeds[n].parent=0;n++;}
 }
 if(ferror(in))goto done;fclose(in);in=NULL;
 out=fopen("PASS86_DECODED_CALL_EDGES.tsv","wb");summary=fopen("PASS86_SUMMARY.txt","wb");if(!out||!summary)goto done;
 fputs("source_seed\tdepth\tcall_site\ttarget\ttarget_in_image\tnew_trace_seed\n",out);
 while(processed<n){
  dk86_seed seed=seeds[processed++];unsigned count=0;
  tr=tmpfile();if(!tr)goto done;
  if(!dk_p46_export_one(b,len,base,tr,seed.addr,0,&count)||fflush(tr)||fseek(tr,0,SEEK_SET))goto done;
  while(fgets(line,sizeof(line),tr)){
   unsigned a;char *p=line;size_t off;uint32_t dest;int inside,added=0;char op[128];
   while(*p==' ')p++;
   if(strlen(p)<12||sscanf(p,"%8X",&a)!=1||p[8]!=' '||p[9]!=' ')continue;
   if(a<base||(uint64_t)a>=(uint64_t)base+len)continue;
   rows++;off=(size_t)(a-base);
   if(off+4>len||b[off]!=0x5e)continue;
   if(dk_h8s_decode(b+off,len-off,op,sizeof(op))!=4||strstr(op,".BYTE")||strstr(op,"UNIMPLEMENTED"))continue;
   dest=((uint32_t)b[off+1]<<16)|((uint32_t)b[off+2]<<8)|b[off+3];
   inside=dest>=base&&(uint64_t)dest<(uint64_t)base+len&&!(dest&1u);
   if(inside&&seed.depth<maxdepth&&!dk86_has(seeds,n,dest)&&n<maxseeds){seeds[n].addr=dest;seeds[n].depth=seed.depth+1;seeds[n].parent=seed.addr;n++;unique++;added=1;}
   fprintf(out,"0x%08X\t%u\t0x%08X\t0x%08X\t%s\t%s\n",seed.addr,seed.depth,a,dest,inside?"YES":"NO",added?"YES":"NO");calls++;
  }
  fclose(tr);tr=NULL;
 }
 fprintf(summary,"DRIVEKIT_PASS86_EXPANDED_REACHABILITY\nSEEDS_AND_DISCOVERED_TRACED %lu\nDECODED_INSTRUCTION_ROWS %lu\nDECODED_CALL_EDGES %lu\nNEW_TRACE_SEEDS %lu\nINVALID_INPUT_SEEDS %lu\nMAX_DEPTH %u\nMAX_SEEDS %u\nPOLICY REVIEW_ONLY NO_AUTOMATIC_PROMOTION\nNOTE SEED_PROVENANCE_DOES_NOT_ESTABLISH_TRUE_FUNCTION_BOUNDARY\n",(unsigned long)processed,rows,calls,unique,invalid,maxdepth,maxseeds);
 if(ferror(out)||ferror(summary))goto done;ok=1;
 done:if(in)fclose(in);if(tr)fclose(tr);if(out)fclose(out);if(summary)fclose(summary);free(seeds);
 if(!ok){remove("PASS86_DECODED_CALL_EDGES.tsv");remove("PASS86_SUMMARY.txt");}return ok;
}
#endif
