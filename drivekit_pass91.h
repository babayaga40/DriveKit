/* Pass 91: discover review seeds from the CURRENT firmware's strict discovery
 * index and decoded reachable JSR targets. No firmware-specific addresses. */
#ifndef DRIVEKIT_PASS91_H
#define DRIVEKIT_PASS91_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint32_t addr;unsigned depth;} dk91_seed;
static int dk91_has(const dk91_seed *s,size_t n,uint32_t addr){size_t i;for(i=0;i<n;i++)if(s[i].addr==addr)return 1;return 0;}
static int dk91_auto(const unsigned char *b,size_t len,uint32_t base,const char *index_path,unsigned depth_limit,unsigned max_entries){
 FILE *idx=NULL,*tr=NULL,*out=NULL,*sum=NULL;dk91_seed *seeds=NULL;size_t n=0,processed=0;unsigned long edges=0,discovered=0;char line[8192];int ok=0;
 if(!b||!len||!max_entries||max_entries>4096||depth_limit>8)return 0;
 seeds=(dk91_seed*)calloc(max_entries,sizeof(*seeds));if(!seeds)return 0;
 idx=fopen(index_path,"rb");if(!idx)goto done;
 while(fgets(line,sizeof(line),idx)){
  char *p,*q,*end;unsigned long v;
  if(strncmp(line,"CALL_TARGET\t",12)&&strncmp(line,"PASS45_AUDIT\t",13))continue;
  p=strchr(line,'\t');if(!p)continue;p++;
  q=strchr(p,'\t');if(!q)continue;*q=0;
  v=strtoul(p,&end,0);
  if(*end||v>UINT32_MAX||v<base||(uint64_t)v>=(uint64_t)base+len||(v&1u))continue;
  if(!dk91_has(seeds,n,(uint32_t)v)&&n<max_entries){seeds[n].addr=(uint32_t)v;seeds[n++].depth=0;}
 }
 if(ferror(idx))goto done;fclose(idx);idx=NULL;
 if(!n)goto done;
 while(processed<n){dk91_seed s=seeds[processed++];unsigned nins=0;
  tr=tmpfile();if(!tr)goto done;
  if(!dk_p46_export_one(b,len,base,tr,s.addr,0,&nins)||fflush(tr)||fseek(tr,0,SEEK_SET))goto done;
  while(fgets(line,sizeof(line),tr)){
   char *p=line,*op;unsigned a;size_t off;uint32_t dest;char mnemonic[128];
   while(*p==' ')p++;
   if(strlen(p)<12||sscanf(p,"%8X",&a)!=1||p[8]!=' '||p[9]!=' '||a<base||(uint64_t)a>=(uint64_t)base+len)continue;
   off=(size_t)(a-base);
   if(off+4>len||b[off]!=0x5e)continue;
   if(dk_h8s_decode(b+off,len-off,mnemonic,sizeof(mnemonic))!=4||strstr(mnemonic,".BYTE")||strstr(mnemonic,"UNIMPLEMENTED"))continue;
   op=mnemonic;while(*op==' ')op++;
   if(strncmp(op,"JSR",3))continue;
   dest=((uint32_t)b[off+1]<<16)|((uint32_t)b[off+2]<<8)|b[off+3];
   edges++;
   if(s.depth<depth_limit&&dest>=base&&(uint64_t)dest<(uint64_t)base+len&&!(dest&1u)&&!dk91_has(seeds,n,dest)&&n<max_entries){seeds[n].addr=dest;seeds[n++].depth=s.depth+1;discovered++;}
  }
  fclose(tr);tr=NULL;
 }
 out=fopen("PASS91_AUTO_SEEDS.tsv","wb");sum=fopen("PASS91_AUTO_SUMMARY.txt","wb");if(!out||!sum)goto done;
 for(size_t i=0;i<n;i++)fprintf(out,"0x%08X\t%s\tdepth=%u\n",seeds[i].addr,seeds[i].depth?"DECODED_CALL":"DISCOVERY_INDEX",seeds[i].depth);
 fprintf(sum,"DRIVEKIT_PASS91_AUTO_DISCOVERY\nIMAGE_BASE 0x%08X\nINITIAL_AND_DISCOVERED_SEEDS %lu\nNEW_DECODED_CALL_TARGETS %lu\nDECODED_CALL_EVENTS %lu\nMAX_DEPTH %u\nMAX_SEEDS %u\nREVIEW_ONLY NO_STRICT_PROMOTION\n",base,(unsigned long)n,discovered,edges,depth_limit,max_entries);
 if(ferror(out)||ferror(sum))goto done;
 if(fclose(out)){out=NULL;goto done;}out=NULL;
 if(fclose(sum)){sum=NULL;goto done;}sum=NULL;
 if(!dk90_run(b,len,base,"PASS91_AUTO_SEEDS.tsv"))goto done;
 ok=1;
 done:if(idx)fclose(idx);if(tr)fclose(tr);if(out)fclose(out);if(sum)fclose(sum);free(seeds);
 if(!ok){remove("PASS91_AUTO_SEEDS.tsv");remove("PASS91_AUTO_SUMMARY.txt");}
 return ok;
}
#endif
