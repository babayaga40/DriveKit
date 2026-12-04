#include "drivekit_pcap.h"
int main(int argc,char **argv){if(argc<2)return 1;if(argc>2)return dk_pcap_analyze(argv[1],0x3b,stdout,1);return dk_pcap_browse(argv[1],-1);}
