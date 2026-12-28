#ifndef DRIVEKIT_TRACEPROGRAM_H
#define DRIVEKIT_TRACEPROGRAM_H

/* traceprogram command (Windows-only; injects dktrace.dll into another
   process - e.g. makemkvcon64.exe - to capture the real CDB + payload
   bytes it sends via DeviceIoControl for SCSI/ATA passthrough IOCTLs).
   Implementation in win/traceprogram.c. */
int cmd_traceprogram(int argc, char **argv);

#endif /* DRIVEKIT_TRACEPROGRAM_H */
