#ifndef KurazunaPilotMethods_h
#define KurazunaPilotMethods_h

// IOConnect scalar fields are 64-bit on both sides. CDB bytes are packed in wire order.
enum {
    KZPilotClientType = 0x4b5a3401,
    KZPilotAttach = 0,        // in: version, blocks, writable, UUID high, UUID low
    KZPilotNext = 1,          // out: ticket, direction, bytes, CDB length, CDB high, CDB low
    KZPilotWriteData = 2,     // in: ticket; structure out: complete data-out payload
    KZPilotComplete = 3,      // in: ticket, SCSI status, stopped; structure in: read data or autosense
    KZPilotEnd = 4,           // no payload; stop admission, drain, report the final I/O status
    KZPilotHasPublication = 5, // in: UUID high, UUID low; out: held by owner or retirement
    KZPilotNextWithStatus = 6, // same command as Next; IO error if the publication has failed
    KZPilotCheckTicket = 7,   // in: delivered ticket, or zero to check the owner's I/O health
    KZPilotReadOnlyVersion = 4, // both endpoints check the ticket before network I/O
    KZPilotWritableVersion = 5, // host holds the machine-wide durable write claim
    KZPilotGood = 0,
    KZPilotCheckCondition = 2,
    KZPilotNoData = 0,
    KZPilotRead = 1,
    KZPilotWrite = 2,
};

// Keep existing read-only clients compatible while requiring the new writer contract.
static inline unsigned int KZPilotAttachVersion(unsigned long long writable)
{
    return writable ? KZPilotWritableVersion : KZPilotReadOnlyVersion;
}
#endif
