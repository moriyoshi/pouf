// SPDX-License-Identifier: MIT OR Apache-2.0

package verify

import (
	"context"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
)

// The guest uses direct I/O to ensure its readback cannot be satisfied solely
// from the page cache. The backend counter deltas verify that data traversed
// the emulated storage path; they can also include concurrent guest traffic.
func verifyAzureStorageIO(ctx context.Context, client *ssh.Client, opts Options) error {
	if opts.Identity == nil || opts.Identity.Provider != "azure" || opts.AzureStorageCounters == nil {
		return errors.New("Azure storage verification requires an Azure identity and storage counters")
	}
	const probe = `import mmap,os,tempfile
if not hasattr(os,"O_DIRECT") or os.stat("/var/tmp").st_dev != os.stat("/").st_dev:
    raise RuntimeError("direct I/O and a root-filesystem /var/tmp are required")
fd,path=tempfile.mkstemp(prefix="pouf-storage-",dir="/var/tmp")
os.close(fd)
fd=None
try:
    fd=os.open(path,os.O_RDWR|os.O_DIRECT)
    block=128*1024
    buf=mmap.mmap(-1,block)
    try:
        for i in range(32):
            buf[:]=bytes([i])*block
            if os.write(fd,buf) != block:
                raise RuntimeError("short direct write")
        os.fsync(fd)
        os.lseek(fd,0,os.SEEK_SET)
        for i in range(32):
            buf[:]=bytes([255])*block
            if os.readv(fd,[buf]) != block or buf[:] != bytes([i])*block:
                raise RuntimeError("direct readback mismatch")
    finally:
        buf.close()
finally:
    if fd is not None:
        os.close(fd)
    os.unlink(path)`
	beforeRead, beforeWrite, beforeSync := opts.AzureStorageCounters()
	_, stderr, err := command(ctx, client, "python3 -c "+quote(probe))
	if err != nil {
		if len(stderr) > 2048 {
			stderr = stderr[:2048]
		}
		return fmt.Errorf("Azure guest direct I/O: %w: %s", err, stderr)
	}
	afterRead, afterWrite, afterSync := opts.AzureStorageCounters()
	const size = 4 * 1024 * 1024
	if afterRead < beforeRead || afterWrite < beforeWrite || afterSync < beforeSync || afterRead-beforeRead < size || afterWrite-beforeWrite < size || afterSync == beforeSync {
		return fmt.Errorf("Azure storage backend did not observe the expected read, write and sync (before: %d/%d/%d; after: %d/%d/%d)", beforeRead, beforeWrite, beforeSync, afterRead, afterWrite, afterSync)
	}
	return nil
}
