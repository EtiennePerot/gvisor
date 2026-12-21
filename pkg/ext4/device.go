// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ext4

import (
	"io"
	"os"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// BlockDevice abstracts the underlying block storage for an ext4 filesystem
// (e.g., a host image file descriptor, raw block device, or in-memory buffer).
type BlockDevice interface {
	io.ReaderAt
	io.WriterAt
	Sync() error
	Size() int64
	Close() error
}

// FileDevice implements BlockDevice backed by an *os.File (using pread/pwrite/fsync).
type FileDevice struct {
	file             *os.File
	size             int64
	punchUnsupported atomic.Bool
}

// NewFileDevice wraps an open *os.File as a BlockDevice.
func NewFileDevice(f *os.File) (*FileDevice, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	return &FileDevice{
		file: f,
		size: info.Size(),
	}, nil
}

// ReadAt implements BlockDevice.ReadAt.
func (d *FileDevice) ReadAt(p []byte, off int64) (int, error) {
	return d.file.ReadAt(p, off)
}

// WriteAt implements BlockDevice.WriteAt. Writes outside [0, d.size) are
// rejected with unix.EINVAL so the backing image file cannot grow beyond its
// fixed size.
func (d *FileDevice) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off > d.size || int64(len(p)) > d.size-off {
		return 0, unix.EINVAL
	}
	return d.file.WriteAt(p, off)
}

// Sync implements BlockDevice.Sync.
func (d *FileDevice) Sync() error {
	return d.file.Sync()
}

// Size implements BlockDevice.Size.
func (d *FileDevice) Size() int64 {
	return d.size
}

// Close implements BlockDevice.Close.
func (d *FileDevice) Close() error {
	return d.file.Close()
}

type punchHoleOp struct {
	off    int64
	length int64
	err    error
}

func (p *punchHoleOp) control(fd uintptr) {
	for {
		err := unix.Fallocate(int(fd), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, p.off, p.length)
		if err == unix.EINTR {
			continue
		}
		p.err = err
		return
	}
}

// PunchHole deallocates host backing storage for [off, off+length) while
// preserving the file's virtual size. Returns unix.EINVAL for negative off or
// length, nil for length == 0, and nil when the underlying host filesystem
// does not support hole punching.
func (d *FileDevice) PunchHole(off, length int64) error {
	if off < 0 || length < 0 {
		return unix.EINVAL
	}
	if length == 0 || d.punchUnsupported.Load() {
		return nil
	}
	conn, err := d.file.SyscallConn()
	if err != nil {
		return err
	}
	op := punchHoleOp{off: off, length: length}
	if ctrlErr := conn.Control(op.control); ctrlErr != nil {
		return ctrlErr
	}
	if op.err == unix.EOPNOTSUPP || op.err == unix.ENOSYS {
		d.punchUnsupported.Store(true)
		return nil
	}
	return op.err
}
