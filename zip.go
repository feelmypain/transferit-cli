package main

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"path"
	"slices"
	"strings"
	"time"
)

// unzip gets small files out of the zip file that the server makes of a transfer some
// minutes after the upload, a great many with each request. It returns the files that are
// left: big and empty ones, those already here and whatever did not work out.
func (d *download) unzip(ctx context.Context, handle string, files []*node) []*node {
	var small []*node
	for _, n := range files {
		if handle != "" && ctx.Err() == nil && n.Size > 0 && n.Size < partSize/2 {
			if _, err := d.root.Lstat(n.path); err != nil {
				small = append(small, n)
			}
		}
	}
	if len(small) <= connections {
		return files
	}
	whole := &contents{download: d, node: &node{Handle: handle}}
	begins, err := whole.directory(ctx)
	if err != nil {
		return files
	}
	small = slices.DeleteFunc(small, func(n *node) bool {
		n.at = begins[n.path]
		return n.at == 0 // it is not in there
	})
	loads := group(small)
	each(ctx, len(loads), 2, one, func(ctx context.Context, i int) error {
		load := &contents{download: d, node: &node{Handle: handle, Size: whole.Size}}
		return load.extract(ctx, loads[i]) // if one fails, the others would hardly do better
	})
	return slices.DeleteFunc(files, func(n *node) bool { return n.done })
}

const header = 2048 // room for what comes before the contents of a file in the zip file

// group puts files together that one request should fetch.
func group(files []*node) (loads [][]*node) {
	const most, gap = 8 << 20, 64 << 10 // bytes in a request, and between two files
	slices.SortFunc(files, func(a, b *node) int { return cmp.Compare(a.at, b.at) })
	end := int64(0)
	for _, n := range files {
		if i := len(loads) - 1; i >= 0 && n.at-end < gap && n.at+header+n.Size-loads[i][0].at <= most {
			loads[i] = append(loads[i], n)
		} else {
			loads = append(loads, []*node{n})
		}
		end = n.at + n.Size
	}
	return loads
}

// extract fetches the part of the zip file c that holds some files, and stores those.
func (c *contents) extract(ctx context.Context, files []*node) error {
	first, last := files[0], files[len(files)-1]
	buf := make([]byte, min(last.at+header+last.Size, c.Size)-first.at)
	got, err := c.load(ctx, buf, first.at)
	// Even after Ctrl-C there is a moment to store what is here: it may have taken minutes.
	late, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(2*time.Second, stop) })()
	each(late, len(files), 8, one, func(ctx context.Context, i int) error {
		n := files[i]
		if b := buf[min(int(n.at-first.at), got):got]; len(b) > 30 {
			b = b[min(30+int(b[26])+int(b[27])<<8+int(b[28])+int(b[29])<<8, len(b)):]
			if int64(len(b)) >= n.Size {
				n.done = c.file(ctx, n, b[:n.Size]) == nil
			}
		}
		return nil // what went wrong shows when the file is fetched on its own
	})
	return err
}

// directory returns where each file begins in the zip file c, by its path on disk.
func (c *contents) directory(ctx context.Context) (map[string]int64, error) {
	err := c.retry(ctx, patience/60, func() (bool, error) {
		link, err := c.link(ctx)
		c.Size = link.S
		return false, err
	})
	if err != nil {
		return nil, err
	}
	end := &zipEnd{start: c.Size, load: func(buf []byte, off int64) (int, error) { return c.load(ctx, buf, off) }}
	r, err := zip.NewReader(end, c.Size)
	if err != nil {
		return nil, err
	}
	end.known = true
	begins := map[string]int64{}
	for _, f := range r.File {
		if at, err := f.DataOffset(); err == nil && at > 30 && at < c.Size && f.Method == zip.Store {
			names := strings.Split(f.Name, "/")[1:] // the first folder is the title
			for i, name := range names {
				names[i] = safeName(name, maxName)
			}
			begins[path.Join(names...)] = at - 30
		}
	}
	return begins, nil
}

// load fills buf with what is at off and returns how much it got.
func (c *contents) load(ctx context.Context, buf []byte, off int64) (got int, err error) {
	err = c.retry(ctx, patience/60, func() (bool, error) {
		body, stop, err := c.open(ctx, off+int64(got), off+int64(len(buf)))
		if err != nil {
			return false, err
		}
		defer stop(nil)
		n, err := io.ReadFull(body, buf[got:])
		got += n
		return n > 0, remote(err)
	})
	return got, err
}

// zipEnd is the end of a zip file, as far back as someone has read. Once the directory is
// known, all that is asked for is the header before each file. An empty one will do: then
// the file seems to begin right after its 30 bytes.
type zipEnd struct {
	data  []byte
	start int64
	load  func(buf []byte, off int64) (int, error)
	known bool
}

func (z *zipEnd) ReadAt(p []byte, off int64) (int, error) {
	if z.known {
		clear(p)
		return copy(p, "PK\x03\x04") + 26, nil
	}
	if off < z.start {
		from := max(min(off, z.start-64<<10), 0)
		if z.start-from > 1<<28 {
			return 0, errors.New("the directory is too long")
		}
		more := make([]byte, z.start-from)
		if _, err := z.load(more, from); err != nil {
			return 0, err
		}
		z.data, z.start = append(more, z.data...), from
	}
	return bytes.NewReader(z.data).ReadAt(p, off-z.start)
}
