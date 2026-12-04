package vuln

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/klauspost/compress/zstd"
)

// An offline bundle carries the vulnerability data into an isolated network: Grype's database file and
// Microsoft's Windows fixes, in one zstd-compressed tar file. It is made with "cccp-server vuln-bundle create"
// on a computer with internet access and imported with "cccp-server vuln-bundle import".

// BundleManifest describes a bundle's contents.
type BundleManifest struct {
	Format     int       `json:"format"` // 1
	Created    time.Time `json:"created"`
	GrypeBuilt time.Time `json:"grypeBuilt"`
	MSRCMonth  string    `json:"msrcMonth"` // newest monthly update included
	MSRCFixes  int       `json:"msrcFixes"`
}

const (
	bundleManifest = "manifest.json"
	bundleDB       = "vulnerability.db"
	bundleMSRC     = "msrc.json"
)

// WriteBundle writes a bundle with the database file at dbFile and the Windows fixes.
func WriteBundle(w io.Writer, m BundleManifest, dbFile string, fixes []WindowsFix) error {
	m.Format = 1
	m.MSRCFixes = len(fixes)
	zw, err := zstd.NewWriter(w)
	if err != nil {
		return err
	}
	tw := tar.NewWriter(zw)
	addBytes := func(name string, b []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b)), ModTime: m.Created}); err != nil {
			return err
		}
		_, err := tw.Write(b)
		return err
	}
	mb, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := addBytes(bundleManifest, mb); err != nil {
		return err
	}
	fb, err := json.Marshal(fixes)
	if err != nil {
		return err
	}
	if err := addBytes(bundleMSRC, fb); err != nil {
		return err
	}
	f, err := os.Open(dbFile)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: bundleDB, Mode: 0o644, Size: st.Size(), ModTime: m.Created}); err != nil {
		return err
	}
	if _, err := io.Copy(tw, f); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return zw.Close()
}

// Bundle is an unpacked bundle. DBFile is in the directory given to ReadBundle.
type Bundle struct {
	Manifest BundleManifest
	DBFile   string
	Fixes    []WindowsFix
}

// ReadBundle unpacks a bundle into dir (which should be empty and on the same disk as the data directory).
func ReadBundle(r io.Reader, dir string) (*Bundle, error) {
	zr, err := zstd.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	b := &Bundle{}
	var haveManifest, haveMSRC bool
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("read bundle: %w", err)
		}
		switch h.Name {
		case bundleManifest:
			if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&b.Manifest); err != nil {
				return nil, fmt.Errorf("read bundle manifest: %w", err)
			}
			haveManifest = true
		case bundleMSRC:
			if err := json.NewDecoder(io.LimitReader(tr, 512<<20)).Decode(&b.Fixes); err != nil {
				return nil, fmt.Errorf("read bundle Windows fixes: %w", err)
			}
			haveMSRC = true
		case bundleDB:
			b.DBFile = filepath.Join(dir, bundleDB)
			f, err := os.OpenFile(b.DBFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
			if err != nil {
				return nil, err
			}
			_, err = io.Copy(f, tr)
			if cerr := f.Close(); err == nil {
				err = cerr
			}
			if err != nil {
				return nil, fmt.Errorf("unpack vulnerability database: %w", err)
			}
		}
	}
	if !haveManifest || !haveMSRC || b.DBFile == "" {
		return nil, errors.New("not a CCCP vulnerability bundle: manifest.json, msrc.json or vulnerability.db is missing")
	}
	if b.Manifest.Format != 1 {
		return nil, fmt.Errorf("bundle format %d is newer than this server understands; upgrade the server", b.Manifest.Format)
	}
	return b, nil
}
