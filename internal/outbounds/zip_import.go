package outbounds

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"strings"
)

// ExtractedFile represents one safely extracted `.ovpn` or `.conf` entry from an uploaded `.zip`.
type ExtractedFile struct {
	Name    string
	Ext     string
	Content string
}

const maxZipUncompressedTotal = 5 << 20 // 5 MiB cap against zip bombs

// ExtractConfigsFromZip safely extracts `.ovpn` and `.conf` files while blocking zip-slip traversal.
func ExtractConfigsFromZip(zipBytes []byte) ([]ExtractedFile, error) {
	r, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, err
	}
	var out []ExtractedFile
	var total int64

	for _, f := range r.File {
		if f.FileInfo().IsDir() {
			continue
		}
		clean := filepath.ToSlash(filepath.Clean(f.Name))
		if strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "../") {
			return nil, errors.New("unsafe zip entry path detected")
		}
		ext := strings.ToLower(filepath.Ext(clean))
		if ext != ".ovpn" && ext != ".conf" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		lim := io.LimitReader(rc, maxZipUncompressedTotal-total+1)
		data, readErr := io.ReadAll(lim)
		_ = rc.Close()
		if readErr != nil {
			return nil, readErr
		}
		total += int64(len(data))
		if total > maxZipUncompressedTotal {
			return nil, errors.New("zip archive exceeds maximum allowed size (5 MiB)")
		}
		base := strings.TrimSuffix(filepath.Base(clean), ext)
		out = append(out, ExtractedFile{
			Name:    base,
			Ext:     ext,
			Content: string(data),
		})
	}
	if len(out) == 0 {
		return nil, errors.New("zip archive contained no .ovpn or .conf files")
	}
	return out, nil
}
