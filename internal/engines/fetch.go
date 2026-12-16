package engines

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Downloads happen only in `sulayi engines install|update`, never during an
// assessment, and only from the hosts the registry may name and the hosts
// those redirect release downloads to. Every byte is checked against a
// checksum before it is kept.

// redirectHosts are where GitHub and GHCR send a download. A redirect anywhere
// else is refused.
var redirectHosts = map[string]bool{
	"github.com":                           true,
	"codeload.github.com":                  true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
	"ghcr.io":                              true,
	"pkg-containers.githubusercontent.com": true,
}

// Size limits, per download.
const (
	MaxArtifactBytes int64 = 1 << 30 // a release binary
	MaxArchiveBytes  int64 = 64 << 20
	MaxDatabaseBytes int64 = 2 << 30
	maxManifestBytes int64 = 1 << 20
)

// Fetcher downloads registry artefacts.
type Fetcher struct {
	Client *http.Client
	// Base overrides https://<host> for tests; production leaves it nil.
	rewrite func(*url.URL)
}

// NewFetcher returns a fetcher with the redirect policy applied.
func NewFetcher() *Fetcher {
	return &Fetcher{Client: &http.Client{
		Timeout: 30 * time.Minute,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			TLSHandshakeTimeout: 30 * time.Second,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || !redirectHosts[req.URL.Hostname()] {
				return fmt.Errorf("a download redirected to %s, which is not an allowed host", req.URL.Host)
			}
			return nil
		},
	}}
}

func (f *Fetcher) get(ctx context.Context, raw string, header http.Header) (*http.Response, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" || !redirectHosts[u.Hostname()] {
		return nil, fmt.Errorf("%s is not an allowed download host", u.Host)
	}
	if f.rewrite != nil {
		f.rewrite(u)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "sulayi-engines")
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%s answered %s", u.Host, resp.Status)
	}
	return resp, nil
}

// Download fetches url into dest, keeping it only if its sha256 matches.
// It writes to a temporary file beside dest and renames it into place, so a
// partial or mismatched download never sits at dest.
func (f *Fetcher) Download(ctx context.Context, raw, wantSHA256, dest string, limit int64, mode os.FileMode) error {
	resp, err := f.get(ctx, raw, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	return writeVerified(resp.Body, wantSHA256, dest, limit, mode)
}

func writeVerified(r io.Reader, wantSHA256, dest string, limit int64, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
	if err != nil {
		return err
	}
	keep := false
	defer func() {
		if !keep {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1))
	if err != nil {
		return err
	}
	if n > limit {
		return fmt.Errorf("the download is larger than %d bytes and was refused", limit)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if got != wantSHA256 {
		return fmt.Errorf("checksum mismatch: the registry approves sha256 %s and the download is %s; "+
			"nothing was kept", wantSHA256, got)
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return err
	}
	keep = true
	return nil
}

// VerifyFile checks a file already on disk against its approved checksum. It is
// run before every use, so a cached file altered after installation is never
// mounted into an engine.
func VerifyFile(p, wantSHA256 string) error {
	info, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", p)
	}
	fh, err := os.Open(p)
	if err != nil {
		return err
	}
	defer func() { _ = fh.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != wantSHA256 {
		return fmt.Errorf("%s no longer matches its approved checksum; reinstall it with sulayi engines install", p)
	}
	return nil
}

// ociManifest is the part of an OCI image manifest Sulayi reads.
type ociManifest struct {
	MediaType string `json:"mediaType"`
	Layers    []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"layers"`
}

// FetchOCILayer downloads the one layer of mediaType from an OCI artefact on
// ghcr.io, anonymously, verifying the layer against its digest. It returns the
// manifest digest, which identifies exactly what was fetched.
func (f *Fetcher) FetchOCILayer(ctx context.Context, source, mediaType, dest string, limit int64) (string, error) {
	repo, tag, ok := strings.Cut(strings.TrimPrefix(source, "ghcr.io/"), ":")
	if !ok || !strings.HasPrefix(source, "ghcr.io/") {
		return "", fmt.Errorf("OCI source %q must be ghcr.io/<repository>:<tag>", source)
	}
	tokResp, err := f.get(ctx, "https://ghcr.io/token?scope="+url.QueryEscape("repository:"+repo+":pull"), nil)
	if err != nil {
		return "", fmt.Errorf("the registry refused an anonymous token: %w", err)
	}
	var tok struct {
		Token string `json:"token"`
	}
	err = json.NewDecoder(io.LimitReader(tokResp.Body, 64<<10)).Decode(&tok)
	_ = tokResp.Body.Close()
	if err != nil || tok.Token == "" {
		return "", errors.New("the registry returned no anonymous token")
	}
	auth := http.Header{"Authorization": {"Bearer " + tok.Token}}

	manifestURL := "https://ghcr.io/v2/" + repo + "/manifests/" + url.PathEscape(tag)
	h := auth.Clone()
	h.Set("Accept", "application/vnd.oci.image.manifest.v1+json")
	mResp, err := f.get(ctx, manifestURL, h)
	if err != nil {
		return "", err
	}
	raw, err := io.ReadAll(io.LimitReader(mResp.Body, maxManifestBytes))
	_ = mResp.Body.Close()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	manifestDigest := "sha256:" + hex.EncodeToString(sum[:])
	var m ociManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return "", fmt.Errorf("the manifest is not readable: %w", err)
	}
	var layerDigest string
	for _, l := range m.Layers {
		if l.MediaType == mediaType {
			layerDigest = l.Digest
		}
	}
	hexDigest, ok := strings.CutPrefix(layerDigest, "sha256:")
	if !ok || !sha256Pattern.MatchString(hexDigest) {
		return "", fmt.Errorf("the manifest has no %s layer with a sha256 digest", mediaType)
	}
	bResp, err := f.get(ctx, "https://ghcr.io/v2/"+repo+"/blobs/"+layerDigest, auth)
	if err != nil {
		return "", err
	}
	defer func() { _ = bResp.Body.Close() }()
	if err := writeVerified(bResp.Body, hexDigest, dest, limit, 0o600); err != nil {
		return "", err
	}
	return manifestDigest, nil
}

// ExtractTarGz unpacks a gzip tar archive into dir, refusing anything that is
// not a plain file or directory inside it. strip removes that many leading
// path elements, as `tar --strip-components` does.
func ExtractTarGz(archive, dir string, strip int, maxBytes int64, maxFiles int) error {
	fh, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer func() { _ = fh.Close() }()
	gz, err := gzip.NewReader(fh)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tr := tar.NewReader(gz)
	var total int64
	files := 0
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		name := path.Clean(strings.TrimPrefix(hdr.Name, "./"))
		if path.IsAbs(hdr.Name) || name == ".." || strings.HasPrefix(name, "../") || strings.Contains(hdr.Name, "\\") {
			return fmt.Errorf("the archive entry %q escapes its directory", hdr.Name)
		}
		parts := strings.Split(name, "/")
		if len(parts) <= strip {
			continue
		}
		rel := path.Join(parts[strip:]...)
		if rel == "." || path.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") || strings.Contains(rel, "\\") {
			return fmt.Errorf("the archive entry %q escapes its directory", hdr.Name)
		}
		target := filepath.Join(dir, filepath.FromSlash(rel))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			files++
			total += hdr.Size
			if files > maxFiles || total > maxBytes {
				return fmt.Errorf("the archive is larger than allowed (%d files, %d bytes)", maxFiles, maxBytes)
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			// World-readable: the content is public, and an engine runs as
			// whatever uid its image declares, without capabilities to read
			// past file modes.
			out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			_, cerr := io.Copy(out, io.LimitReader(tr, hdr.Size))
			if err := out.Close(); cerr == nil {
				cerr = err
			}
			if cerr != nil {
				return cerr
			}
		default:
			// Links, devices and anything else are skipped: a corpus is plain
			// files, and a link is how an archive writes outside its directory.
		}
	}
}
