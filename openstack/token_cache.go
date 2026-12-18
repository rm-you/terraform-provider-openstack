package openstack

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/gophercloud/gophercloud/v2/auth/tokencache"
	"github.com/zalando/go-keyring"
)

const (
	tokenCacheKeyring = "keyring"
	tokenCacheFile    = "file"
	tokenCacheNone    = "none"

	// tokenCacheService is the keyring service the tokens are stored under.
	// Other tools built on Gophercloud's token cache use the same name, so a
	// browser login is shared with them.
	tokenCacheService = "gophercloud-auth"
)

// newTokenCache returns the cache that keeps the unscoped token of a browser
// (v3websso) login between Terraform runs, or nil when kind is "none".
//
//nolint:ireturn // the kind selects the implementation
func newTokenCache(kind string) (tokencache.Cache, error) {
	switch kind {
	case "", tokenCacheKeyring:
		return keyringTokenCache{}, nil
	case tokenCacheFile:
		dir, err := os.UserCacheDir()
		if err != nil {
			return nil, fmt.Errorf("unable to find a directory for the token cache: %w", err)
		}

		return fileTokenCache{dir: filepath.Join(dir, "terraform-provider-openstack", "tokens")}, nil
	case tokenCacheNone:
		return nil, nil
	}

	return nil, fmt.Errorf("invalid token_cache %q: expected %q, %q or %q", kind, tokenCacheKeyring, tokenCacheFile, tokenCacheNone)
}

// keyringTokenCache stores tokens in the keyring of the operating system. On
// a machine without one, reads and writes fail, and Gophercloud then
// authenticates as it would without a cache.
type keyringTokenCache struct{}

var _ tokencache.Cache = keyringTokenCache{}

// Get returns "" for a key that is not in the keyring.
func (keyringTokenCache) Get(key string) (string, error) {
	value, err := keyring.Get(tokenCacheService, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", nil
	}

	return value, err
}

func (keyringTokenCache) Set(key, value string) error {
	return keyring.Set(tokenCacheService, key, value)
}

// Delete ignores a key that is not in the keyring.
func (keyringTokenCache) Delete(key string) error {
	err := keyring.Delete(tokenCacheService, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return nil
	}

	return err
}

// fileTokenCache stores each token in a file that only the user can read. It
// is for machines without a keyring; the keyring is the safer place.
type fileTokenCache struct {
	dir string
}

var _ tokencache.Cache = fileTokenCache{}

// Get returns "" for a key that has no file.
func (c fileTokenCache) Get(key string) (string, error) {
	path, err := c.path(key)
	if err != nil {
		return "", err
	}

	value, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}

	return string(value), err
}

func (c fileTokenCache) Set(key, value string) error {
	path, err := c.path(key)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(c.dir, 0o700); err != nil {
		return err
	}

	// Write the token to a private temporary file and rename it, so that
	// another Terraform run never reads half a token.
	tmp, err := os.CreateTemp(c.dir, ".tmp-*")
	if err != nil {
		return err
	}

	defer os.Remove(tmp.Name())

	if _, err := tmp.WriteString(value); err != nil {
		tmp.Close()

		return err
	}

	if err := tmp.Close(); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), path)
}

// Delete ignores a key that has no file.
func (c fileTokenCache) Delete(key string) error {
	path, err := c.path(key)
	if err != nil {
		return err
	}

	err = os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}

	return err
}

// path returns the file of a key. Keys are hashes, but the cache does not rely
// on it: a key that could name a file elsewhere is refused.
func (c fileTokenCache) path(key string) (string, error) {
	if key == "" || key == "." || key == ".." || strings.ContainsAny(key, `/\`) {
		return "", fmt.Errorf("invalid token cache key %q", key)
	}

	return filepath.Join(c.dir, key), nil
}
