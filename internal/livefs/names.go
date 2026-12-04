package livefs

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/UserXXone/cryptr/internal/keys"
)

// ErrBadName means an on-disk name failed authentication or is malformed.
var ErrBadName = errors.New("livefs: invalid encrypted name")

// ErrWrongKey means the dir IV file could not be opened with this key.
var ErrWrongKey = errors.New("livefs: wrong key or corrupted directory IV")

const (
	maxNameLen = 175
	sivLen     = 16
	dirIVAAD   = "diriv"
)

// Names encrypts and decrypts file names and manages per-directory IV files.
type Names struct {
	namesMac [32]byte
	namesEnc [32]byte
	dirivKey [32]byte
}

// NewNames derives the name keys from the master key.
func NewNames(master *[32]byte) *Names {
	return &Names{
		namesMac: keys.VolumeKey(master, "cryptr/v1/names-mac"),
		namesEnc: keys.VolumeKey(master, "cryptr/v1/names-enc"),
		dirivKey: keys.VolumeKey(master, "cryptr/v1/diriv"),
	}
}

// DirIVName is the (constant per volume) on-disk name of the dir IV file.
func (n *Names) DirIVName() string {
	m := hmac.New(sha256.New, n.namesMac[:])
	m.Write([]byte("diriv"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:12])
}

func validPlainName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, "/\x00") {
		return syscall.EINVAL
	}
	if len(name) > maxNameLen {
		return syscall.ENAMETOOLONG
	}
	return nil
}

func (n *Names) siv(iv [16]byte, name []byte) []byte {
	m := hmac.New(sha256.New, n.namesMac[:])
	m.Write(iv[:])
	m.Write(name)
	return m.Sum(nil)[:sivLen]
}

func (n *Names) xor(s, in []byte) ([]byte, error) {
	nonce := make([]byte, chacha20.NonceSizeX)
	copy(nonce, s)
	c, err := chacha20.NewUnauthenticatedCipher(n.namesEnc[:], nonce)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(in))
	c.XORKeyStream(out, in)
	return out, nil
}

// Encrypt returns the on-disk name for name inside a directory with dir IV iv.
func (n *Names) Encrypt(iv [16]byte, name string) (string, error) {
	if err := validPlainName(name); err != nil {
		return "", err
	}
	s := n.siv(iv, []byte(name))
	ct, err := n.xor(s, []byte(name))
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(append(s, ct...)), nil
}

// Decrypt reverses Encrypt, authenticating the name.
func (n *Names) Decrypt(iv [16]byte, enc string) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrBadName, err)
	}
	if len(raw) < sivLen+1 {
		return "", fmt.Errorf("%w: too short", ErrBadName)
	}
	s, ct := raw[:sivLen], raw[sivLen:]
	pt, err := n.xor(s, ct)
	if err != nil {
		return "", err
	}
	if !hmac.Equal(s, n.siv(iv, pt)) {
		return "", fmt.Errorf("%w: authentication failed", ErrBadName)
	}
	if validPlainName(string(pt)) != nil {
		return "", fmt.Errorf("%w: forbidden name", ErrBadName)
	}
	return string(pt), nil
}

func (n *Names) aead() (cipher.AEAD, error) {
	return chacha20poly1305.NewX(n.dirivKey[:])
}

// CreateDirIV writes a new random dir IV file into dir; extra is stored
// authenticated alongside the IV (the root uses it for the strength byte).
func (n *Names) CreateDirIV(dir string, extra []byte) error {
	a, err := n.aead()
	if err != nil {
		return err
	}
	pt := make([]byte, 16, 16+len(extra))
	if _, err := io.ReadFull(rand.Reader, pt); err != nil {
		return err
	}
	pt = append(pt, extra...)
	nonce := make([]byte, a.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return err
	}
	data := a.Seal(nonce, nonce, pt, []byte(dirIVAAD))
	f, err := os.OpenFile(filepath.Join(dir, n.DirIVName()), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ReadDirIV reads and authenticates the dir IV file of dir.
func (n *Names) ReadDirIV(dir string) (iv [16]byte, extra []byte, err error) {
	data, err := os.ReadFile(filepath.Join(dir, n.DirIVName()))
	if err != nil {
		return iv, nil, fmt.Errorf("read dir IV: %w", err)
	}
	a, err := n.aead()
	if err != nil {
		return iv, nil, err
	}
	if len(data) < a.NonceSize()+a.Overhead()+16 {
		return iv, nil, ErrWrongKey
	}
	pt, err := a.Open(nil, data[:a.NonceSize()], data[a.NonceSize():], []byte(dirIVAAD))
	if err != nil {
		return iv, nil, ErrWrongKey
	}
	copy(iv[:], pt[:16])
	extra = append([]byte(nil), pt[16:]...)
	return iv, extra, nil
}
