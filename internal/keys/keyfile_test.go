package keys

import (
	"bytes"
	"errors"
	"testing"
)

var fastParams = Params{MemoryKiB: 1024, Time: 1, Threads: 1}

func TestWrapUnwrapRoundTrip(t *testing.T) {
	master, err := NewMaster()
	if err != nil {
		t.Fatal(err)
	}
	kf, err := WrapMaster(master, []byte("hunter2"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	if len(kf) != 113 {
		t.Fatalf("keyfile length = %d, want 113", len(kf))
	}
	got, err := UnwrapMaster(kf, []byte("hunter2"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got[:], master[:]) {
		t.Fatal("unwrapped master differs")
	}
}

func TestWrongPassword(t *testing.T) {
	master, _ := NewMaster()
	kf, err := WrapMaster(master, []byte("right"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	_, err = UnwrapMaster(kf, []byte("wrong"))
	if !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("err = %v, want ErrWrongPassword", err)
	}
}

func TestTamperedKeyfile(t *testing.T) {
	master, _ := NewMaster()
	kf, err := WrapMaster(master, []byte("pw"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	for i := range kf {
		bad := bytes.Clone(kf)
		bad[i] ^= 0x01
		if _, err := UnwrapMaster(bad, []byte("pw")); err == nil {
			t.Fatalf("flipping byte %d was not detected", i)
		}
	}
}

func TestTruncatedKeyfile(t *testing.T) {
	master, _ := NewMaster()
	kf, err := WrapMaster(master, []byte("pw"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{0, 1, 32, 112} {
		_, err := UnwrapMaster(kf[:n], []byte("pw"))
		if err == nil {
			t.Fatalf("length %d accepted", n)
		}
		if errors.Is(err, ErrWrongPassword) {
			t.Fatalf("length %d: want distinct length error, got %v", n, err)
		}
	}
	if _, err := UnwrapMaster(append(bytes.Clone(kf), 0), []byte("pw")); err == nil {
		t.Fatal("extended keyfile accepted")
	}
}

func TestKeyfileNoFixedBytes(t *testing.T) {
	master, _ := NewMaster()
	a, err := WrapMaster(master, []byte("pw"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	b, err := WrapMaster(master, []byte("pw"), fastParams)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a[32:41], b[32:41]) {
		t.Fatal("params field is identical across keyfiles")
	}
}
