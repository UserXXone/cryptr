package keys

import "testing"

func TestFileKeysDistinctAndDeterministic(t *testing.T) {
	master, _ := NewMaster()
	var id1, id2 [32]byte
	id1[0], id2[0] = 1, 2

	a1, c1, u1 := FileKeys(master, &id1)
	if a1 == c1 || a1 == u1 || c1 == u1 {
		t.Fatal("subkeys are not pairwise distinct")
	}
	a2, c2, u2 := FileKeys(master, &id1)
	if a1 != a2 || c1 != c2 || u1 != u2 {
		t.Fatal("FileKeys is not deterministic")
	}
	a3, c3, u3 := FileKeys(master, &id2)
	if a1 == a3 || c1 == c3 || u1 == u3 {
		t.Fatal("different fileID produced a same subkey")
	}
}

func TestVolumeKey(t *testing.T) {
	master, _ := NewMaster()
	a := VolumeKey(master, "cryptr/v1/alphabet")
	if a != VolumeKey(master, "cryptr/v1/alphabet") {
		t.Fatal("not deterministic")
	}
	if a == VolumeKey(master, "cryptr/v1/diriv") {
		t.Fatal("different info gave same key")
	}
}
