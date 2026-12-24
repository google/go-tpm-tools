package client

import (
	"io"
	"reflect"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-tpm/legacy/tpm2"
	"github.com/google/go-tpm/tpmutil"

	"github.com/google/go-tpm-tools/internal/test"
)

func TestNameMatchesPublicArea(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)
	ek, err := EndorsementKeyRSA(rwc)
	if err != nil {
		t.Fatal(err)
	}
	defer ek.Close()

	matches, err := ek.Name().MatchesPublic(ek.PublicArea())
	if err != nil {
		t.Fatal(err)
	}
	if !matches {
		t.Fatal("Returned name and computed name do not match")
	}
}

func TestCreateSigningKeysInHierarchies(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)
	template := AKTemplateRSA()

	// We are not authorized to create keys in the Platform Hierarchy
	for _, hierarchy := range []tpmutil.Handle{tpm2.HandleOwner, tpm2.HandleEndorsement, tpm2.HandleNull} {
		key, err := NewKey(rwc, hierarchy, template)
		if err != nil {
			t.Errorf("Hierarchy %+v: %s", hierarchy, err)
		} else {
			key.Close()
		}
	}
}

func TestNewCachedRSAKeys(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)
	keys := []struct {
		name   string
		getKey func(io.ReadWriter) (*Key, error)
	}{
		{"SRK", StorageRootKeyRSA},
		{"EK", EndorsementKeyRSA},
	}

	for _, k := range keys {
		t.Run(k.name, func(t *testing.T) {
			// Get the key the first time and persist
			srk, err := k.getKey(rwc)
			if err != nil {
				t.Fatal(err)
			}
			defer srk.Close()

			pub := srk.PublicKey()
			if tpm2.FlushContext(rwc, srk.Handle()) == nil {
				t.Error("Trying to flush persistent keys should fail.")
			}

			// Get the cached key (should be the same)
			srk, err = k.getKey(rwc)
			if err != nil {
				t.Fatal(err)
			}
			defer srk.Close()

			if !reflect.DeepEqual(srk.PublicKey(), pub) {
				t.Errorf("Expected pub key: %v got: %v", pub, srk.PublicKey())
			}

			// We should still get the same key if we evict the handle
			if err := tpm2.EvictControl(rwc, "", tpm2.HandleOwner, srk.Handle(), srk.Handle()); err != nil {
				t.Errorf("Evicting control failed: %v", err)
			}
			srk, err = k.getKey(rwc)
			if err != nil {
				t.Fatal(err)
			}
			defer srk.Close()

			if !reflect.DeepEqual(srk.PublicKey(), pub) {
				t.Errorf("Expected pub key: %v got: %v", pub, srk.PublicKey())
			}
		})
	}
}

func TestCachedRSAKeys(t *testing.T) {
	rwc := test.GetTPM(t)
	defer client.CheckedClose(t, rwc)
	keys := []struct {
		name         string
		cachedHandle tpmutil.Handle
		getKey       func(io.ReadWriter) (*client.Key, error)
		checkKey     func(io.ReadWriter, tpmutil.Handle) (*client.Key, error)
		shouldPass   bool
	}{
		{"SRKExists", client.SRKReservedHandle, client.StorageRootKeyRSA, client.LoadStorageRootKeyRSA, true},
		{"SRKDoesNotExist", client.EKReservedHandle, client.EndorsementKeyRSA, client.LoadStorageRootKeyRSA, false},
	}

	for _, k := range keys {
		t.Run(k.name, func(t *testing.T) {
			// Get the key the first time and persist
			srk, err := k.getKey(rwc)
			if err != nil {
				t.Fatal(err)
			}
			defer srk.Close()

			// Get the cached key (should be the same)
			_, err = k.checkKey(rwc, k.cachedHandle)
			if k.shouldPass {
				if err != nil {
					t.Errorf("Expected checkKey to Pass: %v", err)
				}
			} else {
				if err == nil {
					t.Errorf("Expected checkKey to Fail.")
				}
			}
		})
	}
}

func TestKeyCreation(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	keys := []struct {
		name   string
		getKey func(io.ReadWriter) (*Key, error)
	}{
		{"SRK-ECC", StorageRootKeyECC},
		{"EK-ECC",EndorsementKeyECC},
		{"AK-ECC", AttestationKeyECC},
		{"SRK-RSA", StorageRootKeyRSA},
		{"EK-RSA", EndorsementKeyRSA},
		{"AK-RSA", AttestationKeyRSA},
	}

	for _, k := range keys {
		t.Run(k.name, func(t *testing.T) {
			key, err := k.getKey(rwc)
			if err != nil {
				t.Fatal(err)
			}
			key.Close()
		})
	}
}

func BenchmarkKeyCreation(b *testing.B) {
	rwc := test.GetTPM(b)
	defer CheckedClose(b, rwc)

	benchmarks := []struct {
		name   string
		getKey func(io.ReadWriter) (*Key, error)
	}{
		{"SRK-ECC-Cached", StorageRootKeyECC},
		{"EK-ECC-Cached", EndorsementKeyECC},
		{"AK-ECC-Cached", AttestationKeyECC},

		{"SRK-ECC", func(rw io.ReadWriter) (*Key, error) {
			return NewKey(rw, tpm2.HandleOwner, SRKTemplateECC())
		}},
		{"EK-ECC", func(rw io.ReadWriter) (*Key, error) {
			return NewKey(rw, tpm2.HandleEndorsement, DefaultEKTemplateECC())
		}},
		{"AK-ECC", func(rw io.ReadWriter) (*Key, error) {
			return NewKey(rw, tpm2.HandleOwner, AKTemplateECC())
		}},

		{"SRK-RSA-Cached", StorageRootKeyRSA},
		{"EK-RSA-Cached", EndorsementKeyRSA},
		{"AK-RSA-Cached", AttestationKeyRSA},

		{"SRK-RSA", func(rw io.ReadWriter) (*Key, error) {
			return NewKey(rw, tpm2.HandleEndorsement, SRKTemplateRSA())
		}},
		{"EK-RSA", func(rw io.ReadWriter) (*Key, error) {
			return NewKey(rw, tpm2.HandleOwner, DefaultEKTemplateRSA())
		}},
		{"AK-RSA", func(rw io.ReadWriter) (*Key, error) {
			return NewKey(rw, tpm2.HandleOwner, AKTemplateRSA())
		}},
	}

	for _, bm := range benchmarks {
		b.Run(bm.name, func(b *testing.B) {
			// Don't count time to populate the cache
			b.StopTimer()
			key, err := bm.getKey(rwc)
			if err != nil {
				b.Fatal(err)
			}
			key.Close()
			b.StartTimer()

			for i := 0; i < b.N; i++ {
				key, err := bm.getKey(rwc)
				if err != nil {
					b.Fatal(err)
				}
				key.Close()
			}
		})
	}
}

func TestSetCert(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	key, err := AttestationKeyECC(rwc)
	if err != nil {
		t.Fatalf("Unable to create key: %v", err)
	}

	akCert := test.GetTestCertForKey(t, key.PublicKey())

	if err = key.SetCert(akCert); err != nil {
		t.Errorf("SetCert() returned error: %v", err)
	}
}

func TestSetCertFailsIfCertificateIsNotForKey(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)
	key, err := AttestationKeyECC(rwc)
	if err != nil {
		t.Fatalf("Unable to create key: %v", err)
	}

	akCert := test.GetTestCert(t, test.LeafKey, nil, nil, nil)

	if err = key.SetCert(akCert); err == nil {
		t.Error("SetCert() returned successfully, expected error")
	}
}

func TestLoadCachedKey(t *testing.T) {
	rwc := test.GetTPM(t)
	defer CheckedClose(t, rwc)

	createdKey, err := NewKey(rwc, tpm2.HandleNull, SRKTemplateRSA())
	if err != nil {
		t.Fatalf("NewKey() returned error: %v", err)
	}
	defer createdKey.Close()

	handles := []struct {
		name        string
		handle      tpmutil.Handle
		errExpected bool
	}{
		{"successful retrieval with handle", createdKey.Handle(), false},
		{"error for bad handle", tpmutil.Handle(0x0), true},
	}

	for _, k := range handles {
		t.Run(k.name, func(t *testing.T) {
			loadedKey, err := LoadCachedKey(rwc, createdKey.Handle(), NullSession{})
			if k.errExpected && err == nil {
				t.Fatal("LoadCachedKey() returned successfully, expected error")
			} else if !k.errExpected && err != nil {
				t.Fatalf("LoadCachedKey() returned error: %v", err)
			} else if k.errExpected {
				return
			}
			defer loadedKey.Close()

			if !reflect.DeepEqual(createdKey, loadedKey) {
				t.Errorf("Loaded key does not match created key")
			}
		})
	}
}

func writeTestNV(t *testing.T, rw io.ReadWriter, index uint32, attrs tpm2.NVAttr, data []byte) {
	t.Helper()
	h := tpmutil.Handle(index)
	if err := tpm2.NVDefineSpace(rw, tpm2.HandleOwner, h, "", "", nil, attrs, uint16(len(data))); err != nil {
		t.Fatalf("NVDefineSpace(0x%x) failed: %v", index, err)
	}
	for off := 0; off < len(data); off += 512 {
		end := min(off+512, len(data))
		if err := tpm2.NVWrite(rw, tpm2.HandleOwner, h, "", data[off:end], uint16(off)); err != nil {
			t.Fatalf("NVWrite(0x%x, offset=%d) failed: %v", index, off, err)
		}
	}
}

func TestTrySetCertificateFromNvram(t *testing.T) {
	test.SkipForRealTPM(t)

	testIdx := EKCertNVIndexECC
	validCert := test.GetTestCertForKey(t, test.LeafKey.Public())

	testcases := []struct{
		name string
		setup func(t *testing.T, rwc io.ReadWriter)
		wantCertParseErr bool  // Returned from function.
		wantCertReadErr bool   // Set in key.CertReadErr.
	} {
		{
			name: "valid cert",
			setup: func(t *testing.T, rwc io.ReadWriter) {
				writeTestNV(t, rwc, testIdx, tpm2.AttrOwnerWrite|tpm2.AttrOwnerRead,validCert.Raw)
			},
			wantCertParseErr: false,
			wantCertReadErr: false,
		},
		{
			name: "cert read error",
			setup: func(_ *testing.T, _ io.ReadWriter) { }, // No NV data to read.
			wantCertParseErr: false,
			wantCertReadErr: true,
		},
		{
			name: "cert parse error",
			setup: func(t *testing.T, rwc io.ReadWriter) {
				writeTestNV(t, rwc, testIdx, tpm2.AttrOwnerWrite|tpm2.AttrOwnerRead, []byte("not a cert"))
			},
			wantCertParseErr: true,
			wantCertReadErr: false,
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			// Set up fake TPM.
			rwc := test.GetTPM(t)
			t.Cleanup(func() {
				CheckedClose(t, rwc)
			})
			tc.setup(t, rwc)

			k := &Key{rw: rwc, pubKey: test.LeafKey.Public()}
			err := k.trySetCertificateFromNvram(testIdx)

			// Confirm whether the function returned a parsing error.
			if (err != nil) != tc.wantCertParseErr {
				t.Errorf("trySetCertificateFromNvram() returned error %v, wantCertParseErr=%v", err, tc.wantCertParseErr)
			}

			// Confirm whether a cert read error was set in the key.
			if (k.certReadErr != nil) != tc.wantCertReadErr {
				t.Errorf("trySetCertificateFromNvram() set CertReadErr=%v, wantCertReadErr=%v", k.certReadErr, tc.wantCertReadErr)
			}

			// If there were no errors, confirm that the cert was set in the key.
			if !tc.wantCertParseErr && !tc.wantCertReadErr {
				gotCert := k.Cert()
				if !cmp.Equal(gotCert, validCert) {
					t.Errorf("trySetCertificateFromNvram() set Cert=%v, wantCert=%v", gotCert, validCert)
				}
			}
		})
	}
}
