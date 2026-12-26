package attest

import (
	"path/filepath"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

func TestEd25519AttestationRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "unhack.key")
	pubPath := filepath.Join(dir, "unhack.pub")
	pub, priv, err := GenerateKeypair(privPath, pubPath)
	if err != nil {
		t.Fatal(err)
	}

	rep := evidence.VerificationReport{
		BaselineReceipt: "aaaabbbbccccdddd",
		CurrentReceipt:  "1111222233334444",
		Verdict:         "VERIFIED_FIXED",
	}
	att, err := SignVerification(priv, ".", "abc1234", rep)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttestation(pub, att); err != nil {
		t.Fatalf("expected valid signature, got %v", err)
	}

	// Tamper with verdict -> must fail verification.
	att.Payload.Verdict = "STILL_OPEN"
	if err := VerifyAttestation(pub, att); err == nil {
		t.Fatalf("expected tampered attestation to fail verification")
	}
}
