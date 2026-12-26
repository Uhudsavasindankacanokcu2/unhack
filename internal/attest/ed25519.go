package attest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unhack/internal/evidence"
)

const AttestationSchema = "unhack-attestation/v1"

// Payload is the canonical signed portion of a proof-of-fix attestation.
type Payload struct {
	Schema          string    `json:"schema"`
	Target          string    `json:"target"`
	GitCommit       string    `json:"git_commit,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
	Verdict         string    `json:"verdict"`
	BaselineReceipt string    `json:"baseline_receipt"`
	CurrentReceipt  string    `json:"current_receipt"`
	FixedCount      int       `json:"fixed_count"`
	OpenCount       int       `json:"open_count"`
	RegressionCount int       `json:"regression_count"`
}

// Attestation wraps a Payload with its Ed25519 public key and detached signature.
type Attestation struct {
	Payload   Payload `json:"payload"`
	PublicKey string  `json:"public_key"`
	Signature string  `json:"signature"`
}

// GenerateKeypair creates an Ed25519 keypair encoded in base64 at privPath (0600) and pubPath (0644).
func GenerateKeypair(privPath, pubPath string) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(privPath), 0o700); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(privPath, []byte(base64.StdEncoding.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(pubPath), 0o755); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o644); err != nil {
		return nil, nil, err
	}
	return pub, priv, nil
}

// LoadKey reads a base64-encoded Ed25519 key from disk.
func LoadKey(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return base64.StdEncoding.DecodeString(trimSpace(string(raw)))
}

// SignVerification creates an Ed25519-signed Attestation for a VerificationReport.
func SignVerification(privKey ed25519.PrivateKey, target, gitCommit string, rep evidence.VerificationReport) (Attestation, error) {
	if len(privKey) != ed25519.PrivateKeySize {
		return Attestation{}, errors.New("invalid Ed25519 private key length")
	}
	payload := Payload{
		Schema:          AttestationSchema,
		Target:          target,
		GitCommit:       gitCommit,
		Timestamp:       time.Now().UTC(),
		Verdict:         rep.Verdict,
		BaselineReceipt: rep.BaselineReceipt,
		CurrentReceipt:  rep.CurrentReceipt,
		FixedCount:      len(rep.Fixed),
		OpenCount:       len(rep.StillOpen),
		RegressionCount: len(rep.Regressions),
	}
	canon, err := json.Marshal(payload)
	if err != nil {
		return Attestation{}, err
	}
	sig := ed25519.Sign(privKey, canon)
	pub := privKey.Public().(ed25519.PublicKey)
	return Attestation{
		Payload:   payload,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyAttestation checks the Ed25519 signature over att.Payload using pubKey.
func VerifyAttestation(pubKey ed25519.PublicKey, att Attestation) error {
	if len(pubKey) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key length")
	}
	if att.Payload.Schema != AttestationSchema {
		return errors.New("unexpected attestation schema")
	}
	sig, err := base64.StdEncoding.DecodeString(att.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature encoding")
	}
	canon, err := json.Marshal(att.Payload)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pubKey, canon, sig) {
		return errors.New("Ed25519 signature verification failed")
	}
	return nil
}

// Save writes att to path as indented JSON.
func Save(path string, att Attestation) error {
	b, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Load reads an Attestation from path.
func Load(path string) (Attestation, error) {
	var att Attestation
	b, err := os.ReadFile(path)
	if err != nil {
		return att, err
	}
	err = json.Unmarshal(b, &att)
	return att, err
}

func trimSpace(s string) string {
	start, end := 0, len(s)
	for start < end && (s[start] == ' ' || s[start] == '\n' || s[start] == '\r' || s[start] == '\t') {
		start++
	}
	for end > start && (s[end-1] == ' ' || s[end-1] == '\n' || s[end-1] == '\r' || s[end-1] == '\t') {
		end--
	}
	return s[start:end]
}
