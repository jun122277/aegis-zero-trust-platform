// Package slsa implements pure-Go in-toto DSSEv1 Pre-Authentication Encoding (PAE)
// cryptographic verification and SLSA v1.0 build provenance policy enforcement.
package slsa

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// InTotoPayloadType is the required DSSE payloadType for in-toto v1 statements.
	InTotoPayloadType = "application/vnd.in-toto+json"
	// MaxEnvelopeBytes bounds DSSE JSON envelope inputs to prevent memory exhaustion (4 MiB).
	MaxEnvelopeBytes = 4 * 1024 * 1024
)

var (
	ErrEnvelopeTooLarge      = errors.New("slsa: DSSE envelope exceeds 4 MiB safety limit")
	ErrMalformedEnvelope     = errors.New("slsa: malformed DSSE JSON envelope or base64 encoding")
	ErrUnexpectedPayloadType = errors.New("slsa: DSSE payloadType must equal application/vnd.in-toto+json")
	ErrEmptyTrustBundle      = errors.New("slsa: trust bundle contains zero valid PKIX PUBLIC KEY blocks")
	ErrUnsupportedKeyType    = errors.New("slsa: only ECDSA (P-256/P-384) and Ed25519 keys are permitted")
	ErrInvalidDSSESignature  = errors.New("slsa: zero DSSE signatures verified against trusted public keys")
)

// DSSESignature represents a single signature entry inside a DSSEv1 envelope.
type DSSESignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// DSSEEnvelope models a Dead Simple Signing Envelope (DSSEv1) JSON wrapper.
type DSSEEnvelope struct {
	PayloadType string          `json:"payloadType"`
	Payload     string          `json:"payload"`
	Signatures  []DSSESignature `json:"signatures"`
}

// TrustBundle holds one or more rotated verification public keys indexed by SPKI SHA-256 keyid.
type TrustBundle struct {
	keys  map[string]crypto.PublicKey
	order []string
}

// EncodePAE constructs the canonical DSSEv1 Pre-Authentication Encoding byte sequence:
// "DSSEv1 <len(payloadType)> <payloadType> <len(payload)> <payload>"
func EncodePAE(payloadType string, payload []byte) []byte {
	header := "DSSEv1 " +
		strconv.Itoa(len(payloadType)) + " " + payloadType + " " +
		strconv.Itoa(len(payload)) + " "
	var buf bytes.Buffer
	buf.Grow(len(header) + len(payload))
	buf.WriteString(header)
	buf.Write(payload)
	return buf.Bytes()
}

// ComputePublicKeyID derives a deterministic 128-bit hex keyid from the SPKI DER SHA-256 digest.
func ComputePublicKeyID(pub crypto.PublicKey) (string, error) {
	if err := validatePublicKeyStrength(pub); err != nil {
		return "", err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:16]), nil
}

// GenerateP256KeyPairPEM creates an ephemeral ECDSA P-256 PKCS#8 private key and PKIX public key PEM pair.
func GenerateP256KeyPairPEM() (privPEM []byte, pubPEM []byte, keyID string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, "", err
	}
	pkcs8Bytes, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, nil, "", err
	}
	spkiBytes, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, nil, "", err
	}
	kid, err := ComputePublicKeyID(&priv.PublicKey)
	if err != nil {
		return nil, nil, "", err
	}
	privOut := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8Bytes})
	pubOut := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spkiBytes})
	return privOut, pubOut, kid, nil
}

// ParseTrustedPublicKeysPEM parses one or more concatenated PKIX PUBLIC KEY PEM blocks.
func ParseTrustedPublicKeysPEM(pemBundle []byte) (*TrustBundle, error) {
	bundle := &TrustBundle{keys: make(map[string]crypto.PublicKey)}
	rest := pemBundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "PUBLIC KEY" {
			return nil, fmt.Errorf("%w: unexpected PEM block %q", ErrEmptyTrustBundle, block.Type)
		}
		pub, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEmptyTrustBundle, err)
		}
		kid, err := ComputePublicKeyID(pub)
		if err != nil {
			return nil, err
		}
		if _, exists := bundle.keys[kid]; !exists {
			bundle.order = append(bundle.order, kid)
		}
		bundle.keys[kid] = pub
	}
	if len(bundle.keys) == 0 {
		return nil, ErrEmptyTrustBundle
	}
	return bundle, nil
}

// ParseSignerPrivateKeyPEM parses a PKCS#8 or SEC1 ECDSA/Ed25519 private key PEM block.
func ParseSignerPrivateKeyPEM(privPEM []byte) (crypto.Signer, string, error) {
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return nil, "", errors.New("slsa: failed to decode PRIVATE KEY PEM block")
	}
	var signer crypto.Signer
	switch block.Type {
	case "PRIVATE KEY":
		parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err != nil {
			return nil, "", err
		}
		s, ok := parsed.(crypto.Signer)
		if !ok {
			return nil, "", ErrUnsupportedKeyType
		}
		signer = s
	case "EC PRIVATE KEY":
		ecKey, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, "", err
		}
		signer = ecKey
	default:
		return nil, "", fmt.Errorf("%w: PEM block %q", ErrUnsupportedKeyType, block.Type)
	}
	kid, err := ComputePublicKeyID(signer.Public())
	if err != nil {
		return nil, "", err
	}
	return signer, kid, nil
}

// SignDSSEEnvelope signs payload under DSSEv1 PAE using signer and returns a ready DSSEEnvelope.
func SignDSSEEnvelope(payloadType string, payload []byte, signer crypto.Signer) (*DSSEEnvelope, error) {
	if signer == nil {
		return nil, ErrUnsupportedKeyType
	}
	kid, err := ComputePublicKeyID(signer.Public())
	if err != nil {
		return nil, err
	}
	pae := EncodePAE(payloadType, payload)
	sigBytes, err := signPAE(signer, pae)
	if err != nil {
		return nil, err
	}
	return &DSSEEnvelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures: []DSSESignature{
			{
				KeyID: kid,
				Sig:   base64.StdEncoding.EncodeToString(sigBytes),
			},
		},
	}, nil
}

// VerifyDSSEEnvelope authenticates rawEnvelope against bundle and returns the verified payload bytes and matched keyid.
func VerifyDSSEEnvelope(rawEnvelope []byte, expectedPayloadType string, bundle *TrustBundle) ([]byte, string, error) {
	if bundle == nil || len(bundle.keys) == 0 {
		return nil, "", ErrEmptyTrustBundle
	}
	if len(rawEnvelope) > MaxEnvelopeBytes {
		return nil, "", ErrEnvelopeTooLarge
	}
	if len(bytes.TrimSpace(rawEnvelope)) == 0 {
		return nil, "", ErrMalformedEnvelope
	}

	var env DSSEEnvelope
	dec := json.NewDecoder(bytes.NewReader(rawEnvelope))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrMalformedEnvelope, err)
	}
	if strings.TrimSpace(env.PayloadType) != expectedPayloadType {
		return nil, "", fmt.Errorf("%w: got %q", ErrUnexpectedPayloadType, env.PayloadType)
	}
	if len(env.Signatures) == 0 {
		return nil, "", ErrInvalidDSSESignature
	}

	payloadBytes, err := decodeBase64Flexible(env.Payload)
	if err != nil {
		return nil, "", fmt.Errorf("%w: invalid payload base64", ErrMalformedEnvelope)
	}
	pae := EncodePAE(env.PayloadType, payloadBytes)

	for _, entry := range env.Signatures {
		sigBytes, sigErr := decodeBase64Flexible(entry.Sig)
		if sigErr != nil || len(sigBytes) == 0 {
			continue
		}
		trimmedKID := strings.TrimSpace(entry.KeyID)
		if trimmedKID != "" {
			if pub, ok := bundle.keys[trimmedKID]; ok && verifyPAE(pub, pae, sigBytes) {
				return payloadBytes, trimmedKID, nil
			}
			continue
		}
		for _, candidateID := range bundle.order {
			if verifyPAE(bundle.keys[candidateID], pae, sigBytes) {
				return payloadBytes, candidateID, nil
			}
		}
	}
	return nil, "", ErrInvalidDSSESignature
}

func validatePublicKeyStrength(pub crypto.PublicKey) error {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() || k.Curve == elliptic.P384() {
			return nil
		}
		return ErrUnsupportedKeyType
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return nil
		}
		return ErrUnsupportedKeyType
	default:
		return ErrUnsupportedKeyType
	}
}

func signPAE(signer crypto.Signer, pae []byte) ([]byte, error) {
	switch k := signer.(type) {
	case *ecdsa.PrivateKey:
		switch k.Curve {
		case elliptic.P256():
			sum := sha256.Sum256(pae)
			return ecdsa.SignASN1(rand.Reader, k, sum[:])
		case elliptic.P384():
			sum := sha512.Sum384(pae)
			return ecdsa.SignASN1(rand.Reader, k, sum[:])
		default:
			return nil, ErrUnsupportedKeyType
		}
	case ed25519.PrivateKey:
		return ed25519.Sign(k, pae), nil
	default:
		return nil, ErrUnsupportedKeyType
	}
}

func verifyPAE(pub crypto.PublicKey, pae []byte, sig []byte) bool {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			sum := sha256.Sum256(pae)
			return ecdsa.VerifyASN1(k, sum[:], sig)
		case elliptic.P384():
			sum := sha512.Sum384(pae)
			return ecdsa.VerifyASN1(k, sum[:], sig)
		default:
			return false
		}
	case ed25519.PublicKey:
		return ed25519.Verify(k, pae, sig)
	default:
		return false
	}
}

func decodeBase64Flexible(s string) ([]byte, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return nil, ErrMalformedEnvelope
	}
	if out, err := base64.StdEncoding.DecodeString(trimmed); err == nil {
		return out, nil
	}
	return base64.RawStdEncoding.DecodeString(trimmed)
}
