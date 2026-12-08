package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"uuid"

	"github.com/MicahParks/jwkset"
	"github.com/antonybholmes/go-sys/log"
	"github.com/golang-jwt/jwt/v5"
)

type (
	LoadedKey struct {
		PublicKey  crypto.PublicKey
		PrivateKey crypto.Signer
		Method     jwt.SigningMethod
		KID        string
		Alg        jwkset.ALG
		ModTime    int64
	}

	KeyBundle struct {
		Store     jwkset.Storage // Holds all public keys for /.well-known/jwks.json
		ActiveKey *LoadedKey     // Most recently modified key pair with a private key
		AllKeys   map[string]*LoadedKey
	}

	KeyFileInfo struct {
		Name   string // Base name of the key file, e.g. "550e8400-e29b-41d4-a716-446655440000.es384.public.pem"
		Path   string // Full path to the key file
		KID    string // e.g. "550e8400-e29b-41d4-a716-446655440000"
		Method string // e.g. "ES384", "ES256", "RS256"
		Kind   string // "public" or "private"
	}
)

const (
	ES384PrivateKeyFileMode = 0o600
	ES384PublicKeyFileMode  = 0o644
)

// GenerateES384KeyPair creates a UUID kid and writes <uuid>.priv.pem and <uuid>.pub.pem to outDir.
func GenerateES384KeyPair(outDir string) (string, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return "", err
	}

	// 1. Generate a unique UUID for the kid
	kid := uuid.NewV7().String()

	// 2. Generate a P-384 (ES384) ECDSA key pair
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return "", err
	}

	// 3. Marshal and write private key (PKCS#8) with strict 0600 permissions
	privDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return "", err
	}

	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privDER,
	})

	privPath := filepath.Join(outDir, kid+".es384.private.pem")
	if err := os.WriteFile(privPath, privPEM, ES384PrivateKeyFileMode); err != nil {
		return "", err
	}

	// 4. Marshal and write public key (PKIX / SPKI)
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return "", err
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})

	pubPath := filepath.Join(outDir, kid+".es384.public.pem")
	if err := os.WriteFile(pubPath, pubPEM, ES384PublicKeyFileMode); err != nil {
		return "", err
	}

	return kid, nil
}

// LoadKeysFromDir loads all <uuid>.pub.pem (and optional <uuid>.priv.pem) files from dir.
func LoadKeysFromDir(ctx context.Context, dir string) (*KeyBundle, error) {
	log.Debug().Msgf("Loading keys from directory: %s", dir)

	pubFiles, err := filepath.Glob(filepath.Join(dir, "*.public.pem"))
	if err != nil {
		return nil, err
	}
	if len(pubFiles) == 0 {
		return nil, fmt.Errorf("no *.pub.pem files found in %s", dir)
	}

	store := jwkset.NewMemoryStorage()
	allKeys := make(map[string]*LoadedKey, len(pubFiles))
	var signingCandidates []*LoadedKey

	for _, pubPath := range pubFiles {
		keyFileInfo := ParseKeyFilename(pubPath)

		kid := keyFileInfo.KID

		log.Debug().Msgf("Loading public key with KID: %s, path: %s", kid, pubPath)

		pubKey, alg, method := ParseECDSAPublicPEM(pubPath)

		// Register public key in jwkset for /.well-known/jwks.json
		jwk, err := jwkset.NewJWKFromKey(pubKey,
			jwkset.JWKOptions{
				Metadata: jwkset.JWKMetadataOptions{
					ALG: alg,
					KID: kid,
					USE: jwkset.UseSig,
				},
			})

		if err != nil {
			return nil, err
		}

		if err := store.KeyWrite(ctx, jwk); err != nil {
			return nil, err
		}

		info, err := os.Stat(pubPath)
		if err != nil {
			return nil, err
		}

		entry := &LoadedKey{
			KID:       kid,
			PublicKey: pubKey,
			Alg:       alg,
			Method:    method,
			ModTime:   info.ModTime().UnixNano(),
		}

		// Check if matching <uuid>.priv.pem exists
		privatePath := filepath.Join(dir, kid+"."+keyFileInfo.Method+".private.pem")

		_, err = os.Stat(privatePath)

		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}

		log.Debug().Msgf("Loading private key with KID: %s, path: %s", kid, privatePath)

		privKey := ParseECDSAPrivatePEM(privatePath)

		entry.PrivateKey = privKey
		signingCandidates = append(signingCandidates, entry)

		allKeys[kid] = entry
	}

	if len(signingCandidates) == 0 {
		return nil, errors.New("no matching *.private.pem found for signing")
	}

	// Pick the newest key pair as the active signing key
	sort.Slice(signingCandidates, func(i, j int) bool {
		return signingCandidates[i].ModTime > signingCandidates[j].ModTime
	})

	return &KeyBundle{
		Store:     store,
		ActiveKey: signingCandidates[0],
		AllKeys:   allKeys,
	}, nil
}

func ParseECDSAPublicPEM(path string) (crypto.PublicKey, jwkset.ALG, jwt.SigningMethod) {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to read public key PEM file")
	}

	return ScanECDSAPublicPEM(b)
}

// ScanECDSAPublicPEM scans a PEM-encoded ECDSA public key from bytes and returns
// the corresponding crypto.PublicKey, JWK algorithm, and JWT signing method.
func ScanECDSAPublicPEM(b []byte) (crypto.PublicKey, jwkset.ALG, jwt.SigningMethod) {
	block, _ := pem.Decode(b)
	if block == nil {
		log.Fatal().Err(errors.New("invalid PEM block")).Msg("Failed to decode PEM block")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to parse PKIX public key")
	}

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return k, jwkset.AlgES256, jwt.SigningMethodES256
		case elliptic.P384():
			return k, jwkset.AlgES384, jwt.SigningMethodES384
		case elliptic.P521():
			return k, jwkset.AlgES512, jwt.SigningMethodES512
		default:
			log.Fatal().Err(errors.New("unsupported elliptic curve")).Msg("Unsupported elliptic curve")
		}

	case *rsa.PublicKey:
		// Enforce at least 2048-bit RSA (3072-bit+ recommended)
		if k.N.BitLen() < 2048 {
			log.Fatal().Err(errors.New("RSA key must be at least 2048 bits")).Msg("RSA key too short")
		}
		// RS256 is standard for RSA JWKS; swap to AlgPS256 / SigningMethodPS256 if you prefer RSA-PSS
		return k, jwkset.AlgRS256, jwt.SigningMethodRS256

	default:
		log.Fatal().Err(errors.New("unsupported public key type")).Msg("Unsupported public key type")
	}

	return nil, jwkset.AlgNone, nil
}

func ParseECDSAPrivatePEM(path string) crypto.Signer {

	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to read private key PEM file")
	}

	return ScanECDSAPrivatePEM(b)
}

func ScanECDSAPrivatePEM(b []byte) crypto.Signer {
	// Try ECDSA first (supports PKCS#8 and SEC 1), then RSA (supports PKCS#8 and PKCS#1)
	if ecPriv, err := jwt.ParseECPrivateKeyFromPEM(b); err == nil {
		return ecPriv
	}

	if rsaPriv, err := jwt.ParseRSAPrivateKeyFromPEM(b); err == nil {
		return rsaPriv
	}

	log.Fatal().Err(errors.New("failed to parse private key as ECDSA or RSA")).Msg("Failed to parse private key")
	return nil
}

// ParseKeyFilename parses "<kid>.<method>.<public|private>.pem"
func ParseKeyFilename(path string) KeyFileInfo {
	base := filepath.Base(path)
	parts := strings.Split(base, ".")

	// Expect exactly 4 parts: [kid, method, "public"|"private", "pem"]
	if len(parts) != 4 || parts[3] != "pem" {
		log.Fatal().Err(errors.New("invalid key filename")).Msgf("Invalid key filename %q: expected <kid>.<method>.<public|private>.pem", base)
	}

	if parts[0] == "" || parts[1] == "" {
		log.Fatal().Err(errors.New("missing kid or method")).Msgf("Missing kid or method in filename %q", base)
	}

	if parts[2] != "public" && parts[2] != "private" {
		log.Fatal().Err(errors.New("invalid key kind")).Msgf("Invalid key kind %q in %q: expected public or private", parts[2], base)
	}

	return KeyFileInfo{
		Name:   base,
		Path:   path,
		KID:    parts[0],
		Method: parts[1],
		Kind:   parts[2],
	}
}
