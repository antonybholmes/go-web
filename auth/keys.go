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
		KID        string
		PublicKey  crypto.PublicKey
		PrivateKey crypto.Signer // Nil if this is a retired public-only key
		Alg        jwkset.ALG
		Method     jwt.SigningMethod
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
		keyFileInfo, err := ParseKeyFilename(pubPath)

		if err != nil {
			return nil, err
		}

		kid := keyFileInfo.KID

		log.Debug().Msgf("Loading public key with KID: %s, path: %s", kid, pubPath)

		pubKey, alg, method, err := ParseECDSAPublicPEM(pubPath)
		if err != nil {
			return nil, fmt.Errorf("failed loading %s: %w", pubPath, err)
		}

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

		privKey, err := ParseECDSAPrivatePEM(privatePath)
		if os.IsNotExist(err) {
			continue
		}

		if err != nil {
			return nil, err
		}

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

func ParseECDSAPublicPEM(path string) (crypto.PublicKey, jwkset.ALG, jwt.SigningMethod, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, "", nil, err
	}

	return ScanECDSAPublicPEM(b)
}

func ScanECDSAPublicPEM(b []byte) (crypto.PublicKey, jwkset.ALG, jwt.SigningMethod, error) {
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, "", nil, errors.New("invalid PEM block")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, "", nil, err
	}

	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		switch k.Curve {
		case elliptic.P256():
			return k, jwkset.AlgES256, jwt.SigningMethodES256, nil
		case elliptic.P384():
			return k, jwkset.AlgES384, jwt.SigningMethodES384, nil
		case elliptic.P521():
			return k, jwkset.AlgES512, jwt.SigningMethodES512, nil
		default:
			return nil, "", nil, errors.New("unsupported elliptic curve")
		}

	case *rsa.PublicKey:
		// Enforce at least 2048-bit RSA (3072-bit+ recommended)
		if k.N.BitLen() < 2048 {
			return nil, "", nil, errors.New("RSA key must be at least 2048 bits")
		}
		// RS256 is standard for RSA JWKS; swap to AlgPS256 / SigningMethodPS256 if you prefer RSA-PSS
		return k, jwkset.AlgRS256, jwt.SigningMethodRS256, nil

	default:
		return nil, "", nil, errors.New("unsupported public key type")
	}

	// b, err := os.ReadFile(path)
	// if err != nil {
	// 	return nil, "", err
	// }

	// jwt.parse

	// ecPub, err := jwt.ParseECPublicKeyFromPEM(b)
	// if err != nil {
	// 	return nil, "", err
	// }

	// switch ecPub.Curve {
	// case elliptic.P256():
	// 	return ecPub, jwkset.AlgES256, nil
	// case elliptic.P384():
	// 	return ecPub, jwkset.AlgES384, nil
	// case elliptic.P521():
	// 	return ecPub, jwkset.AlgES512, nil
	// default:
	// 	return nil, "", errors.New("unsupported elliptic curve")
	// }

	// b, err := os.ReadFile(path)
	// if err != nil {
	// 	return nil, "", err
	// }
	// block, _ := pem.Decode(b)
	// if block == nil {
	// 	return nil, "", errors.New("invalid PEM block")
	// }
	// pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	// if err != nil {
	// 	return nil, "", err
	// }
	// ecPub, ok := pub.(*ecdsa.PublicKey)
	// if !ok {
	// 	return nil, "", errors.New("not an ECDSA public key")
	// }

	// switch ecPub.Curve {
	// case elliptic.P256():
	// 	return ecPub, jwkset.AlgES256, nil
	// case elliptic.P384():
	// 	return ecPub, jwkset.AlgES384, nil
	// case elliptic.P521():
	// 	return ecPub, jwkset.AlgES512, nil
	// default:
	// 	return nil, "", errors.New("unsupported elliptic curve")
	// }
}

func ParseECDSAPrivatePEM(path string) (crypto.Signer, error) {

	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	return ScanECDSAPrivatePEM(b)
}

func ScanECDSAPrivatePEM(b []byte) (crypto.Signer, error) {
	// Try ECDSA first (supports PKCS#8 and SEC 1), then RSA (supports PKCS#8 and PKCS#1)
	if ecPriv, err := jwt.ParseECPrivateKeyFromPEM(b); err == nil {
		return ecPriv, nil
	}

	if rsaPriv, err := jwt.ParseRSAPrivateKeyFromPEM(b); err == nil {
		return rsaPriv, nil
	}

	return nil, errors.New("failed to parse private key as ECDSA or RSA")

	// b, err := os.ReadFile(path)
	// if err != nil {
	// 	return nil, err
	// }
	// block, _ := pem.Decode(b)
	// if block == nil {
	// 	return nil, errors.New("invalid PEM block")
	// }
	// priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	// if err != nil {
	// 	return nil, err
	// }
	// ecPriv, ok := priv.(*ecdsa.PrivateKey)
	// if !ok {
	// 	return nil, errors.New("not an ECDSA private key")
	// }
	// return ecPriv, nil
}

// ParseKeyFilename parses "<kid>.<method>.<public|private>.pem"
func ParseKeyFilename(path string) (KeyFileInfo, error) {
	base := filepath.Base(path)
	parts := strings.Split(base, ".")

	// Expect exactly 4 parts: [kid, method, "public"|"private", "pem"]
	if len(parts) != 4 || parts[3] != "pem" {
		return KeyFileInfo{}, fmt.Errorf("invalid key filename %q: expected <kid>.<method>.<public|private>.pem", base)
	}

	if parts[0] == "" || parts[1] == "" {
		return KeyFileInfo{}, fmt.Errorf("missing kid or method in filename %q", base)
	}

	if parts[2] != "public" && parts[2] != "private" {
		return KeyFileInfo{}, fmt.Errorf("invalid key kind %q in %q: expected public or private", parts[2], base)
	}

	return KeyFileInfo{
		Name:   base,
		Path:   path,
		KID:    parts[0],
		Method: parts[1],
		Kind:   parts[2],
	}, nil
}
