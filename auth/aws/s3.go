package aws

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"uuid"

	"github.com/MicahParks/jwkset"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-web/auth"
	"github.com/antonybholmes/go-web/aws"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type (
	S3KeyStore struct {
		s3Store *aws.S3Store
		prefix  string
	}
)

func NewS3KeyStore(s3Store *aws.S3Store, prefix string) *S3KeyStore {
	return &S3KeyStore{
		s3Store: s3Store,
		prefix:  prefix,
	}
}

func (s *S3KeyStore) LoadKeysFromDir(ctx context.Context) (*auth.KeyBundle, error) {
	items, err := s.s3Store.List(ctx, s.prefix+"/")
	if err != nil {
		return nil, err
	}

	pubFiles := []auth.KeyFileInfo{}
	privateFiles := map[string]auth.KeyFileInfo{}
	objMap := make(map[string]s3types.Object)

	for _, item := range items {

		keyFileInfo, err := auth.ParseKeyFilename(*item.Key)
		if err != nil {
			return nil, err
		}

		objMap[keyFileInfo.KID] = item

		if keyFileInfo.Kind == "public" {
			pubFiles = append(pubFiles, keyFileInfo)
		} else {
			privateFiles[keyFileInfo.KID] = keyFileInfo
		}
	}

	if len(pubFiles) == 0 {
		return nil, fmt.Errorf("no public key files found in %s", s.prefix)
	}

	store := jwkset.NewMemoryStorage()
	allKeys := make(map[string]*auth.LoadedKey, len(pubFiles))
	var signingCandidates []*auth.LoadedKey

	for _, publicKF := range pubFiles {

		pubPath := publicKF.Path

		privateKF, ok := privateFiles[publicKF.KID]

		if !ok {
			return nil, fmt.Errorf("no matching private key found for KID: %s", publicKF.KID)
		}

		kid := publicKF.KID

		pubObj := objMap[publicKF.KID]

		publicReader, err := s.s3Store.ObjectReader(ctx, pubPath)
		if err != nil {
			return nil, err
		}
		defer publicReader.Close()

		publicBytes, err := io.ReadAll(publicReader)
		if err != nil {
			return nil, err
		}

		privateReader, err := s.s3Store.ObjectReader(ctx, privateKF.Path)
		if err != nil {
			return nil, err
		}
		defer privateReader.Close()

		privateBytes, err := io.ReadAll(privateReader)
		if err != nil {
			return nil, err
		}

		log.Debug().Msgf("Loading public key with KID: %s, path: %s", kid, pubPath)

		pubKey, alg, method, err := auth.ScanECDSAPublicPEM(publicBytes)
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

		entry := auth.LoadedKey{
			KID:       kid,
			PublicKey: pubKey,
			Alg:       alg,
			Method:    method,
			ModTime:   pubObj.LastModified.UnixNano(),
		}

		log.Debug().Msgf("Loading private key with KID: %s, path: %s", kid, privateKF)

		privKey, err := auth.ScanECDSAPrivatePEM(privateBytes)
		if os.IsNotExist(err) {
			continue
		}

		if err != nil {
			return nil, err
		}

		entry.PrivateKey = privKey
		signingCandidates = append(signingCandidates, &entry)

		allKeys[kid] = &entry
	}

	if len(signingCandidates) == 0 {
		return nil, errors.New("no matching *.private.pem found for signing")
	}

	// Pick the newest key pair as the active signing key
	sort.Slice(signingCandidates, func(i, j int) bool {
		return signingCandidates[i].ModTime > signingCandidates[j].ModTime
	})

	return &auth.KeyBundle{
		Store:     store,
		ActiveKey: signingCandidates[0],
		AllKeys:   allKeys,
	}, nil
}

func (s *S3KeyStore) GenerateES384KeyPair(ctx context.Context) (string, error) {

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

	privPath := path.Join(s.prefix, kid+".es384.private.pem")

	if err := s.s3Store.Upload(ctx, privPath, bytes.NewReader(privPEM)); err != nil {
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

	pubPath := path.Join(s.prefix, kid+".es384.public.pem")

	if err := s.s3Store.Upload(ctx, pubPath, bytes.NewReader(pubPEM)); err != nil {
		return "", err
	}

	return kid, nil
}
