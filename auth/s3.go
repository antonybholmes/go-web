package auth

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"

	"github.com/MicahParks/jwkset"
	"github.com/antonybholmes/go-sys/log"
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

func (s *S3KeyStore) LoadKeysFromDir(ctx context.Context) (*KeyBundle, error) {
	items, err := s.s3Store.ListKeys(ctx, s.prefix+"/")
	if err != nil {
		return nil, err
	}

	pubFiles := []KeyFileInfo{}
	privateFiles := map[string]KeyFileInfo{}
	objMap := make(map[string]s3types.Object)

	for _, item := range items {

		keyFileInfo, err := ParseKeyFilename(*item.Key)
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
	allKeys := make(map[string]*LoadedKey, len(pubFiles))
	var signingCandidates []*LoadedKey

	for _, publicKF := range pubFiles {

		pubPath := publicKF.Path

		privateKF, ok := privateFiles[publicKF.KID]

		if !ok {
			return nil, fmt.Errorf("no matching private key found for KID: %s", publicKF.KID)
		}

		kid := publicKF.KID

		pubObj := objMap[publicKF.KID]

		publicReader, err := s.s3Store.Download(ctx, pubPath)
		if err != nil {
			return nil, err
		}
		defer publicReader.Close()

		publicBytes, err := io.ReadAll(publicReader)
		if err != nil {
			return nil, err
		}

		privateReader, err := s.s3Store.Download(ctx, privateKF.Path)
		if err != nil {
			return nil, err
		}
		defer privateReader.Close()

		privateBytes, err := io.ReadAll(privateReader)
		if err != nil {
			return nil, err
		}

		log.Debug().Msgf("Loading public key with KID: %s, path: %s", kid, pubPath)

		pubKey, alg, method, err := ScanECDSAPublicPEM(publicBytes)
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

		entry := &LoadedKey{
			KID:       kid,
			PublicKey: pubKey,
			Alg:       alg,
			Method:    method,
			ModTime:   pubObj.LastModified.UnixNano(),
		}

		log.Debug().Msgf("Loading private key with KID: %s, path: %s", kid, privateKF)

		privKey, err := ScanECDSAPrivatePEM(privateBytes)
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
