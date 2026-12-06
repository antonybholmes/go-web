package aws

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"path"
	"sort"
	"sync"
	"time"
	"uuid"

	"github.com/MicahParks/jwkset"
	"github.com/antonybholmes/go-sys/log"
	"github.com/antonybholmes/go-web/auth"
	"github.com/antonybholmes/go-web/aws"
	awsweb "github.com/antonybholmes/go-web/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	ssmtypes "github.com/aws/aws-sdk-go-v2/service/ssm/types"
	"github.com/golang-jwt/jwt/v5"
)

type (
	SSMKeyStore struct {
		ssmStore       *aws.SSMStore
		prefix         string
		cachedKeys     []*auth.LoadedKey
		cacheExpiresAt time.Time
		cacheTTL       time.Duration
		mu             sync.RWMutex
	}
)

func NewSSMKeyStore(ssmStore *aws.SSMStore) *SSMKeyStore {

	return &SSMKeyStore{
		ssmStore: ssmStore,
		prefix:   awsweb.FormatPrefix("/keys"),
		cacheTTL: 5 * time.Minute,
	}
}

func NewSSMJWTKeyStore(ssmStore *aws.SSMStore) *SSMKeyStore {

	return NewSSMKeyStore(ssmStore).SetPrefix("/keys/jwt")
}

func (s *SSMKeyStore) Prefix() string {
	return s.prefix
}

func (s *SSMKeyStore) SetPrefix(prefix string) *SSMKeyStore {
	s.prefix = awsweb.FormatPrefix(prefix)
	return s
}

func (s *SSMKeyStore) SetCacheTTL(ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if ttl <= 0 {
		ttl = 5 * time.Minute
	}

	s.cacheTTL = ttl
}

func (s *SSMKeyStore) GenerateES384KeyPair(ctx context.Context) (string, error) {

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

	privPath := kid + ".es384.private.pem"

	if _, err := s.AddPEM(ctx, privPath, privPEM, true); err != nil {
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

	pubPath := kid + ".es384.public.pem"

	log.Debug().Msgf("Adding public key to SSM at path: %s", pubPath)

	if _, err := s.AddPEM(ctx, pubPath, pubPEM, false); err != nil {
		return "", err
	}

	return kid, nil
}

func (s *SSMKeyStore) AddPEM(ctx context.Context, key string, pemBytes []byte, secure bool) (*ssm.PutParameterOutput, error) {
	key = path.Join(s.prefix, key)

	if secure {
		return s.ssmStore.AddSecureParam(ctx, key, string(pemBytes))
	}
	return s.ssmStore.AddParam(ctx, key, string(pemBytes))
}

func (s *SSMKeyStore) GetPublicPEM(ctx context.Context, key string) (crypto.PublicKey, jwkset.ALG, jwt.SigningMethod, error) {
	key = path.Join(s.prefix, key)

	pemBytes, err := s.ssmStore.GetParam(ctx, key)
	if err != nil {
		return nil, "", nil, err
	}

	pemData := []byte(*pemBytes.Parameter.Value)

	return auth.ScanECDSAPublicPEM(pemData)
}

func (s *SSMKeyStore) GetPrivatePEM(ctx context.Context, key string) (crypto.Signer, error) {
	key = path.Join(s.prefix, key)

	log.Debug().Msgf("Fetching private key from SSM at path: %s", key)
	pemBytes, err := s.ssmStore.GetSecureParam(ctx, key)
	if err != nil {
		return nil, err
	}

	pemData := []byte(*pemBytes.Parameter.Value)

	return auth.ScanECDSAPrivatePEM(pemData)
}

func (s *SSMKeyStore) LoadKeyBundle(ctx context.Context) (*auth.KeyBundle, error) {
	keys, err := s.LoadKeys(ctx)

	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no keys loaded")
	}

	store := jwkset.NewMemoryStorage()
	allKeys := make(map[string]*auth.LoadedKey, len(keys))

	for _, key := range keys {
		jwk, err := jwkset.NewJWKFromKey(key.PublicKey, jwkset.JWKOptions{
			Metadata: jwkset.JWKMetadataOptions{
				ALG: key.Alg,
				KID: key.KID,
				USE: jwkset.UseSig,
			},
		})

		if err != nil {
			return nil, err
		}

		if err := store.KeyWrite(ctx, jwk); err != nil {
			return nil, err
		}

		allKeys[key.KID] = key
	}

	return &auth.KeyBundle{
		Store:     store,
		ActiveKey: keys[0],
		AllKeys:   allKeys,
	}, nil
}

func (s *SSMKeyStore) CurrrentKey(ctx context.Context) (*auth.LoadedKey, error) {
	keys, err := s.LoadKeys(ctx)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("no keys loaded")
	}
	return keys[0], nil
}

func (s *SSMKeyStore) LoadKeys(ctx context.Context) ([]*auth.LoadedKey, error) {

	s.mu.RLock()
	if s.cachedKeys != nil && time.Now().Before(s.cacheExpiresAt) {
		keys := s.cachedKeys
		s.mu.RUnlock()
		return keys, nil
	}
	s.mu.RUnlock()

	return s.RefreshKeys(ctx)
}

func (s *SSMKeyStore) RefreshKeys(ctx context.Context) ([]*auth.LoadedKey, error) {

	items, err := s.ssmStore.ListParams(ctx, s.prefix, aws.ParameterTypePublicAndPrivate)
	if err != nil {
		return nil, err
	}

	pubObjMap := map[string]ssmtypes.Parameter{}
	privateObjMap := map[string]ssmtypes.Parameter{}

	pubFiles := []auth.KeyFileInfo{}
	privateFiles := map[string]auth.KeyFileInfo{}

	for _, item := range items {

		keyFileInfo, err := auth.ParseKeyFilename(*item.Name)
		if err != nil {
			return nil, err
		}

		if keyFileInfo.Kind == "public" {
			pubFiles = append(pubFiles, keyFileInfo)
			pubObjMap[keyFileInfo.KID] = item
		} else {
			privateObjMap[keyFileInfo.KID] = item
			privateFiles[keyFileInfo.KID] = keyFileInfo
		}
	}

	if len(pubFiles) == 0 {
		return nil, fmt.Errorf("no public key files found in %s", s.ssmStore.Prefix())
	}

	var keys []*auth.LoadedKey

	for _, publicKF := range pubFiles {

		item := pubObjMap[publicKF.KID]

		privateKF, ok := privateFiles[publicKF.KID]

		if !ok {
			return nil, fmt.Errorf("no matching private key found for KID: %s", publicKF.KID)
		}

		kid := publicKF.KID

		publicBytes := []byte(*item.Value)

		pubKey, alg, method, err := auth.ScanECDSAPublicPEM(publicBytes)
		if err != nil {
			return nil, fmt.Errorf("failed loading %s: %w", publicKF.KID, err)
		}

		log.Debug().Msgf("Loaded public key with KID: %s, alg: %s, method: %s", kid, alg, method)

		entry := auth.LoadedKey{
			KID:       kid,
			PublicKey: pubKey,
			Alg:       alg,
			Method:    method,
			ModTime:   item.LastModifiedDate.UnixNano(),
		}

		log.Debug().Msgf("Loading private key with KID: %s, path: %s", kid, privateKF)

		privateItem := privateObjMap[privateKF.KID]
		privateBytes := []byte(*privateItem.Value)

		privKey, err := auth.ScanECDSAPrivatePEM(privateBytes)

		if err != nil {
			return nil, err
		}

		entry.PrivateKey = privKey
		keys = append(keys, &entry)
	}

	if len(keys) == 0 {
		return nil, errors.New("no matching *.private.pem found for signing")
	}

	// Pick the newest key pair as the active signing key
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].ModTime > keys[j].ModTime
	})

	s.mu.Lock()
	s.cachedKeys = keys
	s.cacheExpiresAt = time.Now().Add(s.cacheTTL)
	s.mu.Unlock()

	return keys, nil
}
