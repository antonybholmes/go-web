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
		prefix:   "/keys",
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

func (s *SSMKeyStore) GenerateES384KeyPair(ctx context.Context) string {

	// 1. Generate a unique UUID for the kid
	kid := uuid.NewV7().String()

	// 2. Generate a P-384 (ES384) ECDSA key pair
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to generate ECDSA key")
	}

	// 3. Marshal and write private key (PKCS#8) with strict 0600 permissions
	privDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to marshal private key")
	}

	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privDER,
	})

	privPath := kid + ".es384.private.pem"

	s.AddPEM(ctx, privPath, privPEM, true)

	// 4. Marshal and write public key (PKIX / SPKI)
	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		log.Fatal().Err(err).Msg("Failed to marshal public key")
	}

	pubPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	})

	pubPath := kid + ".es384.public.pem"

	log.Debug().Msgf("Adding public key to SSM at path: %s", pubPath)

	s.AddPEM(ctx, pubPath, pubPEM, false)

	return kid
}

func (s *SSMKeyStore) AddPEM(ctx context.Context, key string, pemBytes []byte, secure bool) *ssm.PutParameterOutput {
	key = path.Join(s.prefix, key)

	if secure {
		return s.ssmStore.AddSecureParam(ctx, key, string(pemBytes))
	}
	return s.ssmStore.AddParam(ctx, key, string(pemBytes))
}

func (s *SSMKeyStore) GetPublicPEM(ctx context.Context, key string) (crypto.PublicKey, jwkset.ALG, jwt.SigningMethod) {
	key = path.Join(s.prefix, key)

	pemBytes := s.ssmStore.GetParam(ctx, key)

	pemData := []byte(*pemBytes.Parameter.Value)

	return auth.ScanECDSAPublicPEM(pemData)
}

func (s *SSMKeyStore) GetPrivatePEM(ctx context.Context, key string) crypto.Signer {
	key = path.Join(s.prefix, key)

	log.Debug().Msgf("Fetching private key from SSM at path: %s", key)
	pemBytes := s.ssmStore.GetSecureParam(ctx, key)

	pemData := []byte(*pemBytes.Parameter.Value)

	return auth.ScanECDSAPrivatePEM(pemData)
}

func (s *SSMKeyStore) LoadKeyBundle(ctx context.Context) *auth.KeyBundle {
	keys := s.LoadKeys(ctx)

	if len(keys) == 0 {
		log.Fatal().Err(errors.New("no keys loaded")).Msg("No keys loaded in SSM")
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
			log.Fatal().Err(err).Msg("Failed to create JWK from public key")
		}

		if err := store.KeyWrite(ctx, jwk); err != nil {
			log.Fatal().Err(err).Msg("Failed to write JWK to store")
		}

		allKeys[key.KID] = key
	}

	return &auth.KeyBundle{
		Store:     store,
		ActiveKey: keys[0],
		AllKeys:   allKeys,
	}
}

func (s *SSMKeyStore) CurrrentKey(ctx context.Context) *auth.LoadedKey {
	keys := s.LoadKeys(ctx)
	if len(keys) == 0 {
		log.Fatal().Err(errors.New("no keys loaded")).Msg("No keys loaded in SSM")
	}
	return keys[0]
}

func (s *SSMKeyStore) LoadKeys(ctx context.Context) []*auth.LoadedKey {

	s.mu.RLock()
	if s.cachedKeys != nil && time.Now().Before(s.cacheExpiresAt) {
		keys := s.cachedKeys
		s.mu.RUnlock()
		return keys
	}
	s.mu.RUnlock()

	return s.RefreshKeys(ctx)
}

func (s *SSMKeyStore) RefreshKeys(ctx context.Context) []*auth.LoadedKey {

	items := s.ssmStore.ListParams(ctx, s.prefix, aws.ParameterTypePublicAndPrivate)

	pubObjMap := map[string]ssmtypes.Parameter{}
	privateObjMap := map[string]ssmtypes.Parameter{}

	pubFiles := []auth.KeyFileInfo{}
	privateFiles := map[string]auth.KeyFileInfo{}

	for _, item := range items {

		keyFileInfo := auth.ParseKeyFilename(*item.Name)

		if keyFileInfo.Kind == "public" {
			pubFiles = append(pubFiles, keyFileInfo)
			pubObjMap[keyFileInfo.KID] = item
		} else {
			privateObjMap[keyFileInfo.KID] = item
			privateFiles[keyFileInfo.KID] = keyFileInfo
		}
	}

	if len(pubFiles) == 0 {
		log.Fatal().Err(errors.New("no public key files found")).Msgf("no public key files found in %s", s.ssmStore.Prefix())
	}

	var keys []*auth.LoadedKey

	for _, publicKF := range pubFiles {

		item := pubObjMap[publicKF.KID]

		privateKF, ok := privateFiles[publicKF.KID]

		if !ok {
			log.Fatal().Err(errors.New("no matching private key found")).Msgf("no matching private key found for KID: %s", publicKF.KID)
		}

		kid := publicKF.KID

		publicBytes := []byte(*item.Value)

		pubKey, alg, method := auth.ScanECDSAPublicPEM(publicBytes)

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

		privKey := auth.ScanECDSAPrivatePEM(privateBytes)

		entry.PrivateKey = privKey
		keys = append(keys, &entry)
	}

	if len(keys) == 0 {
		log.Fatal().Err(errors.New("no matching *.private.pem found for signing")).Msg("No keys found")
	}

	// Pick the newest key pair as the active signing key
	sort.Slice(keys, func(i, j int) bool {
		return keys[i].ModTime > keys[j].ModTime
	})

	s.mu.Lock()
	s.cachedKeys = keys
	s.cacheExpiresAt = time.Now().Add(s.cacheTTL)
	s.mu.Unlock()

	return keys
}
