package jwks

import (
	"context"
	"net/http"

	"github.com/MicahParks/jwkset"
	"github.com/gin-gonic/gin"
)

func RegisterJWKSRoute(r *gin.Engine, store jwkset.Storage) error {
	payload, err := store.JSONPublic(context.Background())
	if err != nil {
		return err
	}

	r.GET("/.well-known/jwks.json", func(c *gin.Context) {
		c.Header("Cache-Control", "public, max-age=3600, must-revalidate")
		c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
	})

	return nil
}

// func RegisterJWKSRoute(r *gin.Engine, keys []SigningKey) error {
// 	ctx := context.Background()
// 	store := jwkset.NewMemoryStorage()

// 	// 1. Write every active public key into the store
// 	for _, k := range keys {
// 		jwk, err := jwkset.NewJWKFromKey(k.PublicKey, jwkset.JWKOptions{
// 			Metadata: jwkset.JWKMetadataOptions{
// 				ALG: k.Alg,
// 				KID: k.KID,
// 				USE: jwkset.UseSig,
// 			},
// 		})
// 		if err != nil {
// 			return err
// 		}
// 		if err := store.KeyWrite(ctx, jwk); err != nil {
// 			return err
// 		}
// 	}

// 	// 2. Serialize all public keys into a single JSON array once
// 	payload, err := store.JSONPublic(ctx)
// 	if err != nil {
// 		return err
// 	}

// 	// 3. Serve from memory in Gin
// 	r.GET("/.well-known/jwks.json", func(c *gin.Context) {
// 		c.Header("Cache-Control", "public, max-age=3600, must-revalidate")
// 		c.Data(http.StatusOK, "application/json; charset=utf-8", payload)
// 	})

// 	return nil
// }
