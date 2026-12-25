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
