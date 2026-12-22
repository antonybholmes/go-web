package csrf

import (
	"github.com/antonybholmes/go-web"
	"github.com/gin-gonic/gin"
	"github.com/gorilla/csrf"
)

type (
	CsrfTokenResp struct {
		CsrfToken string `json:"csrf"`
	}
)

const (
	HeaderXCsrfToken = "X-CSRF-Token"
)

func CSRFTokenResp(c *gin.Context) string {
	token := csrf.Token(c.Request)

	c.Header(HeaderXCsrfToken, token)

	web.MakeDataResp(c, "", &CsrfTokenResp{
		CsrfToken: token,
	})

	return token
}
