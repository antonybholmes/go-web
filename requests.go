package web

import "github.com/gin-gonic/gin"

type (
	ReqIdsParams struct {
		Ids []string `json:"ids"`
	}
)

func ParseIdParamsFromPost(c *gin.Context) (*ReqIdsParams, error) {

	var params ReqIdsParams

	if err := c.Bind(&params); err != nil {
		return nil, err
	}

	return &params, nil
}
