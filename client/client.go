package client

import (
	"fmt"
	"net/netip"

	sysdb "github.com/antonybholmes/go-sys/db"
	"github.com/gin-gonic/gin"
)

type (
	ClientInfo struct {
		sysdb.UUIDEntity
		Location
		IP        netip.Addr `json:"ip,omitempty"`
		UserAgent string     `json:"user_agent,omitempty"`
	}
)

func NewClientInfo(c *gin.Context) (*ClientInfo, error) {
	ip, err := GetRealClientIP(c)
	if err != nil {
		return nil, fmt.Errorf("invalid IP address: %v", err)
	}

	return &ClientInfo{
		Timezone:  NoTimezone(),
		IP:        ip,
		UserAgent: c.Request.UserAgent(),
	}, nil
}

func (ci *ClientInfo) Copy() *ClientInfo {
	if ci == nil {
		return nil
	}

	copy := *ci
	copy.Timezone = ci.Timezone.Copy()
	return &copy
}
