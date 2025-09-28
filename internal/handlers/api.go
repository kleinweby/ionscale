package handlers

import (
	"fmt"
	"net/http"

	"github.com/jsiebens/ionscale/internal/auth"
	"github.com/jsiebens/ionscale/internal/config"
	"github.com/jsiebens/ionscale/internal/domain"
	"github.com/labstack/echo/v4"

	tsclient "tailscale.com/client/tailscale/v2"
)

func NewApiHandlers(
	config *config.Config,
	authProvider auth.Provider,
	systemIAMPolicy *domain.IAMPolicy,
	repository domain.Repository) *ApiHandlers {

	return &ApiHandlers{
		config:          config,
		authProvider:    authProvider,
		repository:      repository,
		systemIAMPolicy: systemIAMPolicy,
	}
}

type ApiHandlers struct {
	repository      domain.Repository
	authProvider    auth.Provider
	config          *config.Config
	systemIAMPolicy *domain.IAMPolicy
}

func (h *ApiHandlers) ListTailnetDevices(c echo.Context) error {
	ctx := c.Request().Context()
	name := c.Param("tailnet")

	tailnet, err := h.repository.GetTailnetByName(ctx, name)
	if err != nil {
		fmt.Printf("error %+v\n", err)
		return fmt.Errorf("error!")
	}

	if tailnet == nil {
		fmt.Printf("unknown tailnet %s\n", name)
		return fmt.Errorf("unknown tailnet")
	}

	machines, err := h.repository.ListMachineByTailnet(ctx, tailnet.ID)
	if err != nil {
		fmt.Printf("error %+v\n", err)
		return fmt.Errorf("error!")
	}

	// var input AuthInput
	// if err := c.Bind(&input); err != nil {
	// 	return logError(err)
	// }
	//
	fmt.Println("getting call")

	response := &ListTailnetResponse{}
	for _, m := range machines {
		response.Devices = append(response.Devices, h.machineToApi(&m))
	}

	fmt.Printf("Got %+v\n", response)

	return c.JSON(http.StatusOK, response)
}

type ListTailnetResponse struct {
	Devices []tsclient.Device `json:"devices"`
}

func (h *ApiHandlers) machineToApi(m *domain.Machine) tsclient.Device {
	var name = m.Name
	if m.NameIdx != 0 {
		name = fmt.Sprintf("%s-%d", m.Name, m.NameIdx)
	}

	nodeId := fmt.Sprintf("%d", m.ID)

	return tsclient.Device{
		Addresses:                 []string{m.IPv4.String(), m.IPv6.String()},
		Name:                      name,
		ID:                        nodeId,
		NodeID:                    nodeId,
		Authorized:                m.Authorized,
		User:                      m.User.Name,
		Tags:                      m.Tags,
		KeyExpiryDisabled:         m.KeyExpiryDisabled,
		BlocksIncomingConnections: m.HostInfo.ShieldsUp,
		ClientVersion:             m.HostInfo.IPNVersion,
		Created:                   tsclient.Time{m.CreatedAt},
		Expires:                   tsclient.Time{m.ExpiresAt},
		Hostname:                  m.HostInfo.Hostname,
		IsEphemeral:               m.Ephemeral,
		IsExternal:                m.HostInfo.ShareeNode,
		LastSeen:                  tsclient.Time{*m.LastSeen},
		MachineKey:                m.MachineKey,
		NodeKey:                   m.NodeKey,
		OS:                        m.HostInfo.OS,
		TailnetLockError:          "",
		TailnetLockKey:            "",
		UpdateAvailable:           false,

		// // The below are only included in listings when querying `all` fields.
		AdvertisedRoutes:   m.AdvertisedPrefixes(),
		EnabledRoutes:      m.AllowedPrefixes(),
		ClientConnectivity: &tsclient.ClientConnectivity{},
		// ClientConnectivity *ClientConnectivity `json:"clientConnectivity"`
	}
}
