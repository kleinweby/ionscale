package handlers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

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
		response.Devices = append(response.Devices, h.machineToApi(ctx, &m))
	}

	return c.JSON(http.StatusOK, response)
}

type ListTailnetResponse struct {
	Devices []tsclient.Device `json:"devices"`
}

func (h *ApiHandlers) machineToApi(ctx context.Context, m *domain.Machine) tsclient.Device {
	var name = m.Name
	if m.NameIdx != 0 {
		name = fmt.Sprintf("%s-%d", m.Name, m.NameIdx)
	}

	nodeId := fmt.Sprintf("%d", m.ID)

	clientConnectivity := &tsclient.ClientConnectivity{
		Endpoints:   []string{},
		DERP:        "",
		DERPLatency: make(map[string]tsclient.DERPRegion),
	}

	for _, addr := range m.Endpoints {
		clientConnectivity.Endpoints = append(clientConnectivity.Endpoints, addr.String())
	}

	netInfo := m.HostInfo.NetInfo
	if netInfo != nil {
		clientConnectivity.MappingVariesByDestIP = netInfo.MappingVariesByDestIP.EqualBool(true)

		clientConnectivity.ClientSupports = tsclient.ClientSupports{
			HairPinning: netInfo.HairPinning.EqualBool(true),
			IPV6:        netInfo.WorkingIPv6.EqualBool(true),
			PCP:         netInfo.PCP.EqualBool(true),
			PMP:         netInfo.PMP.EqualBool(true),
			UDP:         netInfo.WorkingUDP.EqualBool(true),
			UPNP:        netInfo.UPnP.EqualBool(true),
		}

		derpMap, err := m.Tailnet.GetDERPMap(ctx, domain.GetDefaultDERPMap())
		if err == nil {
			if region, found := derpMap.DERPMap.Regions[netInfo.PreferredDERP]; found {
				clientConnectivity.DERP = region.RegionName
			}

			for combinedId, latency := range netInfo.DERPLatency {
				if id, err := strconv.Atoi(strings.SplitN(combinedId, "-", 1)[0]); err != nil {
					if region, found := derpMap.DERPMap.Regions[id]; found {
						clientConnectivity.DERPLatency[region.RegionName] = tsclient.DERPRegion{
							Preferred:           id == netInfo.PreferredDERP,
							LatencyMilliseconds: latency * 1000,
						}
					}
				}
			}
		}
	}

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
		ClientConnectivity: clientConnectivity,
	}
}
