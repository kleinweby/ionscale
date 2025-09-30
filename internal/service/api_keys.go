package service

import (
	"context"
	"fmt"
	"github.com/bufbuild/connect-go"
	"github.com/jsiebens/ionscale/internal/domain"
	api "github.com/jsiebens/ionscale/pkg/gen/ionscale/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
	"time"
)

func mapApiKeysToApi(apiKeys []domain.ApiKey) []*api.ApiKey {
	var result []*api.ApiKey

	for _, key := range apiKeys {
		var expiresAt *timestamppb.Timestamp
		if key.ExpiresAt != nil {
			expiresAt = timestamppb.New(*key.ExpiresAt)
		}

		result = append(result, &api.ApiKey{
			Id:        key.ID,
			Key:       key.Key,
			CreatedAt: timestamppb.New(key.CreatedAt),
			ExpiresAt: expiresAt,
			User: &api.Ref{
				Id:   key.User.ID,
				Name: key.User.Name,
			},
			Tailnet: &api.Ref{
				Id:   key.Tailnet.ID,
				Name: key.Tailnet.Name,
			},
			AllowTailscaleApi: key.AllowTailscaleApi,
			AllowServiceApi:   key.AllowServiceApi,
			Readonly:          key.Readonly,
		})
	}

	return result
}

func (s *Service) ListApiKeys(ctx context.Context, req *connect.Request[api.ListApiKeysRequest]) (*connect.Response[api.ListApiKeysResponse], error) {
	principal := CurrentPrincipal(ctx)
	if !principal.IsSystemAdmin() && !principal.IsTailnetAdmin(req.Msg.TailnetId) {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("permission denied"))
	}

	tailnet, err := s.repository.GetTailnet(ctx, req.Msg.TailnetId)
	if err != nil {
		return nil, logError(err)
	}

	if tailnet == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("tailnet not found"))
	}

	response := api.ListApiKeysResponse{}

	if principal.IsSystemAdmin() {
		apiKeys, err := s.repository.ListApiKeys(ctx, req.Msg.TailnetId)
		if err != nil {
			return nil, logError(err)
		}

		response.ApiKeys = mapApiKeysToApi(apiKeys)
		return connect.NewResponse(&response), nil
	}

	if principal.User != nil {
		apiKeys, err := s.repository.ListApiKeysByTailnetAndUser(ctx, req.Msg.TailnetId, principal.User.ID)
		if err != nil {
			return nil, logError(err)
		}

		response.ApiKeys = mapApiKeysToApi(apiKeys)
		return connect.NewResponse(&response), nil
	}

	return connect.NewResponse(&response), nil
}

func (s *Service) CreateApiKey(ctx context.Context, req *connect.Request[api.CreateApiKeyRequest]) (*connect.Response[api.CreateApiKeyResponse], error) {
	principal := CurrentPrincipal(ctx)
	if !principal.IsSystemAdmin() && !principal.IsTailnetAdmin(req.Msg.TailnetId) {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("permission denied"))
	}

	if req.Msg.AllowTailscaleApi == false && req.Msg.AllowServiceApi == false {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("api key does not allow anything"))
	}

	if req.Msg.AllowServiceApi == true && req.Msg.Readonly == true {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("readonly is not allowed for service api keys"))
	}

	tailnet, err := s.repository.GetTailnet(ctx, req.Msg.TailnetId)
	if err != nil {
		return nil, logError(err)
	}

	if tailnet == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("tailnet not found"))
	}

	var expiresAt *time.Time
	var expiresAtPb *timestamppb.Timestamp

	if req.Msg.Expiry != nil {
		duration := req.Msg.Expiry.AsDuration()
		e := time.Now().UTC().Add(duration)
		expiresAt = &e
		expiresAtPb = timestamppb.New(*expiresAt)
	}

	var user = principal.User
	if user == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("currently not supported for admin keys"))

		// u, _, err := s.repository.GetOrCreateServiceUser(ctx, tailnet)
		// if err != nil {
		// 	return nil, logError(err)
		// }
		// user = u
	}

	t, apiKey := domain.CreateApiKey(tailnet, user, expiresAt)
	apiKey.AllowTailscaleApi = req.Msg.AllowTailscaleApi
	apiKey.AllowServiceApi = req.Msg.AllowServiceApi
	apiKey.Readonly = req.Msg.Readonly

	if err := s.repository.SaveApiKey(ctx, apiKey); err != nil {
		return nil, logError(err)
	}

	response := api.CreateApiKeyResponse{
		Token: t,
		ApiKey: &api.ApiKey{
			Id:        apiKey.ID,
			Key:       apiKey.Key,
			CreatedAt: timestamppb.New(apiKey.CreatedAt),
			ExpiresAt: expiresAtPb,
			User: &api.Ref{
				Id:   apiKey.User.ID,
				Name: apiKey.User.Name,
			},
			Tailnet: &api.Ref{
				Id:   apiKey.Tailnet.ID,
				Name: apiKey.Tailnet.Name,
			},
			AllowTailscaleApi: apiKey.AllowTailscaleApi,
			AllowServiceApi:   apiKey.AllowServiceApi,
			Readonly:          apiKey.Readonly,
		}}

	return connect.NewResponse(&response), nil
}

func (s *Service) DeleteApiKey(ctx context.Context, req *connect.Request[api.DeleteApiKeyRequest]) (*connect.Response[api.DeleteApiKeyResponse], error) {
	principal := CurrentPrincipal(ctx)

	key, err := s.repository.GetApiKey(ctx, req.Msg.ApiKeyId)
	if err != nil {
		return nil, logError(err)
	}

	if key == nil {
		return nil, connect.NewError(connect.CodeNotFound, fmt.Errorf("api key not found"))
	}

	if !principal.IsSystemAdmin() && !principal.IsTailnetAdmin(key.UserID) {
		return nil, connect.NewError(connect.CodePermissionDenied, fmt.Errorf("permission denied"))
	}

	if _, err := s.repository.DeleteApiKey(ctx, req.Msg.ApiKeyId); err != nil {
		return nil, logError(err)
	}
	return connect.NewResponse(&api.DeleteApiKeyResponse{}), nil
}
