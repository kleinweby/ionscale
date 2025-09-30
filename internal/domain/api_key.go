package domain

import (
	"context"
	"errors"
	"fmt"
	"github.com/jsiebens/ionscale/internal/util"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	"strings"
	"time"
)

func CreateApiKey(tailnet *Tailnet, user *User, expiresAt *time.Time) (string, *ApiKey) {
	key := util.RandStringBytes(12)
	pwd := util.RandStringBytes(22)
	value := fmt.Sprintf("%s_%s", key, pwd)

	hash, err := bcrypt.GenerateFromPassword([]byte(pwd), bcrypt.DefaultCost)
	if err != nil {
		panic(err)
	}

	return value, &ApiKey{
		ID:        util.NextID(),
		Key:       key,
		Hash:      string(hash),
		CreatedAt: time.Now().UTC(),
		ExpiresAt: expiresAt,

		TailnetID: tailnet.ID,
		UserID:    user.ID,

		AllowTailscaleApi: false,
		AllowServiceApi:   false,
		Readonly:          false,
	}
}

type ApiKeyRepository interface {
	SaveApiKey(ctx context.Context, key *ApiKey) error
	GetApiKey(ctx context.Context, id uint64) (*ApiKey, error)
	LoadApiKey(ctx context.Context, key string) (*ApiKey, error)
	ListApiKeys(ctx context.Context, tailnetID uint64) ([]ApiKey, error)
	ListApiKeysByTailnetAndUser(ctx context.Context, tailnetID, userID uint64) ([]ApiKey, error)
	DeleteApiKey(ctx context.Context, id uint64) (bool, error)
	DeleteApiKeysByTailnet(ctx context.Context, tailnetID uint64) error
	DeleteApiKeysByUser(ctx context.Context, userID uint64) error
}

type ApiKey struct {
	ID   uint64 `gorm:"primary_key"`
	Key  string
	Hash string

	CreatedAt time.Time
	ExpiresAt *time.Time

	TailnetID uint64
	Tailnet   Tailnet

	UserID uint64
	User   User

	AllowTailscaleApi bool
	AllowServiceApi   bool
	Readonly          bool
}

func (r *repository) SaveApiKey(ctx context.Context, key *ApiKey) error {
	tx := r.withContext(ctx).Save(key)

	if tx.Error != nil {
		return tx.Error
	}

	return nil
}

func (r *repository) GetApiKey(ctx context.Context, apiKeyId uint64) (*ApiKey, error) {
	var t ApiKey
	tx := r.withContext(ctx).
		Preload("User").
		Preload("Tailnet").
		Take(&t, "id = ?", apiKeyId)

	if errors.Is(tx.Error, gorm.ErrRecordNotFound) {
		return nil, nil
	}

	if tx.Error != nil {
		return nil, tx.Error
	}

	return &t, nil
}

func (r *repository) LoadApiKey(ctx context.Context, key string) (*ApiKey, error) {
	split := strings.Split(key, "_")
	if len(split) != 2 {
		return nil, nil
	}

	var m ApiKey
	tx := r.withContext(ctx).Preload("User").Preload("Tailnet").Take(&m, "key = ?", split[0])

	if errors.Is(tx.Error, gorm.ErrRecordNotFound) {
		return nil, nil
	}

	if tx.Error != nil {
		return nil, tx.Error
	}

	if err := bcrypt.CompareHashAndPassword([]byte(m.Hash), []byte(split[1])); err != nil {
		return nil, nil
	}

	if m.ExpiresAt != nil && !m.ExpiresAt.IsZero() && m.ExpiresAt.Before(time.Now()) {
		return nil, nil
	}

	return &m, nil
}

func (r *repository) ListApiKeys(ctx context.Context, tailnetID uint64) ([]ApiKey, error) {
	var apiKeys = []ApiKey{}
	tx := (r.withContext(ctx).
		Preload("User").
		Preload("Tailnet")).
		Where("tailnet_id = ?", tailnetID).
		Find(&apiKeys)
	if tx.Error != nil {
		return nil, tx.Error
	}
	return apiKeys, nil
}

func (r *repository) ListApiKeysByTailnetAndUser(ctx context.Context, tailnetID, userID uint64) ([]ApiKey, error) {
	var apiKeys = []ApiKey{}
	tx := (r.withContext(ctx).
		Preload("User").
		Preload("Tailnet")).
		Where("tailnet_id = ? and user_id = ?", tailnetID, userID).
		Find(&apiKeys)
	if tx.Error != nil {
		return nil, tx.Error
	}
	return apiKeys, nil
}

func (r *repository) DeleteApiKey(ctx context.Context, id uint64) (bool, error) {
	tx := r.withContext(ctx).Delete(&ApiKey{}, id)
	return tx.RowsAffected == 1, tx.Error
}

func (r *repository) DeleteApiKeysByTailnet(ctx context.Context, tailnetID uint64) error {
	tx := r.withContext(ctx).
		Where("tailnet_id = ?", tailnetID).
		Delete(&ApiKey{TailnetID: tailnetID})

	return tx.Error
}

func (r *repository) DeleteApiKeysByUser(ctx context.Context, userID uint64) error {
	tx := r.withContext(ctx).
		Where("user_id = ?", userID).
		Delete(&ApiKey{UserID: userID})

	return tx.Error
}
