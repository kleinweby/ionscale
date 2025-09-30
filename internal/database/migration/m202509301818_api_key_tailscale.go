package migration

import (
	"github.com/go-gormigrate/gormigrate/v2"
	"gorm.io/gorm"
)

func m202509301818_api_key_tailscale() *gormigrate.Migration {
	return &gormigrate.Migration{
		ID: "202509301818",
		Migrate: func(db *gorm.DB) error {
			type ApiKey struct {
				AllowTailscaleApi bool `gorm:"default:false"`
				AllowServiceApi   bool `gorm:"default:true"`
				Readonly          bool `gorm:"default:false"`
			}

			return db.AutoMigrate(
				&ApiKey{},
			)
		},
		Rollback: nil,
	}
}
