package migration

import (
	"github.com/go-gormigrate/gormigrate/v2"
	"gorm.io/gorm"
)

func m202509281131_account_display_info() *gormigrate.Migration {
	return &gormigrate.Migration{
		ID: "202509281131",
		Migrate: func(db *gorm.DB) error {
			type Account struct {
				DisplayName   string
				ProfilePicUrl string
			}

			if err := db.AutoMigrate(
				&Account{},
			); err != nil {
				return err
			}

			return backfill_account_display_name(db)
		},
		Rollback: nil,
	}
}

func backfill_account_display_name(db *gorm.DB) error {
	type Account struct {
		ID          uint64
		LoginName   string
		DisplayName string
	}

	var accounts = []Account{}

	tx := db.Find(&accounts)

	if tx.Error != nil {
		return tx.Error
	}

	for _, account := range accounts {
		tx := db.
			Model(&Account{}).
			Where("id = ?", account.ID).
			Update("display_name", account.LoginName)

		if tx.Error != nil {
			return tx.Error
		}
	}

	return nil
}
