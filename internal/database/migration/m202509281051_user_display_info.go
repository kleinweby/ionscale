package migration

import (
	"github.com/go-gormigrate/gormigrate/v2"
	"gorm.io/gorm"
)

func m202509281051_user_display_info() *gormigrate.Migration {
	return &gormigrate.Migration{
		ID: "202509281051",
		Migrate: func(db *gorm.DB) error {
			type User struct {
				DisplayName   string
				ProfilePicUrl string
			}

			if err := db.AutoMigrate(
				&User{},
			); err != nil {
				return err
			}

			return backfill_user_display_name(db)
		},
		Rollback: nil,
	}
}

func backfill_user_display_name(db *gorm.DB) error {
	type User struct {
		ID          uint64
		Name        string
		DisplayName string
	}

	var users = []User{}

	tx := db.Find(&users)

	if tx.Error != nil {
		return tx.Error
	}

	for _, user := range users {
		tx := db.
			Model(&User{}).
			Where("id = ?", user.ID).
			Update("display_name", user.Name)

		if tx.Error != nil {
			return tx.Error
		}
	}

	return nil
}
