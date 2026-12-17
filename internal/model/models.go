package model

import "time"

type User struct {
	ID           int32     `gorm:"column:id;primaryKey;autoIncrement"`
	Username     string    `gorm:"column:username;not null"`
	Email        *string   `gorm:"column:email"`
	FaceID       *string   `gorm:"column:face_id"`
	Nickname     string    `gorm:"column:nickname;not null"`
	PasswordHash string    `gorm:"column:password_hash;not null"`
	Salt         string    `gorm:"column:salt;not null"`
	SelfInfo     *string   `gorm:"column:self_info"`
	CreatedAt    time.Time `gorm:"column:created_at;not null"`
	UpdatedAt    time.Time `gorm:"column:updated_at;not null"`
	Face         *Image    `gorm:"foreignKey:FaceID;references:ID"`
}

type Image struct {
	ID        string    `gorm:"column:id;primaryKey"`
	Path      string    `gorm:"column:path;not null"`
	Uploaded  *int8     `gorm:"column:uploaded"`
	UserID    int32     `gorm:"column:user_id;not null"`
	CreatedAt time.Time `gorm:"column:created_at;not null"`
	UpdatedAt time.Time `gorm:"column:updated_at;not null"`
}

type Application struct {
	ID           string    `gorm:"column:id;primaryKey"`
	Name         string    `gorm:"column:name;not null"`
	IconID       string    `gorm:"column:icon_id;not null"`
	Description  *string   `gorm:"column:description"`
	HomepageURL  string    `gorm:"column:homepage_url;not null"`
	CreatorID    int32     `gorm:"column:creator_id;not null"`
	CreatedAt    time.Time `gorm:"column:created_at;not null"`
	UpdatedAt    time.Time `gorm:"column:updated_at;not null"`
	RedirectURIs string    `gorm:"column:redirect_uris;not null"`
	GrantTypes   string    `gorm:"column:grant_types;not null"`
	Icon         *Image    `gorm:"foreignKey:IconID;references:ID"`
}

type ApplicationSecret struct {
	ID        int32     `gorm:"column:id;primaryKey;autoIncrement"`
	AppID     string    `gorm:"column:app_id;not null"`
	CreatorID int32     `gorm:"column:creator_id;not null"`
	Secret    string    `gorm:"column:secret;not null"`
	UpdatedAt time.Time `gorm:"column:updated_at;not null"`
	CreatedAt time.Time `gorm:"column:created_at;not null"`
}

type ApplicationAccessGrant struct {
	ID        int32     `gorm:"column:id;primaryKey;autoIncrement"`
	AppID     string    `gorm:"column:app_id;not null"`
	UserID    int32     `gorm:"column:user_id;not null"`
	Scopes    string    `gorm:"column:scopes;not null"`
	UpdatedAt time.Time `gorm:"column:updated_at;not null"`
	CreatedAt time.Time `gorm:"column:created_at;not null"`
}

type AuthorizationCode struct {
	Code          string    `gorm:"column:code;primaryKey"`
	ApplicationID string    `gorm:"column:application_id;not null"`
	UserID        int32     `gorm:"column:user_id;not null"`
	Scopes        string    `gorm:"column:scopes;not null"`
	RedirectURI   string    `gorm:"column:redirect_uri;not null"`
	ExpiresAt     time.Time `gorm:"column:expires_at;not null"`
	CreatedAt     time.Time `gorm:"column:created_at;not null"`
}

type Token struct {
	ID            int32     `gorm:"column:id;primaryKey;autoIncrement"`
	ApplicationID string    `gorm:"column:application_id;not null"`
	UserID        int32     `gorm:"column:user_id;not null"`
	AccessToken   string    `gorm:"column:access_token;uniqueIndex;not null"`
	RefreshToken  string    `gorm:"column:refresh_token;uniqueIndex;not null"`
	Scopes        string    `gorm:"column:scopes;not null"`
	ExpiresAt     time.Time `gorm:"column:expires_at;not null"`
	CreatedAt     time.Time `gorm:"column:created_at;not null"`
}

type SeaQLMigration struct {
	Version   string `gorm:"column:version;primaryKey"`
	AppliedAt int64  `gorm:"column:applied_at;not null"`
}

func (SeaQLMigration) TableName() string {
	return "seaql_migrations"
}
