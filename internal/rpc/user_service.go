package rpc

import (
	"context"

	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/config"
	"github.com/delbertbeta/sso-rs/internal/errx"
	"github.com/delbertbeta/sso-rs/internal/model"
	"github.com/delbertbeta/sso-rs/internal/rpc/pb"
	"github.com/delbertbeta/sso-rs/internal/session"
)

type UserService struct {
	pb.UnimplementedUserServiceServer
	cfg      *config.Config
	db       *gorm.DB
	sessions *session.Store
}

func NewUserService(cfg *config.Config, db *gorm.DB, sessions *session.Store) *UserService {
	return &UserService{
		cfg:      cfg,
		db:       db,
		sessions: sessions,
	}
}

func (u *UserService) GetUserIdByCookie(ctx context.Context, req *pb.GetUserIdByCookieRequest) (*pb.GetUserIdByCookieResponse, error) {
	sess, err := u.sessions.Load(ctx, req.GetCookie())
	if err != nil {
		return nil, errx.ToGRPCStatus(errx.UnexpectedError(err))
	}
	if sess == nil {
		return nil, errx.ToGRPCStatus(errx.ErrLoginRequired)
	}
	var payload struct {
		UserID int32 `json:"user_id"`
	}
	ok, err := sess.Get("user", &payload)
	if err != nil || !ok {
		return nil, errx.ToGRPCStatus(errx.ErrLoginRequired)
	}
	return &pb.GetUserIdByCookieResponse{
		UserId: payload.UserID,
	}, nil
}

func (u *UserService) GetUser(ctx context.Context, req *pb.GetUserRequest) (*pb.GetUserResponse, error) {
	users := make(map[int32]*pb.User, len(req.GetUserId()))
	for _, userID := range req.GetUserId() {
		var rec model.User
		if err := u.db.WithContext(ctx).Preload("Face").Where("id = ?", userID).First(&rec).Error; err != nil {
			continue
		}
		faceURL := ""
		if rec.Face != nil {
			faceURL = u.cfg.CDNBaseURL + rec.Face.Path
		}
		selfInfo := ""
		if rec.SelfInfo != nil {
			selfInfo = *rec.SelfInfo
		}
		users[userID] = &pb.User{
			Id:       rec.ID,
			Username: rec.Username,
			FaceUrl:  faceURL,
			SelfInfo: selfInfo,
			Nickname: rec.Nickname,
		}
	}
	return &pb.GetUserResponse{Users: users}, nil
}
