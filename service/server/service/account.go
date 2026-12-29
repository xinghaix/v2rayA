package service

import (
	"database/sql"
	"fmt"
	"time"

	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/db/configure"
	"github.com/v2rayA/v2rayA/pkg/server/jwt"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

func Login(username, password string) (token string, err error) {
	if !IsValidAccount(username, password) {
		return "", common.Coded("WRONG_CREDENTIALS", fmt.Errorf("wrong username or password"), nil)
	}
	dur := 30 * 24 * time.Hour
	return jwt.MakeJWT(map[string]string{
		"uname": username,
	}, &dur)
}

func IsValidAccount(username, password string) bool {
	pwd, err := configure.GetPasswordOfAccount(username)
	if err != nil {
		return false
	}
	return common.CheckPassword(password, pwd)
}

func Register(username, password string) (token string, err error) {
	if configure.ExistsAccount(username) {
		return "", common.Coded("USERNAME_TAKEN", fmt.Errorf("username %q is already taken", username), map[string]interface{}{"username": username})
	}
	err = configure.SetAccount(username, common.CryptoPwd(password))
	if err != nil {
		return
	}
	return Login(username, password)
}

func ChangePassword(username, currentPassword, newPassword string) error {
	if username == "" || !configure.ExistsAccount(username) {
		return common.Coded("SESSION_INVALID", fmt.Errorf("the session token is not valid; sign in again"), nil)
	}
	if ok, err := ValidPasswordLength(newPassword); !ok {
		return common.Coded("INVALID_PASSWORD_LENGTH", err, nil)
	}
	if !IsValidAccount(username, currentPassword) {
		return common.Coded("WRONG_PASSWORD", fmt.Errorf("current password is incorrect"), nil)
	}
	if newPassword == currentPassword {
		return common.Coded("SAME_PASSWORD", fmt.Errorf("new password must be different from current password"), nil)
	}
	hash, err := common.HashPassword(newPassword)
	if err != nil {
		return fmt.Errorf("failed to hash password: %w", err)
	}
	if err := jwt.RotateSecret(func(tx *sql.Tx) error {
		return configure.SetAccountTx(tx, username, hash)
	}); err != nil {
		return err
	}
	common.RespCache.Purge()
	CloseAllMessageHandlers()
	log.Info("password changed for account %q", username)
	return nil
}

func ValidPasswordLength(password string) (bool, error) {
	if len(password) >= 6 && len(password) <= 32 {
		return true, nil
	} else {
		return false, fmt.Errorf("length of password should be between 6 and 32")
	}
}
