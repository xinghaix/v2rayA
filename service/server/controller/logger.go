package controller

import (
	"bufio"
	"io"
	"net/http"
	"os"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/conf"
	"github.com/v2rayA/v2rayA/pkg/util/log"
)

const maxLoggerChunkBytes = 4 * 1024 * 1024

type getLogQuery struct {
	Skip int64 `json:"skip" form:"skip"`
}

func GetLogger(ctx *gin.Context) {
	config := conf.GetEnvironmentConfig()
	query := getLogQuery{}
	if ctx.ShouldBindQuery(&query) != nil {
		common.ResponseError(ctx, badRequest("skip", "skip must be an integer"))
		return
	}
	if config.LogFile == "" {
		// No file to read: serve the in-memory tail. When the caller's
		// offset is older than what is still held, the data starts at the
		// oldest line kept; the viewer only appends, so the gap is invisible.
		data, _ := log.ReadMemory(query.Skip)
		ctx.Data(http.StatusOK, "text/plain; charset=utf-8", data)
		return
	}
	f, err := os.Open(config.LogFile)
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	defer f.Close()
	if query.Skip < 0 {
		query.Skip = 0
	}
	_, err = f.Seek(query.Skip, io.SeekStart)
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	// Bound each read chunk so large --log-file histories cannot OOM a single poll;
	// callers advance skip by the exact byte length returned.
	data, err := io.ReadAll(bufio.NewReader(io.LimitReader(f, maxLoggerChunkBytes)))
	if err != nil {
		common.ResponseError(ctx, logError(err))
		return
	}
	ctx.Data(http.StatusOK, "text/plain; charset=utf-8", data)
}
