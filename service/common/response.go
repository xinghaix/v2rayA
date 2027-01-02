package common

import (
	"errors"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	lru "github.com/hashicorp/golang-lru/v2"
)

type Code string

type Resp struct {
	Status    int
	Body      gin.H
	ExpiresAt time.Time
}

type codedResponse struct {
	err   error
	coded *CodedError
}

func codedErrorBody(err error, coded *CodedError) gin.H {
	body := gin.H{
		"code":      FAIL,
		"message":   err.Error(),
		"data":      nil,
		"errorCode": coded.Code,
	}
	if coded.Params != nil {
		body["params"] = coded.Params
	}
	return body
}

var RespCache, _ = lru.New[string, Resp](10)

const (
	SUCCESS         = "SUCCESS"
	FAIL            = "FAIL"
	UNAUTHORIZED    = "UNAUTHORIZED"
	RequestIdHeader = "X-V2raya-Request-Id"
	NoRespCacheKey  = "_v2raya_no_resp_cache"
	respCacheTTL    = 60 * time.Second
)

// GetRespCache retrieves a cached response by request ID, evicting it if expired.
func GetRespCache(reqId string) (Resp, bool) {
	resp, ok := RespCache.Get(reqId)
	if !ok {
		return Resp{}, false
	}
	if !resp.ExpiresAt.IsZero() && time.Now().After(resp.ExpiresAt) {
		RespCache.Remove(reqId)
		return Resp{}, false
	}
	return resp, true
}

func addRespCache(reqId string, status int, body gin.H) {
	now := time.Now()
	// Lazily evict expired entries across the 10-slot LRU so idle responses
	// do not pin serialized payloads indefinitely.
	for _, k := range RespCache.Keys() {
		if existing, ok := RespCache.Peek(k); ok && !existing.ExpiresAt.IsZero() && now.After(existing.ExpiresAt) {
			RespCache.Remove(k)
		}
	}
	RespCache.Add(reqId, Resp{
		Status:    status,
		Body:      body,
		ExpiresAt: now.Add(respCacheTTL),
	})
}

func writeResponse(ctx *gin.Context, code Code, data interface{}) (status int, body gin.H) {
	status = http.StatusOK
	if code == UNAUTHORIZED {
		code = FAIL
		status = http.StatusUnauthorized
	}
	if code == FAIL {
		switch data := data.(type) {
		case string:
			body = gin.H{
				"code":    code,
				"message": data,
				"data":    nil,
			}
		case *CodedError:
			body = codedErrorBody(data, data)
		case codedResponse:
			body = codedErrorBody(data.err, data.coded)
		default:
			body = gin.H{
				"code":    code,
				"message": nil,
				"data":    data,
			}
		}
		ctx.JSON(status, body)
		return status, body
	}
	body = gin.H{
		"code":    code,
		"message": nil,
		"data":    data,
	}
	ctx.JSON(status, body)
	return status, body
}

// 当code为FAIL时，data为string类型返回给前端的消息
func Response(ctx *gin.Context, code Code, data interface{}) (status int, body gin.H) {
	if !ctx.GetBool(NoRespCacheKey) {
		if reqId := ctx.GetHeader(RequestIdHeader); reqId != "" {
			if resp, ok := GetRespCache(reqId); ok {
				ctx.JSON(resp.Status, resp.Body)
				return resp.Status, resp.Body
			}
			defer func() {
				addRespCache(reqId, status, body)
			}()
		}
	}
	return writeResponse(ctx, code, data)
}

// ResponseNoCache sends a JSON response without reading from or writing to RespCache.
func ResponseNoCache(ctx *gin.Context, code Code, data interface{}) (status int, body gin.H) {
	return writeResponse(ctx, code, data)
}

func ResponseError(ctx *gin.Context, err error) {
	var coded *CodedError
	if errors.As(err, &coded) {
		Response(ctx, FAIL, codedResponse{err: err, coded: coded})
		return
	}
	Response(ctx, FAIL, err.Error())
}

func ResponseErrorNoCache(ctx *gin.Context, err error) {
	var coded *CodedError
	if errors.As(err, &coded) {
		ResponseNoCache(ctx, FAIL, codedResponse{err: err, coded: coded})
		return
	}
	ResponseNoCache(ctx, FAIL, err.Error())
}

func ResponseSuccess(ctx *gin.Context, data interface{}) {
	Response(ctx, SUCCESS, data)
}

func ResponseSuccessNoCache(ctx *gin.Context, data interface{}) {
	ResponseNoCache(ctx, SUCCESS, data)
}
