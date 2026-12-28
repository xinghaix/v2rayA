package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/v2rayA/v2rayA/common"
	"github.com/v2rayA/v2rayA/kernel/v2ray"
	"github.com/v2rayA/v2rayA/server/service"
)

func TestRequestsControllers(t *testing.T) {
	origGet := getRequestsFunc
	origPut := updateRequestsConfigFunc
	origDel := clearRequestsFunc
	origClose := closeRequestsFunc
	t.Cleanup(func() {
		getRequestsFunc = origGet
		updateRequestsConfigFunc = origPut
		clearRequestsFunc = origDel
		closeRequestsFunc = origClose
	})

	// 1) GET /api/requests valid
	var gotSince uint64
	var gotLimit int
	getRequestsFunc = func(_ context.Context, sinceSeq uint64, limit int) (*service.RequestsResponse, error) {
		gotSince = sinceSeq
		gotLimit = limit
		return &service.RequestsResponse{
			Running: true,
			State:   v2ray.RequestState{Enabled: true, Capacity: 1000, LatestSeq: 42},
			Records: []service.EnrichedRequestRecord{{ID: 1, Host: "example.com", Port: 443}},
		}, nil
	}
	rec := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(rec)
	ctx.Request = httptest.NewRequest(http.MethodGet, "/api/requests?sinceSeq=12&limit=50", nil)
	GetRequests(ctx)
	if rec.Code != http.StatusOK || gotSince != 12 || gotLimit != 50 {
		t.Fatalf("GET /api/requests failed: status=%d since=%d limit=%d body=%s", rec.Code, gotSince, gotLimit, rec.Body.String())
	}

	// 2) GET /api/requests invalid query -> FAIL / BAD_REQUEST
	recBad := httptest.NewRecorder()
	ctxBad, _ := gin.CreateTestContext(recBad)
	ctxBad.Request = httptest.NewRequest(http.MethodGet, "/api/requests?sinceSeq=abc", nil)
	GetRequests(ctxBad)
	var badBody struct {
		Code      common.Code `json:"code"`
		ErrorCode string      `json:"errorCode"`
	}
	if err := json.Unmarshal(recBad.Body.Bytes(), &badBody); err != nil || badBody.Code != common.FAIL || badBody.ErrorCode != "BAD_REQUEST" {
		t.Fatalf("expected FAIL/BAD_REQUEST on invalid sinceSeq, got status=%d body=%s", recBad.Code, recBad.Body.String())
	}

	// 3) PUT /api/requests/config
	var gotPatch v2ray.RequestConfigPatch
	updateRequestsConfigFunc = func(_ context.Context, patch v2ray.RequestConfigPatch) (*service.RequestConfigResponse, error) {
		gotPatch = patch
		return &service.RequestConfigResponse{
			Running: true,
			State:   v2ray.RequestState{Enabled: true, Capacity: 500},
		}, nil
	}
	recPut := httptest.NewRecorder()
	ctxPut, _ := gin.CreateTestContext(recPut)
	ctxPut.Request = httptest.NewRequest(http.MethodPut, "/api/requests/config", bytes.NewBufferString(`{"enabled":true,"capacity":500}`))
	ctxPut.Request.Header.Set("Content-Type", "application/json")
	PutRequestsConfig(ctxPut)
	if recPut.Code != http.StatusOK || gotPatch.Enabled == nil || !*gotPatch.Enabled || gotPatch.Capacity == nil || *gotPatch.Capacity != 500 {
		t.Fatalf("PUT /api/requests/config failed: status=%d patch=%+v body=%s", recPut.Code, gotPatch, recPut.Body.String())
	}

	// 4) DELETE /api/requests
	clearRequestsFunc = func(_ context.Context) (*service.RequestConfigResponse, error) {
		return &service.RequestConfigResponse{Running: true, State: v2ray.RequestState{Enabled: true}}, nil
	}
	recDel := httptest.NewRecorder()
	ctxDel, _ := gin.CreateTestContext(recDel)
	ctxDel.Request = httptest.NewRequest(http.MethodDelete, "/api/requests", nil)
	DeleteRequests(ctxDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("DELETE /api/requests failed: status=%d", recDel.Code)
	}

	// 5) POST /api/requests/close
	closeRequestsFunc = func(_ context.Context, req v2ray.RequestCloseRequest) (*service.RequestCloseResponse, error) {
		if req.ID != 7 {
			t.Fatalf("expected close id=7, got %+v", req)
		}
		return &service.RequestCloseResponse{Running: true, Closed: 1}, nil
	}
	recClose := httptest.NewRecorder()
	ctxClose, _ := gin.CreateTestContext(recClose)
	ctxClose.Request = httptest.NewRequest(http.MethodPost, "/api/requests/close", bytes.NewBufferString(`{"id":7}`))
	ctxClose.Request.Header.Set("Content-Type", "application/json")
	PostCloseRequests(ctxClose)
	if recClose.Code != http.StatusOK {
		t.Fatalf("POST /api/requests/close failed: status=%d", recClose.Code)
	}
	var closeBody struct {
		Code common.Code                  `json:"code"`
		Data service.RequestCloseResponse `json:"data"`
	}
	if err := json.Unmarshal(recClose.Body.Bytes(), &closeBody); err != nil || closeBody.Code != common.SUCCESS || closeBody.Data.Closed != 1 {
		t.Fatalf("unexpected close response: %s", recClose.Body.String())
	}
}
