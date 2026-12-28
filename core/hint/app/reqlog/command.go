// SPDX-License-Identifier: MPL-2.0

package reqlog

import (
	"context"
	"encoding/json"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/core"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const ServiceName = "v2raya.core.app.reqlog.RequestLogService"

type grpcService struct {
	tracker *Tracker
}

func (s *grpcService) Register(server *grpc.Server) {
	server.RegisterService(&requestLogServiceDesc, s)
}

func (s *grpcService) getState(ctx context.Context, _ *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	if s.tracker == nil {
		return nil, status.Error(codes.Unavailable, "request tracker unavailable")
	}
	b, err := json.Marshal(s.tracker.State())
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return wrapperspb.Bytes(b), nil
}

func (s *grpcService) setConfig(ctx context.Context, req *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	if s.tracker == nil {
		return nil, status.Error(codes.Unavailable, "request tracker unavailable")
	}
	var patch ConfigPatch
	if len(req.GetValue()) > 0 {
		if err := json.Unmarshal(req.GetValue(), &patch); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	b, err := json.Marshal(s.tracker.ApplyConfig(patch))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return wrapperspb.Bytes(b), nil
}

func (s *grpcService) query(ctx context.Context, req *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	if s.tracker == nil {
		return nil, status.Error(codes.Unavailable, "request tracker unavailable")
	}
	var q QueryRequest
	if len(req.GetValue()) > 0 {
		if err := json.Unmarshal(req.GetValue(), &q); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	b, err := json.Marshal(s.tracker.Query(q))
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return wrapperspb.Bytes(b), nil
}

func (s *grpcService) clear(ctx context.Context, _ *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	if s.tracker == nil {
		return nil, status.Error(codes.Unavailable, "request tracker unavailable")
	}
	b, err := json.Marshal(s.tracker.Clear())
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return wrapperspb.Bytes(b), nil
}

func (s *grpcService) closeConnection(ctx context.Context, req *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error) {
	if s.tracker == nil {
		return nil, status.Error(codes.Unavailable, "request tracker unavailable")
	}
	var cr CloseRequest
	if len(req.GetValue()) > 0 {
		if err := json.Unmarshal(req.GetValue(), &cr); err != nil {
			return nil, status.Error(codes.InvalidArgument, err.Error())
		}
	}
	b, err := json.Marshal(CloseResponse{Closed: s.tracker.CloseConnections(cr)})
	if err != nil {
		return nil, status.Error(codes.Internal, err.Error())
	}
	return wrapperspb.Bytes(b), nil
}

func makeUnaryHandler(method string, fn func(*grpcService, context.Context, *wrapperspb.BytesValue) (*wrapperspb.BytesValue, error)) grpc.MethodHandler {
	return func(srv interface{}, ctx context.Context, dec func(interface{}) error, interceptor grpc.UnaryServerInterceptor) (interface{}, error) {
		in := new(wrapperspb.BytesValue)
		if err := dec(in); err != nil {
			return nil, err
		}
		if interceptor == nil {
			return fn(srv.(*grpcService), ctx, in)
		}
		info := &grpc.UnaryServerInfo{
			Server:     srv,
			FullMethod: "/" + ServiceName + "/" + method,
		}
		handler := func(ctx context.Context, req interface{}) (interface{}, error) {
			return fn(srv.(*grpcService), ctx, req.(*wrapperspb.BytesValue))
		}
		return interceptor(ctx, in, info, handler)
	}
}

var requestLogServiceDesc = grpc.ServiceDesc{
	ServiceName: ServiceName,
	HandlerType: (*interface{})(nil),
	Methods: []grpc.MethodDesc{
		{MethodName: "GetState", Handler: makeUnaryHandler("GetState", (*grpcService).getState)},
		{MethodName: "SetConfig", Handler: makeUnaryHandler("SetConfig", (*grpcService).setConfig)},
		{MethodName: "Query", Handler: makeUnaryHandler("Query", (*grpcService).query)},
		{MethodName: "Clear", Handler: makeUnaryHandler("Clear", (*grpcService).clear)},
		{MethodName: "CloseConnection", Handler: makeUnaryHandler("CloseConnection", (*grpcService).closeConnection)},
	},
	Streams:  []grpc.StreamDesc{},
	Metadata: "hint/app/reqlog/config.proto",
}

func init() {
	common.Must(common.RegisterConfig((*CommandConfig)(nil), func(ctx context.Context, cfg interface{}) (interface{}, error) {
		s := core.MustFromContext(ctx)
		sv := &grpcService{}
		_ = s.RequireFeatures(func(t *Tracker) {
			sv.tracker = t
		}, true)
		return sv, nil
	}))
}
