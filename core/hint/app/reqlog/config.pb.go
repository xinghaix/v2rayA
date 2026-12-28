// Code generated manually for v2raya-core.
// Defines protobuf marker configs for registering the reqlog tracker,
// dispatcher/router/outbound wrappers, and gRPC command service in xray-core.
// Proto package: v2raya.core.app.reqlog
// Source: hint/app/reqlog/config.proto

package reqlog

import (
	reflect "reflect"
	sync "sync"

	protoreflect "google.golang.org/protobuf/reflect/protoreflect"
	protoimpl "google.golang.org/protobuf/runtime/protoimpl"
)

type TrackerConfig struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *TrackerConfig) Reset() {
	*x = TrackerConfig{}
	mi := &file_hint_app_reqlog_config_proto_msgTypes[0]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}
func (x *TrackerConfig) String() string { return protoimpl.X.MessageStringOf(x) }
func (*TrackerConfig) ProtoMessage()    {}
func (x *TrackerConfig) ProtoReflect() protoreflect.Message {
	mi := &file_hint_app_reqlog_config_proto_msgTypes[0]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}
func (*TrackerConfig) Descriptor() ([]byte, []int) {
	return file_hint_app_reqlog_config_proto_rawDescGZIP(), []int{0}
}

type DispatcherConfig struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *DispatcherConfig) Reset() {
	*x = DispatcherConfig{}
	mi := &file_hint_app_reqlog_config_proto_msgTypes[1]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}
func (x *DispatcherConfig) String() string { return protoimpl.X.MessageStringOf(x) }
func (*DispatcherConfig) ProtoMessage()    {}
func (x *DispatcherConfig) ProtoReflect() protoreflect.Message {
	mi := &file_hint_app_reqlog_config_proto_msgTypes[1]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}
func (*DispatcherConfig) Descriptor() ([]byte, []int) {
	return file_hint_app_reqlog_config_proto_rawDescGZIP(), []int{1}
}

type RouterConfig struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	Inner         []byte                 `protobuf:"bytes,1,opt,name=inner,proto3" json:"inner,omitempty"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *RouterConfig) Reset() {
	*x = RouterConfig{}
	mi := &file_hint_app_reqlog_config_proto_msgTypes[2]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}
func (x *RouterConfig) String() string { return protoimpl.X.MessageStringOf(x) }
func (*RouterConfig) ProtoMessage()    {}
func (x *RouterConfig) ProtoReflect() protoreflect.Message {
	mi := &file_hint_app_reqlog_config_proto_msgTypes[2]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}
func (*RouterConfig) Descriptor() ([]byte, []int) {
	return file_hint_app_reqlog_config_proto_rawDescGZIP(), []int{2}
}
func (x *RouterConfig) GetInner() []byte {
	if x != nil {
		return x.Inner
	}
	return nil
}

type OutboundManagerConfig struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *OutboundManagerConfig) Reset() {
	*x = OutboundManagerConfig{}
	mi := &file_hint_app_reqlog_config_proto_msgTypes[3]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}
func (x *OutboundManagerConfig) String() string { return protoimpl.X.MessageStringOf(x) }
func (*OutboundManagerConfig) ProtoMessage()    {}
func (x *OutboundManagerConfig) ProtoReflect() protoreflect.Message {
	mi := &file_hint_app_reqlog_config_proto_msgTypes[3]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}
func (*OutboundManagerConfig) Descriptor() ([]byte, []int) {
	return file_hint_app_reqlog_config_proto_rawDescGZIP(), []int{3}
}

type CommandConfig struct {
	state         protoimpl.MessageState `protogen:"open.v1"`
	unknownFields protoimpl.UnknownFields
	sizeCache     protoimpl.SizeCache
}

func (x *CommandConfig) Reset() {
	*x = CommandConfig{}
	mi := &file_hint_app_reqlog_config_proto_msgTypes[4]
	ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
	ms.StoreMessageInfo(mi)
}
func (x *CommandConfig) String() string { return protoimpl.X.MessageStringOf(x) }
func (*CommandConfig) ProtoMessage()    {}
func (x *CommandConfig) ProtoReflect() protoreflect.Message {
	mi := &file_hint_app_reqlog_config_proto_msgTypes[4]
	if x != nil {
		ms := protoimpl.X.MessageStateOf(protoimpl.Pointer(x))
		if ms.LoadMessageInfo() == nil {
			ms.StoreMessageInfo(mi)
		}
		return ms
	}
	return mi.MessageOf(x)
}
func (*CommandConfig) Descriptor() ([]byte, []int) {
	return file_hint_app_reqlog_config_proto_rawDescGZIP(), []int{4}
}

var File_hint_app_reqlog_config_proto protoreflect.FileDescriptor

var file_hint_app_reqlog_config_proto_rawDesc = []byte{
	0x0a, 0x1c, 0x68, 0x69, 0x6e, 0x74, 0x2f, 0x61, 0x70, 0x70, 0x2f, 0x72, 0x65, 0x71, 0x6c, 0x6f,
	0x67, 0x2f, 0x63, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x2e, 0x70, 0x72, 0x6f, 0x74, 0x6f, 0x12, 0x16,
	0x76, 0x32, 0x72, 0x61, 0x79, 0x61, 0x2e, 0x63, 0x6f, 0x72, 0x65, 0x2e, 0x61, 0x70, 0x70, 0x2e,
	0x72, 0x65, 0x71, 0x6c, 0x6f, 0x67, 0x22, 0x0f, 0x0a, 0x0d, 0x54, 0x72, 0x61, 0x63, 0x6b, 0x65,
	0x72, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x22, 0x12, 0x0a, 0x10, 0x44, 0x69, 0x73, 0x70, 0x61,
	0x74, 0x63, 0x68, 0x65, 0x72, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x22, 0x24, 0x0a, 0x0c, 0x52,
	0x6f, 0x75, 0x74, 0x65, 0x72, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x12, 0x14, 0x0a, 0x05, 0x69,
	0x6e, 0x6e, 0x65, 0x72, 0x18, 0x01, 0x20, 0x01, 0x28, 0x0c, 0x52, 0x05, 0x69, 0x6e, 0x6e, 0x65,
	0x72, 0x22, 0x17, 0x0a, 0x15, 0x4f, 0x75, 0x74, 0x62, 0x6f, 0x75, 0x6e, 0x64, 0x4d, 0x61, 0x6e,
	0x61, 0x67, 0x65, 0x72, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x22, 0x0f, 0x0a, 0x0d, 0x43, 0x6f,
	0x6d, 0x6d, 0x61, 0x6e, 0x64, 0x43, 0x6f, 0x6e, 0x66, 0x69, 0x67, 0x42, 0x2f, 0x5a, 0x2d, 0x67,
	0x69, 0x74, 0x68, 0x75, 0x62, 0x2e, 0x63, 0x6f, 0x6d, 0x2f, 0x76, 0x32, 0x72, 0x61, 0x79, 0x41,
	0x2f, 0x76, 0x32, 0x72, 0x61, 0x79, 0x61, 0x2d, 0x63, 0x6f, 0x72, 0x65, 0x2f, 0x68, 0x69, 0x6e,
	0x74, 0x2f, 0x61, 0x70, 0x70, 0x2f, 0x72, 0x65, 0x71, 0x6c, 0x6f, 0x67, 0x62, 0x06, 0x70, 0x72,
	0x6f, 0x74, 0x6f, 0x33,
}

var (
	file_hint_app_reqlog_config_proto_rawDescOnce sync.Once
	file_hint_app_reqlog_config_proto_rawDescData []byte
)

func file_hint_app_reqlog_config_proto_rawDescGZIP() []byte {
	file_hint_app_reqlog_config_proto_rawDescOnce.Do(func() {
		file_hint_app_reqlog_config_proto_rawDescData = protoimpl.X.CompressGZIP(
			file_hint_app_reqlog_config_proto_rawDesc,
		)
	})
	return file_hint_app_reqlog_config_proto_rawDescData
}

var file_hint_app_reqlog_config_proto_msgTypes = make([]protoimpl.MessageInfo, 5)
var file_hint_app_reqlog_config_proto_goTypes = []any{
	(*TrackerConfig)(nil),
	(*DispatcherConfig)(nil),
	(*RouterConfig)(nil),
	(*OutboundManagerConfig)(nil),
	(*CommandConfig)(nil),
}
var file_hint_app_reqlog_config_proto_depIdxs = []int32{
	0, 0, 0, 0, 0,
}

func init() { file_hint_app_reqlog_config_proto_init() }

func file_hint_app_reqlog_config_proto_init() {
	if File_hint_app_reqlog_config_proto != nil {
		return
	}
	type x struct{}
	out := protoimpl.TypeBuilder{
		File: protoimpl.DescBuilder{
			GoPackagePath: reflect.TypeOf(x{}).PkgPath(),
			RawDescriptor: file_hint_app_reqlog_config_proto_rawDesc,
			NumEnums:      0,
			NumMessages:   5,
			NumExtensions: 0,
			NumServices:   0,
		},
		GoTypes:           file_hint_app_reqlog_config_proto_goTypes,
		DependencyIndexes: file_hint_app_reqlog_config_proto_depIdxs,
		MessageInfos:      file_hint_app_reqlog_config_proto_msgTypes,
	}.Build()
	File_hint_app_reqlog_config_proto = out.File
	file_hint_app_reqlog_config_proto_goTypes = nil
	file_hint_app_reqlog_config_proto_depIdxs = nil
}
