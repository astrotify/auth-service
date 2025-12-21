package grpc

import (
	"context"
	"log"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// ResponseWithSuccess interface for responses that have Success field
type ResponseWithSuccess interface {
	GetSuccess() bool
	GetCode() string
	GetMessage() string
}

// LoggingInterceptor logs all gRPC calls with timing and error info
func LoggingInterceptor() grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (interface{}, error) {
		start := time.Now()

		// Call the handler
		resp, err := handler(ctx, req)

		duration := time.Since(start)

		// Check for gRPC error
		if err != nil {
			st, _ := status.FromError(err)
			log.Printf("❌ [GRPC-ERROR] method=%s | duration=%v | grpc_code=%s | error=%v",
				info.FullMethod, duration, st.Code(), err)
			return resp, err
		}

		// Check for business logic error (Success: false in response)
		if respWithSuccess, ok := resp.(ResponseWithSuccess); ok {
			if !respWithSuccess.GetSuccess() {
				log.Printf("❌ [AUTH-ERROR] method=%s | duration=%v | code=%s | message=%s",
					info.FullMethod, duration, respWithSuccess.GetCode(), respWithSuccess.GetMessage())
			} else {
				log.Printf("✅ [AUTH-OK] method=%s | duration=%v", info.FullMethod, duration)
			}
		} else if protoMsg, ok := resp.(proto.Message); ok {
			log.Printf("✅ [AUTH-OK] method=%s | duration=%v | response_type=%T",
				info.FullMethod, duration, protoMsg)
		}

		return resp, err
	}
}

// RecoveryInterceptor recovers from panics and logs them
func RecoveryInterceptor() grpc.UnaryServerInterceptor {
	return func(
		ctx context.Context,
		req interface{},
		info *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (resp interface{}, err error) {
		defer func() {
			if r := recover(); r != nil {
				log.Printf("🔥 [PANIC] method=%s | panic=%v", info.FullMethod, r)
				err = status.Errorf(13, "Internal server error") // codes.Internal = 13
			}
		}()
		return handler(ctx, req)
	}
}
