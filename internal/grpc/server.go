package grpc

import (
	"fmt"
	"log"
	"net"

	authGrpc "auth-service/go-proto/services"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

func StartGRPCServer(port int, handler *AuthGrpcHandler) error {
	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return fmt.Errorf("failed to listen: %w", err)
	}

	s := grpc.NewServer()
	authGrpc.RegisterAuthGRPCServiceServer(s, handler)

	// Enable reflection for testing
	reflection.Register(s)

	log.Printf("🚀 Auth gRPC server listening on :%d", port)

	if err := s.Serve(lis); err != nil {
		return fmt.Errorf("failed to serve: %w", err)
	}

	return nil
}
