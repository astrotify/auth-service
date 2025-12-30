package grpc

import (
	"fmt"
	"log"
	"net"

	grpcServices "auth-service/go-proto/services"

	"google.golang.org/grpc"
	"google.golang.org/grpc/reflection"
)

type Server struct {
	grpcServer *grpc.Server
	port       int
}

func NewServer(port int, handler *UnifiedHandler) *Server {
	// Create server with interceptors for automatic logging
	grpcServer := grpc.NewServer(
		grpc.ChainUnaryInterceptor(
			RecoveryInterceptor(), // Recover from panics first
			LoggingInterceptor(),  // Then log all requests/responses
		),
	)

	// Register the unified handler
	grpcServices.RegisterAuthGRPCServiceServer(grpcServer, handler)

	// Enable reflection for testing
	reflection.Register(grpcServer)

	return &Server{
		grpcServer: grpcServer,
		port:       port,
	}
}

// Start starts the gRPC server
func (s *Server) Start() error {
	lis, err := net.Listen("tcp", fmt.Sprintf(":%d", s.port))
	if err != nil {
		return fmt.Errorf("failed to listen: %w", err)
	}

	log.Printf("🚀 Auth gRPC server listening on :%d", s.port)

	if err := s.grpcServer.Serve(lis); err != nil {
		return fmt.Errorf("failed to serve: %w", err)
	}

	return nil
}

// Stop gracefully stops the gRPC server
func (s *Server) Stop() {
	s.grpcServer.GracefulStop()
	log.Println("✅ gRPC server stopped")
}
