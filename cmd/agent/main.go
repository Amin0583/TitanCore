package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/titancore/titancore/internal/nodes"
	"github.com/titancore/titancore/internal/protocols"
	"github.com/titancore/titancore/proto/agentpb"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

func main() {
	listenAddr := flag.String("listen", ":9443", "mTLS gRPC listen address")
	nodeID := flag.String("node-id", "", "Node UUID assigned by TitanCore Master")
	certDir := flag.String("cert-dir", "/etc/titancore/agent", "Directory holding ca.crt, agent.crt, agent.key")
	dataDir := flag.String("data-dir", "/etc/titancore", "Directory holding protocol configs and keys")
	masterGRPC := flag.String("master", "", "Optional Master gRPC address (:9443) for periodic heartbeats")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	tlsCfg, err := loadAgentMTLS(*certDir)
	if err != nil {
		log.Fatalf("[titancore-agent] mTLS load failed: %v", err)
	}

	lis, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("[titancore-agent] listen %s failed: %v", *listenAddr, err)
	}

	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(tlsCfg)))
	agentSrv := nodes.NewAgentServer(*nodeID, *dataDir, protocols.OSRunner{})
	agentpb.RegisterTitanAgentServer(srv, agentSrv)

	if *masterGRPC != "" && *nodeID != "" {
		go heartbeatLoop(ctx, *masterGRPC, *nodeID, *certDir)
	}

	go func() {
		log.Printf("[titancore-agent] Listening on %s (mTLS enabled, node=%s)", *listenAddr, *nodeID)
		if err := srv.Serve(lis); err != nil {
			log.Fatalf("[titancore-agent] gRPC error: %v", err)
		}
	}()

	<-ctx.Done()
	srv.GracefulStop()
}

func loadAgentMTLS(certDir string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pair, err := tls.LoadX509KeyPair(
		filepath.Join(certDir, "agent.crt"),
		filepath.Join(certDir, "agent.key"),
	)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	return &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientCAs:    pool,
		RootCAs:      pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}, nil
}

func heartbeatLoop(ctx context.Context, masterAddr, nodeID, certDir string) {
	tlsCfg, err := loadAgentMTLS(certDir)
	if err != nil {
		log.Printf("[titancore-agent] heartbeat mTLS init failed: %v", err)
		return
	}
	cc, err := grpc.NewClient(masterAddr, grpc.WithTransportCredentials(credentials.NewTLS(tlsCfg)))
	if err != nil {
		log.Printf("[titancore-agent] dial master %s failed: %v", masterAddr, err)
		return
	}
	defer cc.Close()
	client := agentpb.NewTitanAgentClient(cc)
	start := time.Now()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		_, _ = client.Heartbeat(ctx, &agentpb.HeartbeatRequest{
			NodeID:        nodeID,
			AgentVersion:  "0.2.0",
			UptimeSeconds: int64(time.Since(start).Seconds()),
		})
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
