package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"

	"vuln-glm-1/internal/infrastructure/config"
	"vuln-glm-1/internal/worker"
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to config file")
	name := flag.String("name", "", "worker name (overrides config)")
	serverURL := flag.String("server", "", "master server URL (overrides config)")
	secret := flag.String("secret", "", "worker secret (overrides config)")
	maxTasks := flag.Int("max-tasks", 0, "max concurrent tasks (overrides config)")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	if *name != "" {
		cfg.Worker.Name = *name
	}
	if *serverURL != "" {
		cfg.Worker.ServerURL = *serverURL
	}
	if *secret != "" {
		cfg.Worker.Secret = *secret
	}
	if *maxTasks > 0 {
		cfg.Worker.MaxConcurrent = *maxTasks
	}

	agent, err := worker.NewAgent(&cfg.Worker)
	if err != nil {
		log.Fatalf("Failed to create worker agent: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	go func() {
		if err := agent.Start(ctx); err != nil {
			log.Printf("Agent error: %v", err)
			cancel()
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down worker...")
	agent.Stop()
	log.Println("Worker stopped")
}
