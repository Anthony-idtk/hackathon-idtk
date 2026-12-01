package main

import (
	"crypto/rand"
	"database/sql"
	"log"
	"os"
	"strconv"
	"time"

	"github.com/Antoinejr/hackathon-backend/internal/api"
	"github.com/Antoinejr/hackathon-backend/internal/db"
	// NOTE: Import a database/sql PostgreSQL driver here (excluded now to keep zero external dependencies), e.g.:
	// _ "github.com/lib/pq"
)

// Compile-time check ensuring SQLStore satisfies the HTTP API's Store interface.
var _ api.Store = (*db.SQLStore)(nil)

func main() {
	// NOTE: Required/optional environment variables:
	// - PORT: HTTP listen port (default: 9090)
	// - DATABASE_URL: PostgreSQL connection string passed to sql.Open("postgres", dsn)
	// - AUTH_HOST: Optional HTTPS hostname used when generating QR approval links
	// - IDENTIKO_API_URL: Identiko sandbox base URL for server-side operator identity verification
	// - IDENTIKO_API_KEY: Identiko sandbox X-API-Key header (backend-only secret; never expose to frontend)
	// - DEVICE_KEY_ENCRYPTION_KEY: 32-byte server key for encrypting device keys at rest

	port := int16(9090)
	if rawPort := os.Getenv("PORT"); rawPort != "" {
		parsed, err := strconv.ParseInt(rawPort, 10, 16)
		if err != nil || parsed <= 0 {
			log.Fatalf("invalid PORT %q", rawPort)
		}
		port = int16(parsed)
	}

	var store api.Store
	if dsn := os.Getenv("DATABASE_URL"); dsn != "" {
		// Replace "postgres" with your registered database/sql driver name once imported above.
		sqlDB, err := sql.Open("postgres", dsn)
		if err != nil {
			log.Fatalf("open database: %v", err)
		}
		defer sqlDB.Close()
		store = db.NewSQLStore(sqlDB)
	} else {
		log.Println("WARNING: DATABASE_URL not set; API endpoints will return 503 until configured")
	}

	cfg := api.DefaultConfig()
	cfg.AuthHost = os.Getenv("AUTH_HOST")

	srvAPI := api.Api{
		Store:          store,
		SignInLimiter:  api.NewMemoryRateLimiter(10, time.Minute),
		OfflineLimiter: api.NewMemoryRateLimiter(15, time.Minute),
		Clock:          time.Now,
		Rand:           rand.Reader,
		Config:         cfg,
	}

	s := srvAPI.Server(port)
	log.Printf("listening on %s", s.Addr)
	if err := s.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
