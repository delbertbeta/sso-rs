package storage

import (
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"sort"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/delbertbeta/sso-rs/internal/model"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// RunMigrations applies any pending embedded SQL migrations in lexicographical order,
// reusing SeaORM's `seaql_migrations` tracking table for seamless compatibility with
// existing databases.
func RunMigrations(db *gorm.DB) error {
	createTableSQL := `
CREATE TABLE IF NOT EXISTS seaql_migrations (
  version varchar(255) NOT NULL,
  applied_at bigint(20) NOT NULL,
  PRIMARY KEY (version)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;`
	if err := db.Exec(createTableSQL).Error; err != nil {
		return fmt.Errorf("ensure seaql_migrations: %w", err)
	}

	var applied []model.SeaQLMigration
	if err := db.Find(&applied).Error; err != nil {
		return fmt.Errorf("query applied migrations: %w", err)
	}
	appliedSet := make(map[string]struct{}, len(applied))
	for _, m := range applied {
		appliedSet[m.Version] = struct{}{}
	}

	entries, err := fs.ReadDir(migrationFS, "migrations")
	if err != nil {
		return fmt.Errorf("read embedded migrations: %w", err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		version := strings.TrimSuffix(entry.Name(), ".sql")
		if _, ok := appliedSet[version]; ok {
			continue
		}

		raw, err := migrationFS.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return fmt.Errorf("read migration %s: %w", version, err)
		}

		slog.Info("applying migration", "version", version)
		for _, stmt := range splitSQLStatements(string(raw)) {
			if err := db.Exec(stmt).Error; err != nil {
				return fmt.Errorf("migration %s failed: %w", version, err)
			}
		}

		rec := model.SeaQLMigration{
			Version:   version,
			AppliedAt: time.Now().UTC().Unix(),
		}
		if err := db.Create(&rec).Error; err != nil {
			return fmt.Errorf("record migration %s: %w", version, err)
		}
	}

	return nil
}

func splitSQLStatements(sqlText string) []string {
	parts := strings.Split(sqlText, ";")
	stmts := make([]string, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if trimmed != "" {
			stmts = append(stmts, trimmed)
		}
	}
	return stmts
}
