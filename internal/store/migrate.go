package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"
)

type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.sql$`)

const migrationLock = 7305518841

func Load(source fs.FS) ([]Migration, error) {
	entries, err := fs.ReadDir(source, ".")
	if err != nil {
		return nil, err
	}
	items := []Migration{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}
		match := migrationName.FindStringSubmatch(entry.Name())
		if match == nil {
			return nil, fmt.Errorf("invalid migration file name: %s", entry.Name())
		}
		data, err := fs.ReadFile(source, entry.Name())
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(string(data)) == "" {
			return nil, fmt.Errorf("migration file is empty: %s", entry.Name())
		}
		version, err := strconv.Atoi(match[1])
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(data)
		items = append(items, Migration{Version: version, Name: match[2], SQL: string(data), Checksum: hex.EncodeToString(sum[:])})
	}
	if len(items) == 0 {
		return nil, errors.New("no migrations found to apply")
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Version < items[j].Version })
	for index, item := range items {
		if item.Version != index+1 {
			return nil, fmt.Errorf("migration sequence has a gap or a duplicate: %04d", item.Version)
		}
	}
	return items, nil
}

func Apply(ctx context.Context, owner *pgx.Conn, items []Migration) ([]int, error) {
	if _, err := owner.Exec(ctx, "SELECT pg_advisory_lock($1)", int64(migrationLock)); err != nil {
		return nil, err
	}
	defer owner.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock($1)", int64(migrationLock))
	setup := []string{
		"CREATE TABLE IF NOT EXISTS " + Schema + ".schema_migrations (version integer PRIMARY KEY, name text NOT NULL, checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())",
		"GRANT SELECT ON " + Schema + ".schema_migrations TO " + AppRole,
	}
	for _, statement := range setup {
		if _, err := owner.Exec(ctx, statement); err != nil {
			return nil, err
		}
	}
	rows, err := owner.Query(ctx, "SELECT version, checksum FROM "+Schema+".schema_migrations")
	if err != nil {
		return nil, err
	}
	recorded, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) ([2]string, error) {
		var version int
		var checksum string
		err := row.Scan(&version, &checksum)
		return [2]string{strconv.Itoa(version), checksum}, err
	})
	if err != nil {
		return nil, err
	}
	known := map[int]string{}
	for _, item := range items {
		known[item.Version] = item.Checksum
	}
	done := map[int]bool{}
	for _, pair := range recorded {
		version, _ := strconv.Atoi(pair[0])
		checksum, ok := known[version]
		if !ok {
			return nil, fmt.Errorf("database contains a migration newer than this version: %04d", version)
		}
		if checksum != pair[1] {
			return nil, fmt.Errorf("applied migration has been modified: %04d", version)
		}
		done[version] = true
	}
	applied := []int{}
	for _, item := range items {
		if done[item.Version] {
			continue
		}
		tx, err := owner.Begin(ctx)
		if err != nil {
			return applied, err
		}
		if _, err := tx.Exec(ctx, item.SQL); err != nil {
			tx.Rollback(ctx)
			return applied, fmt.Errorf("could not apply migration %04d: %w", item.Version, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO "+Schema+".schema_migrations (version, name, checksum) VALUES ($1, $2, $3)", item.Version, item.Name, item.Checksum); err != nil {
			tx.Rollback(ctx)
			return applied, err
		}
		if err := tx.Commit(ctx); err != nil {
			return applied, err
		}
		applied = append(applied, item.Version)
	}
	return applied, nil
}
