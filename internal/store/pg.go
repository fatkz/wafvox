package store

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	OwnerRole = "waf_owner"
	AppRole   = "waf_app"
	Schema    = "waf"
)

type Config struct {
	Host     string
	Port     uint16
	Database string
	User     string
	Password string
}

var safePassword = regexp.MustCompile(`^[A-Za-z0-9_-]{24,128}$`)

func Connect(ctx context.Context, cfg Config) (*pgx.Conn, error) {
	conn, err := pgx.ParseConfig("")
	if err != nil {
		return nil, err
	}
	conn.Host = cfg.Host
	conn.Port = cfg.Port
	if conn.Port == 0 {
		conn.Port = 5432
	}
	conn.Database = cfg.Database
	conn.User = cfg.User
	conn.Password = cfg.Password
	conn.TLSConfig = nil
	conn.Fallbacks = nil
	conn.ConnectTimeout = 5 * time.Second
	conn.RuntimeParams["application_name"] = "waf"
	return pgx.ConnectConfig(ctx, conn)
}

func ensureRole(ctx context.Context, super *pgx.Conn, role, password, attributes string) error {
	if !safePassword.MatchString(password) {
		return errors.New("role password is not in the expected form")
	}
	var exists bool
	if err := super.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)", role).Scan(&exists); err != nil {
		return err
	}
	name := pgx.Identifier{role}.Sanitize()
	verb := "CREATE"
	if exists {
		verb = "ALTER"
	}
	_, err := super.Exec(ctx, fmt.Sprintf("%s ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS %s PASSWORD '%s'", verb, name, attributes, password))
	if err != nil {
		return errors.New("could not prepare role")
	}
	return nil
}

func Bootstrap(ctx context.Context, super *pgx.Conn, database, ownerPassword, appPassword string) error {
	if err := ensureRole(ctx, super, OwnerRole, ownerPassword, "INHERIT"); err != nil {
		return err
	}
	if err := ensureRole(ctx, super, AppRole, appPassword, "NOINHERIT"); err != nil {
		return err
	}
	db := pgx.Identifier{database}.Sanitize()
	statements := []string{
		"REVOKE ALL ON DATABASE " + db + " FROM PUBLIC",
		"GRANT CONNECT ON DATABASE " + db + " TO " + OwnerRole + ", " + AppRole,
		"CREATE SCHEMA IF NOT EXISTS " + Schema + " AUTHORIZATION " + OwnerRole,
		"REVOKE ALL ON SCHEMA " + Schema + " FROM PUBLIC",
		"GRANT USAGE ON SCHEMA " + Schema + " TO " + AppRole,
		"ALTER ROLE " + OwnerRole + " SET search_path = " + Schema,
		"ALTER ROLE " + AppRole + " SET search_path = " + Schema,
	}
	for _, statement := range statements {
		if _, err := super.Exec(ctx, statement); err != nil {
			return fmt.Errorf("database setup failed: %w", err)
		}
	}
	return nil
}
