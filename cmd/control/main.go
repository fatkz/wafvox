package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"wafcore/internal/buildinfo"
	"wafcore/internal/control/fleet"
	"wafcore/internal/httpx"
	"wafcore/internal/secretfile"
	"wafcore/internal/store"
	"wafcore/migrations"
)

const component = "control"

func env(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}

func database(user, passwordFile string) (store.Config, error) {
	password, err := secretfile.Read(filepath.Join(env("SECRETS_DIR", "/run/secrets/waf"), passwordFile))
	if err != nil {
		return store.Config{}, err
	}
	return store.Config{Host: env("PGHOST", "postgres"), Database: env("PGDATABASE", "waf"), User: user, Password: password}, nil
}

func migrate(ctx context.Context, out io.Writer) error {
	dir := env("SECRETS_DIR", "/run/secrets/waf")
	superCfg, err := database(env("PGSUPERUSER", "postgres"), "superuser_password")
	if err != nil {
		return err
	}
	ownerPassword, err := secretfile.Read(filepath.Join(dir, "owner_password"))
	if err != nil {
		return err
	}
	appPassword, err := secretfile.Read(filepath.Join(dir, "app_password"))
	if err != nil {
		return err
	}
	super, err := store.Connect(ctx, superCfg)
	if err != nil {
		return errors.New("could not connect to the database")
	}
	defer super.Close(ctx)
	if err := store.Bootstrap(ctx, super, superCfg.Database, ownerPassword, appPassword); err != nil {
		return err
	}
	ownerCfg := superCfg
	ownerCfg.User = store.OwnerRole
	ownerCfg.Password = ownerPassword
	owner, err := store.Connect(ctx, ownerCfg)
	if err != nil {
		return errors.New("could not connect as the schema owner")
	}
	defer owner.Close(ctx)
	items, err := store.Load(migrations.FS)
	if err != nil {
		return err
	}
	applied, err := store.Apply(ctx, owner, items)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "migrations %d, applied in this run %d\n", len(items), len(applied))
	return nil
}

func newHealth(ready func(context.Context) error) *http.Server {
	return httpx.HealthServer(env("HEALTH_LISTEN", "127.0.0.1:8081"), ready)
}

const usage = "usage: control version|serve|migrate|setup-link|staff <email> <role>|confirm-site <hostname>|healthcheck"

func run(args []string, out io.Writer) int {
	if len(args) == 0 || len(args) != 1 && !(len(args) == 3 && args[0] == "staff") && !(len(args) == 2 && args[0] == "confirm-site") {
		fmt.Fprintln(out, usage)
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	var err error
	switch args[0] {
	case "version":
		fmt.Fprintln(out, buildinfo.Banner(component))
		return 0
	case "serve":
		err = serve(ctx, out)
	case "migrate":
		limited, stop := context.WithTimeout(ctx, 60*time.Second)
		defer stop()
		err = migrate(limited, out)
	case "setup-link":
		limited, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		err = setupLink(limited, out)
	case "staff":
		if len(args) != 3 {
			fmt.Fprintln(out, usage)
			return 2
		}
		limited, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		err = staff(limited, out, args[1], args[2])
	case "confirm-site":
		hostname, valid := "", false
		if len(args) == 2 {
			hostname, valid = fleet.Hostname(args[1])
		}
		if !valid {
			fmt.Fprintln(out, usage)
			return 2
		}
		limited, stop := context.WithTimeout(ctx, 20*time.Second)
		defer stop()
		err = confirmSite(limited, out, hostname)
	case "healthcheck":
		err = httpx.Probe(env("HEALTH_LISTEN", "127.0.0.1:8081"), "/readyz")
	default:
		fmt.Fprintln(out, usage)
		return 2
	}
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(out, "error:", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout))
}
