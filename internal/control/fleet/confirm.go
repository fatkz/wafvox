package fleet

import (
	"context"

	"github.com/jackc/pgx/v5"

	"wafcore/internal/control/core"
)

const (
	SiteConfirmed       = "confirmed"
	SiteAlreadyVerified = "already"
	SiteUnknown         = "unknown"
	SiteAmbiguous       = "ambiguous"
)

func Hostname(value string) (string, bool) {
	return dnsName(value)
}

func ConfirmSite(ctx context.Context, app *core.App, hostname string) (string, error) {
	outcome := ""
	err := app.System(ctx, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, "SELECT waf.site_confirm($1, $2)", app.Now(), hostname).Scan(&outcome)
	})
	return outcome, err
}
