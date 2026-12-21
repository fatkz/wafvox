package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"wafcore/internal/control/fleet"
)

func confirmReport(out io.Writer, hostname, outcome string) error {
	switch outcome {
	case fleet.SiteConfirmed:
		fmt.Fprintf(out, "site %s confirmed by the operator of the installation\n", hostname)
		return nil
	case fleet.SiteAlreadyVerified:
		fmt.Fprintf(out, "site %s is already verified, nothing was changed\n", hostname)
		return nil
	case fleet.SiteUnknown:
		return fmt.Errorf("no site with the host name %s; add the site in the panel first", hostname)
	case fleet.SiteAmbiguous:
		return fmt.Errorf("more than one unverified site has the host name %s; nothing was changed", hostname)
	}
	return errors.New("site could not be confirmed")
}

func confirmSite(ctx context.Context, out io.Writer, hostname string) error {
	app, closeApp, err := newApp(ctx)
	if err != nil {
		return err
	}
	defer closeApp()
	outcome, err := fleet.ConfirmSite(ctx, app, hostname)
	if err != nil {
		return errors.New("site could not be confirmed")
	}
	return confirmReport(out, hostname, outcome)
}
