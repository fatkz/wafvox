package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"
)

const (
	hardCapNanoUSD    = 900_000_000
	defaultLedgerPath = ".local/ai/spend.json"
	usageText         = `Usage: aieval <command> [flags]

Commands:
  smoke   Credential and connectivity check with one or two calls per model
  eval    Evaluation against the labelled dataset (--suite decision|draft|errors)
  bench   Latency and concurrency measurement (--suite latency|cold|concurrency|memo)
  report  Build results.json and results.csv from the run files

The Celeris key is read only from the CELERIS_API_KEY environment variable and is never written to any output.
The optional jev benchmark provider (classification only) reads its key only from TYPESAFE_API_KEY; without it every other provider works unchanged.
`
)

type options struct {
	maxUSD      string
	ledger      string
	provider    string
	dataset     string
	out         string
	runs        string
	name        string
	suite       string
	split       string
	variant     string
	levels      string
	questions   int
	limit       int
	concurrency int
	n           int
	timeout     time.Duration
	http1       bool
	only        string
}

func parseOptions(command string, args []string, stderr io.Writer) (options, error) {
	var opts options
	flags := flag.NewFlagSet("aieval "+command, flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&opts.maxUSD, "max-usd", "0.90", "total spending cap (USD, at most 0.90)")
	flags.StringVar(&opts.ledger, "ledger", defaultLedgerPath, "persistent spending ledger path")
	flags.StringVar(&opts.provider, "provider", "celeris", "provider: celeris, jev (optional classification benchmark) or local")
	flags.StringVar(&opts.dataset, "dataset", "tests/ai/dataset", "dataset directory")
	flags.StringVar(&opts.out, "out", "benchmarks/runs", "output directory")
	flags.StringVar(&opts.runs, "runs", "benchmarks/runs", "directory of run files for the report")
	flags.StringVar(&opts.name, "name", "", "run name")
	flags.StringVar(&opts.suite, "suite", "", "suite")
	flags.StringVar(&opts.split, "split", "dev", "data split: dev or test")
	flags.StringVar(&opts.variant, "variant", "standard", "prompt variant")
	flags.StringVar(&opts.levels, "levels", "1,2,4,8", "concurrency levels")
	flags.IntVar(&opts.questions, "questions", 1, "questions per call: 1 or 3")
	flags.IntVar(&opts.limit, "limit", 0, "sample count limit, 0 for unlimited")
	flags.IntVar(&opts.concurrency, "concurrency", 4, "number of concurrent calls")
	flags.IntVar(&opts.n, "n", 0, "number of measurement calls")
	flags.DurationVar(&opts.timeout, "timeout", 5*time.Second, "decision call timeout")
	flags.BoolVar(&opts.http1, "http1", false, "use pooled HTTP/1.1 instead of HTTP/2")
	flags.StringVar(&opts.only, "only", "", "run only the sample with this ID")
	if err := flags.Parse(args); err != nil {
		return opts, err
	}
	if flags.NArg() > 0 {
		return opts, errors.New("unexpected argument: " + flags.Arg(0))
	}
	if opts.concurrency < 1 || opts.concurrency > 16 {
		return opts, errors.New("concurrency must be between 1 and 16")
	}
	if opts.questions != 1 && opts.questions != 3 {
		return opts, errors.New("question count must be 1 or 3")
	}
	return opts, nil
}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	command := args[0]
	handlers := map[string]func(context.Context, options, io.Writer, func(string) string) error{
		"smoke":  runSmoke,
		"eval":   runEval,
		"bench":  runBench,
		"report": runReport,
	}
	handler, ok := handlers[command]
	if !ok {
		fmt.Fprintf(stderr, "Unknown command: %s\n\n%s", command, usageText)
		return 2
	}
	opts, err := parseOptions(command, args[1:], stderr)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			fmt.Fprintf(stderr, "Error: %v\n", err)
		}
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := handler(ctx, opts, stdout, getenv); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}
