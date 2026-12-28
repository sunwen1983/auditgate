package main

import (
	"os"

	"github.com/sunwen1983/auditgate/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
