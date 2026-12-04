// Command cryptr encrypts files and folders with a layered cipher cascade.
package main

import (
	"os"

	"github.com/UserXXone/cryptr/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
