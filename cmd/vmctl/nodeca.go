package main

import (
	"errors"
	"flag"
	"fmt"
	"github.com/ccycv/agents-cloud/internal/nodepki"
	"io"
	"os"
	"path/filepath"
	"time"
)

func nodeCA(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("node-ca-init", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	dir := flags.String("directory", "", "new private issuer directory")
	years := flags.Int("validity-years", nodepki.DefaultCAValidityYears, "node CA validity in years (1 to 3)")
	if err := flags.Parse(args); err != nil {
		return errors.New("invalid issuer flags")
	}
	if flags.NArg() != 0 || !filepath.IsAbs(*dir) {
		return errors.New("absolute new issuer directory required")
	}
	if *years < nodepki.MinCAValidityYears || *years > nodepki.MaxCAValidityYears {
		return fmt.Errorf("--validity-years must be %d to %d (default %d)", nodepki.MinCAValidityYears, nodepki.MaxCAValidityYears, nodepki.DefaultCAValidityYears)
	}
	cert, key, err := nodepki.CreateCAValidFor(time.Now(), *years)
	if err != nil {
		return errors.New("issuer generation failed")
	}
	if err = os.Mkdir(*dir, 0700); err != nil {
		return errors.New("issuer directory must not already exist")
	}
	for name, data := range map[string][]byte{"ca.pem": cert, "ca-key.pem": key} {
		f, err := os.OpenFile(filepath.Join(*dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return errors.New("issuer creation incomplete; inspect owned directory")
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			return errors.New("issuer durability failed; inspect owned directory")
		}
	}
	f, err := os.Open(*dir)
	if err != nil {
		return err
	}
	err = f.Sync()
	f.Close()
	if err != nil {
		return errors.New("issuer directory sync failed")
	}
	parent, err := os.Open(filepath.Dir(*dir))
	if err != nil {
		return errors.New("issuer parent directory open failed")
	}
	err = parent.Sync()
	closeErr := parent.Close()
	if err != nil || closeErr != nil {
		return errors.New("issuer parent directory sync failed")
	}
	_, err = fmt.Fprintln(out, "Node issuer created; distribute only ca.pem through a trusted channel.")
	return err
}
