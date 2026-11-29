package main

import (
	"archive/tar"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"polo/internal/record"
)

func init() {
	register(
		command{
			path:  "log verify",
			args:  "[DIR] [--pubkey FILE]",
			short: "verify the record: hashes, links, and the signed head (DIR is an export; without it the live record is checked)",
			run:   logVerify,
		},
		command{
			path:  "log export",
			args:  "--out DIR",
			short: "write the record, its signed head and the public key to DIR",
			run:   logExport,
		},
		command{
			path:  "log note",
			args:  "TEXT",
			short: "write a remark into the record",
			run:   logNote,
		},
		command{
			path:  "log tail",
			args:  "[-n N]",
			short: "show the last entries of the record",
			run:   logTail,
		},
		command{
			path:  "log pubkey",
			short: "print the public key that signs the record",
			run:   logPubkey,
		},
	)
}

// fetchExport downloads a consistent copy of the record into dir.
func fetchExport(c *cli, dir string) error {
	resp, err := c.client.Raw(context.Background(), "GET", "/v1/log/export", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	want := map[string]bool{record.FileName: true, record.HeadName: true, record.PubName: true}
	tr := tar.NewReader(resp.Body)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("export stream: %w", err)
		}
		// Only the three known names are written, and only into dir.
		if !want[hdr.Name] {
			return fmt.Errorf("export stream has an unexpected file %q", hdr.Name)
		}
		delete(want, hdr.Name)
		f, err := os.OpenFile(filepath.Join(dir, hdr.Name), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if _, err := io.Copy(f, tr); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	if len(want) != 0 {
		return errors.New("export stream is incomplete")
	}
	return nil
}

func logExport(c *cli, args []string) error {
	fs := flag.NewFlagSet("log export", flag.ContinueOnError)
	out := fs.String("out", "", "directory to write to")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if *out == "" || len(pos) != 0 {
		return usagef("--out DIR is required")
	}
	if err := fetchExport(c, *out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(map[string]any{"dir": *out, "files": []string{record.FileName, record.HeadName, record.PubName}})
		return nil
	}
	fmt.Fprintf(c.stdout, "exported %s, %s and %s to %s\n", record.FileName, record.HeadName, record.PubName, *out)
	return nil
}

func logVerify(c *cli, args []string) error {
	fs := flag.NewFlagSet("log verify", flag.ContinueOnError)
	pubPath := fs.String("pubkey", "", "public key to verify against (default: the one next to the record)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 {
		return usagef("at most one directory")
	}
	dir := ""
	if len(pos) == 1 {
		dir = pos[0]
	} else {
		// The live record: take a consistent copy from polod and verify it
		// here, in this process, rather than believing polod.
		tmp, err := os.MkdirTemp("", "polo-verify-")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		if err := fetchExport(c, tmp); err != nil {
			return err
		}
		dir = tmp
	}
	var pub ed25519.PublicKey
	if *pubPath != "" {
		data, err := os.ReadFile(*pubPath)
		if err != nil {
			return err
		}
		if pub, err = record.ParsePublicKey(data); err != nil {
			return fmt.Errorf("%s: %w", *pubPath, err)
		}
	}
	rep := record.VerifyDir(dir, pub)
	if c.json {
		c.printJSON(rep)
	} else {
		fmt.Fprint(c.stdout, rep.Summary())
	}
	if !rep.OK {
		return errFailed
	}
	return nil
}

func logNote(c *cli, args []string) error {
	if len(args) == 0 {
		return usagef("a note needs text")
	}
	var out map[string]any
	if err := c.client.Call("POST", "/v1/log/note", map[string]any{"text": strings.Join(args, " ")}, &out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	fmt.Fprintf(c.stdout, "recorded as seq %v\n", out["seq"])
	return nil
}

func logTail(c *cli, args []string) error {
	fs := flag.NewFlagSet("log tail", flag.ContinueOnError)
	n := fs.Int("n", 20, "number of entries")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usagef("log tail takes no positional arguments")
	}
	var out struct {
		Entries []record.Entry `json:"entries"`
	}
	if err := c.client.Call("GET", fmt.Sprintf("/v1/log/tail?n=%d", *n), nil, &out); err != nil {
		return err
	}
	if c.json {
		c.printJSON(out)
		return nil
	}
	for _, e := range out.Entries {
		world := e.World
		if world == "" {
			world = "-"
		}
		fmt.Fprintf(c.stdout, "%6d  %s  %-22s %-10s %s\n", e.Seq, e.Time, e.Type, world, printable(string(e.Payload)))
	}
	return nil
}

func logPubkey(c *cli, args []string) error {
	if len(args) != 0 {
		return usagef("log pubkey takes no arguments")
	}
	resp, err := c.client.Raw(context.Background(), "GET", "/v1/log/pubkey", nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(c.stdout, resp.Body)
	return err
}
