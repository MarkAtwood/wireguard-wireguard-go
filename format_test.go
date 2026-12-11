/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.
 */
package main

import (
	"bytes"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestFormatting(t *testing.T) {
	var wg sync.WaitGroup
	filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Errorf("unable to walk %s: %v", path, err)
			return nil
		}
		// third_party holds the pinned go-wolfssl submodule, whose Go files
		// are upstream's and are not this repository's to format. Skipping
		// the whole directory keeps the check over every file this repository
		// authors; reformatting a submodule's examples in place would make
		// the pin dirty and the gitlink unreproducible.
		if d.IsDir() {
			if path == "third_party" {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		wg.Add(1)
		go func(path string) {
			defer wg.Done()
			src, err := os.ReadFile(path)
			if err != nil {
				t.Errorf("unable to read %s: %v", path, err)
				return
			}
			if runtime.GOOS == "windows" {
				src = bytes.ReplaceAll(src, []byte{'\r', '\n'}, []byte{'\n'})
			}
			formatted, err := format.Source(src)
			if err != nil {
				t.Errorf("unable to format %s: %v", path, err)
				return
			}
			if !bytes.Equal(src, formatted) {
				t.Errorf("unformatted code: %s", path)
			}
		}(path)
		return nil
	})
	wg.Wait()
}

// TestImportGrouping enforces the convention gofmt cannot: one standard
// library group, a blank line, then one group for everything else.
//
// gofmt sorts WITHIN a group and never moves an import between groups, so a
// misgrouped file passes gofmt -l while goimports would rewrite it. mxp3.27
// fixed three such files by hand and the very next commit put one of them
// back, which is why this is a test rather than another hand pass
// (WOLFGUARD-AGILITY-ru33.17). An editor running goimports on save otherwise
// produces a diff in files the author did not touch.
//
// "Standard library" is the same heuristic goimports uses: an import path
// whose first element contains no dot. That is what distinguishes
// "crypto/sha256" from "golang.zx2c4.com/wireguard/suite".
func TestImportGrouping(t *testing.T) {
	std := func(path string) bool {
		first, _, _ := strings.Cut(path, "/")
		return !strings.Contains(first, ".")
	}

	fset := token.NewFileSet()
	filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Errorf("unable to walk %s: %v", path, err)
			return nil
		}
		if d.IsDir() {
			// See TestFormatting: third_party holds a pinned dependency whose
			// files are upstream's and not this repository's to format.
			if path == "third_party" {
				return fs.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" {
			return nil
		}
		f, perr := parser.ParseFile(fset, path, nil, parser.ImportsOnly|parser.ParseComments)
		if perr != nil {
			t.Errorf("unable to parse %s: %v", path, perr)
			return nil
		}
		for _, decl := range f.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.IMPORT || !gen.Lparen.IsValid() {
				continue
			}
			// Split the block into groups on blank lines, by line number.
			var groups [][]*ast.ImportSpec
			prevEnd := 0
			for _, spec := range gen.Specs {
				is := spec.(*ast.ImportSpec)
				line := fset.Position(is.Pos()).Line
				if len(groups) == 0 || line > prevEnd+1 {
					groups = append(groups, nil)
				}
				groups[len(groups)-1] = append(groups[len(groups)-1], is)
				prevEnd = fset.Position(is.End()).Line
			}
			/* One rule, stated two ways: every standard library import
			 * belongs in the first group, and nothing else belongs in that
			 * group. A file with no standard library imports at all is
			 * unconstrained -- device/backend_stockinterop.go is one.
			 *
			 * How many groups the rest is split into is deliberately NOT
			 * checked. The tree is inconsistent about that -- several files
			 * put each non-stdlib import in a group of its own -- and
			 * settling it would mean reformatting upstream files this fork
			 * does not own, which is rebase conflict for no behaviour. This
			 * rule is what the sites it was added for all broke. */
			anyStd := false
			for _, group := range groups {
				for _, is := range group {
					if std(strings.Trim(is.Path.Value, `"`)) {
						anyStd = true
					}
				}
			}
			if !anyStd {
				continue
			}
			for i, group := range groups {
				for _, is := range group {
					p := strings.Trim(is.Path.Value, `"`)
					switch {
					case i == 0 && !std(p):
						t.Errorf("%s:%d: %q shares the standard library group",
							path, fset.Position(is.Pos()).Line, p)
					case i > 0 && std(p):
						t.Errorf("%s:%d: %q is standard library but sits below a blank line",
							path, fset.Position(is.Pos()).Line, p)
					}
				}
			}
		}
		return nil
	})
}
