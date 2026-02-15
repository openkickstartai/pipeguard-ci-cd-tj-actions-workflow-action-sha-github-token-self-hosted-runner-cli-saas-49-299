package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	target := "."
	if len(os.Args) > 1 {
		target = os.Args[1]
	}
	files, err := discoverWorkflows(target)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if len(files) == 0 {
		fmt.Println("No workflow files found.")
		os.Exit(0)
	}
	var all []Finding
	for _, f := range files {
		content, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warn: skip %s: %v\n", f, err)
			continue
		}
		all = append(all, ScanWorkflow(content, f)...)
	}
	if len(all) == 0 {
		fmt.Println("✅ No security issues found.")
		os.Exit(0)
	}
	crit := 0
	for _, f := range all {
		icon := "⚠️ "
		if f.Severity == Critical {
			icon = "🔴"
			crit++
		} else if f.Severity == High {
			icon = "🟠"
		}
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Printf("%s [%s] %s\n   %s — %s\n\n", icon, f.Severity, f.Rule, loc, f.Message)
	}
	fmt.Printf("📊 %d issue(s), %d critical\n", len(all), crit)
	if crit > 0 {
		os.Exit(2)
	}
	os.Exit(1)
}

func discoverWorkflows(root string) ([]string, error) {
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{root}, nil
	}
	var files []string
	err = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		ext := strings.ToLower(filepath.Ext(path))
		if (ext == ".yml" || ext == ".yaml") && strings.Contains(filepath.ToSlash(path), ".github") {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}
