package main

import "testing"

func countRule(findings []Finding, rule string) int {
	n := 0
	for _, f := range findings {
		if f.Rule == rule {
			n++
		}
	}
	return n
}

func TestUnpinnedActions(t *testing.T) {
	wf := []byte(`name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
`)
	if n := countRule(ScanWorkflow(wf, "t.yml"), "unpinned-action"); n != 2 {
		t.Fatalf("want 2 unpinned-action, got %d", n)
	}
}

func TestPinnedActionClean(t *testing.T) {
	wf := []byte(`name: ci
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@a5ac7e51b41094c92402da3b24376905380afc29
`)
	if n := countRule(ScanWorkflow(wf, "t.yml"), "unpinned-action"); n != 0 {
		t.Fatalf("want 0 unpinned-action for SHA-pinned, got %d", n)
	}
}

func TestScriptInjection(t *testing.T) {
	wf := []byte(`name: ci
on: pull_request
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo "${{ github.event.pull_request.title }}"
`)
	if n := countRule(ScanWorkflow(wf, "t.yml"), "script-injection"); n != 1 {
		t.Fatalf("want 1 script-injection, got %d", n)
	}
}

func TestMissingPermissions(t *testing.T) {
	wf := []byte(`name: ci
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@a5ac7e51b41094c92402da3b24376905380afc29
`)
	if n := countRule(ScanWorkflow(wf, "t.yml"), "missing-permissions"); n != 1 {
		t.Fatalf("want 1 missing-permissions, got %d", n)
	}
}

func TestPullRequestTarget(t *testing.T) {
	wf := []byte(`name: ci
on: pull_request_target
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@a5ac7e51b41094c92402da3b24376905380afc29
`)
	if n := countRule(ScanWorkflow(wf, "t.yml"), "pull-request-target"); n != 1 {
		t.Fatalf("want 1 pull-request-target, got %d", n)
	}
}

func TestSelfHostedNoPerms(t *testing.T) {
	wf := []byte(`name: ci
on: push
permissions:
  contents: read
jobs:
  deploy:
    runs-on: self-hosted
    steps:
      - run: echo deploy
`)
	if n := countRule(ScanWorkflow(wf, "t.yml"), "self-hosted-no-perms"); n != 1 {
		t.Fatalf("want 1 self-hosted-no-perms, got %d", n)
	}
}

func TestSafeWorkflow(t *testing.T) {
	wf := []byte(`name: ci
on: push
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@a5ac7e51b41094c92402da3b24376905380afc29
      - run: go test ./...
`)
	findings := ScanWorkflow(wf, "t.yml")
	if len(findings) != 0 {
		t.Fatalf("want 0 findings for safe workflow, got %d: %+v", len(findings), findings)
	}
}
