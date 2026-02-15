package main

import (
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type Severity string

const (
	Critical Severity = "CRITICAL"
	High     Severity = "HIGH"
	Medium   Severity = "MEDIUM"
)

type Finding struct {
	File     string
	Rule     string
	Severity Severity
	Message  string
	Line     int
}

type Workflow struct {
	On          interface{}        `yaml:"on"`
	Permissions interface{}        `yaml:"permissions"`
	Jobs        map[string]Job     `yaml:"jobs"`
}

type Job struct {
	RunsOn      interface{} `yaml:"runs-on"`
	Permissions interface{} `yaml:"permissions"`
	Steps       []Step      `yaml:"steps"`
}

type Step struct {
	Name string `yaml:"name"`
	Uses string `yaml:"uses"`
	Run  string `yaml:"run"`
}

var shaRe = regexp.MustCompile(`@[0-9a-f]{40}$`)
var injectRe = regexp.MustCompile(`\$\{\{\s*(github\.event\.(issue|pull_request|comment|discussion)\.(title|body|head\.ref)|github\.head_ref)`)

func ScanWorkflow(content []byte, filename string) []Finding {
	var f []Finding
	var wf Workflow
	if err := yaml.Unmarshal(content, &wf); err != nil {
		return f
	}
	if wf.Permissions == nil {
		f = append(f, Finding{File: filename, Rule: "missing-permissions", Severity: High,
			Message: "No top-level permissions block — token defaults to write-all."})
	}
	for i, line := range strings.Split(string(content), "\n") {
		if strings.Contains(line, "pull_request_target") {
			f = append(f, Finding{File: filename, Rule: "pull-request-target", Severity: Critical,
				Message: "pull_request_target runs with write token on fork PRs.", Line: i + 1})
		}
	}
	for name, job := range wf.Jobs {
		for si, step := range job.Steps {
			if step.Uses != "" && !strings.HasPrefix(step.Uses, "./") && !strings.HasPrefix(step.Uses, "docker://") {
				if !shaRe.MatchString(step.Uses) {
					f = append(f, Finding{File: filename, Rule: "unpinned-action", Severity: Critical,
						Message: fmt.Sprintf("Job '%s' step %d: '%s' not pinned to SHA.", name, si+1, step.Uses)})
				}
			}
			if step.Run != "" && injectRe.MatchString(step.Run) {
				f = append(f, Finding{File: filename, Rule: "script-injection", Severity: Critical,
					Message: fmt.Sprintf("Job '%s' step %d: dangerous context in run block.", name, si+1)})
			}
		}
		if ro, ok := job.RunsOn.(string); ok && strings.Contains(ro, "self-hosted") && job.Permissions == nil {
			f = append(f, Finding{File: filename, Rule: "self-hosted-no-perms", Severity: High,
				Message: fmt.Sprintf("Job '%s': self-hosted runner without job-level permissions.", name)})
		}
	}
	return f
}
