package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Breaktroughf1/dpdpward/internal/analysis"
	"github.com/Breaktroughf1/dpdpward/internal/model"
)

func TestMarkdownCodeSpanEscapesStoreNames(t *testing.T) {
	evil := "people` [click](https://example.invalid) ``x"
	r := analysis.Result{
		ConfigFound: true,
		Elements: []model.Element{
			{Store: evil, StoreKind: "peewee-model", Field: "email", File: "models.py", Line: 3, Label: "Email", Sensitivity: "low"},
		},
		Stores: []model.Store{
			{Name: evil, Kind: "peewee-model", File: "models.py", Line: 1, Fields: []model.Field{{Name: "email"}}},
		},
		Unmapped: []string{evil},
	}

	var md strings.Builder
	Markdown(&md, r)
	out := md.String()
	// The name must not be able to close the single-backtick span and
	// turn the bracketed text into a live link: the fence is longer than
	// the longest backtick run in the name.
	if !strings.Contains(out, "```"+evil+"```") {
		t.Errorf("scan heading must keep the store name in a longer-fenced span:\n%s", out)
	}
	// No heading break-out: the rendered heading is one line.
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "### ") && strings.Contains(line, "click") {
			if !strings.HasPrefix(line, "### ```") && !strings.HasPrefix(line, "### ``") {
				t.Errorf("scan heading line lacks an escaped fence: %q", line)
			}
		}
	}

	var ropa strings.Builder
	ROPAMarkdown(&ropa, r, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if !strings.Contains(ropa.String(), "- ```"+evil+"```") {
		t.Errorf("unmapped ROPA list must keep the store name in a longer-fenced span:\n%s", ropa.String())
	}

	// Ordinary names keep the familiar single-backtick rendering.
	if got := mdCode("people"); got != "`people`" {
		t.Errorf("mdCode(people) = %q, want `people`", got)
	}
	if got := mdCode("`x`"); got != "`` `x` ``" {
		t.Errorf("mdCode(`x`) = %q, want a longer fence with padding", got)
	}
	if got := mdCode("a\nb"); strings.Contains(got, "\n") {
		t.Errorf("mdCode must not let a name break the surrounding line: %q", got)
	}
}
