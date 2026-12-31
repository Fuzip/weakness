package version

import "testing"

func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"8.4.28":                 "8.4.28",
		"v1.13.6":                "1.13.6",
		"17.2-1.pgdg120+1":       "17.2",
		"1:11.4.4+maria~ubu2404": "11.4.4",
		"8.4.3-1.el9":            "8.4.3",
		"8.3-fpm-alpine":         "8.3",
		"latest":                 "",
		"1.27.":                  "1.27",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"8.4.28", "8.4.28", 0},
		{"8.4.9", "8.4.28", -1},
		{"v1.13.6", "1.13.5", 1},
		{"17", "17.0", 0},
		{"1.10", "1.9", 1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q,%q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestInCycle(t *testing.T) {
	if !InCycle("8.4.28", "8.4") || !InCycle("17.2", "17") || !InCycle("8.4", "8.4") {
		t.Fatal("expected in cycle")
	}
	if InCycle("8.40.1", "8.4") || InCycle("18.0", "1") {
		t.Fatal("expected not in cycle")
	}
}
