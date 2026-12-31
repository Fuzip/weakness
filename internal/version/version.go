// Package version compares loosely formatted software versions (8.4.28, v1.13.6, 17.2).
package version

import (
	"strconv"
	"strings"
)

// Normalize strips a leading "v", a Debian epoch ("1:") and any build suffix
// ("-1.pgdg120+1", "+maria~ubu2404", "-fpm"), keeping only the dotted numeric part.
func Normalize(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ":"); i >= 0 && i < 3 {
		v = v[i+1:]
	}
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")
	end := 0
	for end < len(v) && (v[end] == '.' || (v[end] >= '0' && v[end] <= '9')) {
		end++
	}
	return strings.Trim(v[:end], ".")
}

// IsVersion reports whether s starts with a digit after normalisation.
func IsVersion(s string) bool { return Normalize(s) != "" }

func parts(v string) []int {
	n := Normalize(v)
	if n == "" {
		return nil
	}
	out := []int{}
	for _, p := range strings.Split(n, ".") {
		i, err := strconv.Atoi(p)
		if err != nil {
			break
		}
		out = append(out, i)
	}
	return out
}

// Compare returns -1, 0 or 1. Missing trailing components count as 0.
func Compare(a, b string) int {
	pa, pb := parts(a), parts(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x < y {
			return -1
		}
		if x > y {
			return 1
		}
	}
	return 0
}

// InCycle reports whether version v belongs to release cycle c
// (8.4.28 is in 8.4, 17.2 is in 17, 8.4 is in 8.4).
func InCycle(v, c string) bool {
	n, cn := Normalize(v), Normalize(c)
	if n == "" || cn == "" {
		return false
	}
	return n == cn || strings.HasPrefix(n, cn+".")
}

// Precision returns the number of numeric components (8.4 → 2, 8.4.28 → 3).
func Precision(v string) int { return len(parts(v)) }
