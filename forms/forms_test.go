package forms

import "testing"

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "collapses underscore runs", in: "a___b.txt", want: "a_b.txt"},
		{name: "collapses unsafe character run", in: "a  b.txt", want: "a_b.txt"},
		{name: "removes leading dots", in: ".hidden.txt", want: "hidden.txt"},
		{name: "handles empty result", in: "...", want: "unnamed_file"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, err := SanitizeFilename(tt.in); err != nil || got != tt.want {
				t.Fatalf("SanitizeFilename(%q) = %q, want %q, err: %v", tt.in, got, tt.want, err)
			}
		})
	}
}
