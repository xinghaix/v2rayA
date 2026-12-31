package controller

import "testing"

func TestGetHostnameFromHost(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "127.0.0.1:2017", want: "127.0.0.1"},
		{in: "[::1]:2017", want: "::1"},
		{in: "v2raya.local:2017", want: "v2raya.local"},
		{in: "v2raya.local", want: "v2raya.local"},
		{in: "::1", want: "::1"},
		{in: "2017", want: "2017"},
		{in: "example.com:notaport", want: "example.com:notaport"},
	}
	for _, tc := range tests {
		if got := getHostnameFromHost(tc.in); got != tc.want {
			t.Errorf("getHostnameFromHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
