package secret

import "testing"

func TestRoundTrip(t *testing.T) {
	for _, v := range []string{"", "hunter2", "multi\nline ünïcode"} {
		p, err := Protect(v)
		if err != nil {
			t.Fatal(err)
		}
		if v != "" && p == v {
			t.Errorf("value stored unprotected")
		}
		got, err := Unprotect(p)
		if err != nil || got != v {
			t.Errorf("round trip %q: got %q, %v", v, got, err)
		}
	}
}
