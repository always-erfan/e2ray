package manager

import (
	"strings"
	"testing"
	"time"
)

func TestTOTPRFC6238Vectors(t *testing.T) {
	// RFC 6238 SHA-1 test secret "12345678901234567890".
	const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	cases := []struct {
		unix int64
		want string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, c := range cases {
		got, err := TOTP(secret, time.Unix(c.unix, 0))
		if err != nil {
			t.Fatalf("TOTP(%d): %v", c.unix, err)
		}
		if got != c.want {
			t.Errorf("TOTP(%d) = %s, want %s", c.unix, got, c.want)
		}
	}
}

func TestTOTPFormattingTolerance(t *testing.T) {
	const canonical = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	want, err := TOTP(canonical, time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{
		"gezdgnbvgy3tqojqgezdgnbvgy3tqojq",
		"GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ",
		"GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ",
		canonical + "====",
	} {
		got, err := TOTP(variant, time.Unix(59, 0))
		if err != nil {
			t.Fatalf("TOTP(%q): %v", variant, err)
		}
		if got != want {
			t.Errorf("TOTP(%q) = %s, want %s", variant, got, want)
		}
	}
}

func TestTOTPRejectsInvalidSecrets(t *testing.T) {
	for _, secret := range []string{"", "   ", "not base32!", "A"} {
		if _, err := TOTP(secret, time.Now()); err == nil {
			t.Errorf("TOTP(%q) unexpectedly succeeded", secret)
		}
	}
}

func TestCleanTerminalAndPromptDetection(t *testing.T) {
	cases := map[string]string{
		"\x1b[1mPassword:\x1b[0m":                         "Password:",
		"Enter your verification code:":                   "Enter your verification code:",
		"GROUP [staff]:":                                  "GROUP [staff]:",
		"Password: failed":                                "Password: failed",
		"  Username:  ":                                   "Username:",
		"\x1b[32mConnected to server\x1b[0m successfully": "Connected to server successfully",
	}
	for in, want := range cases {
		if got := cleanTerminalText(in); got != want {
			t.Errorf("cleanTerminalText(%q) = %q, want %q", in, got, want)
		}
	}
	for _, prompt := range []string{"Password:", "Enter your username:", "Passcode: ", "GROUP [staff]:", "Verification code?"} {
		if !looksLikePrompt(prompt) {
			t.Errorf("expected prompt detection for %q", prompt)
		}
	}
	for _, notPrompt := range []string{"", "Connected successfully", "Password: failed", "warning: invalid password", strings.Repeat("x", 300)} {
		if looksLikePrompt(notPrompt) {
			t.Errorf("unexpected prompt detection for %q", notPrompt)
		}
	}
}

func TestDesiredDNS(t *testing.T) {
	settings := defaultSettingsForTest()
	if got := desiredDNS(settings, &testProfile); len(got) != 2 || got[0] != "1.1.1.1" {
		t.Fatalf("default DNS = %v", got)
	}
	settings.CustomDNS = "9.9.9.9, 149.112.112.112"
	if got := desiredDNS(settings, &testProfile); len(got) != 2 || got[0] != "9.9.9.9" {
		t.Fatalf("custom DNS = %v", got)
	}
	settings.CustomDNS = ""
	testProfile.DNS.Mode = "custom"
	testProfile.DNS.Servers = []string{"10.0.0.1"}
	if got := desiredDNS(settings, &testProfile); len(got) != 1 || got[0] != "10.0.0.1" {
		t.Fatalf("profile DNS = %v", got)
	}
	testProfile.DNS.Mode = ""
}

func TestMergeSecrets(t *testing.T) {
	base := testSecrets()
	overlay := testSecrets()
	overlay.Password = "new"
	overlay.Extra = map[string]string{"authMethod": "password"}
	got := mergeSecrets(base, overlay)
	if got.Password != "new" || got.Username != base.Username || got.Extra["authMethod"] != "password" {
		t.Fatalf("merged secrets = %+v", got)
	}
	// The original must not be mutated.
	if base.Password == "new" {
		t.Fatal("mergeSecrets mutated the base value")
	}
}

func TestSecretValuesIgnoresShortValues(t *testing.T) {
	values := secretValues(testSecrets())
	if len(values) == 0 {
		t.Fatal("expected registered secret values")
	}
	for _, v := range values {
		if len(v) < 3 {
			t.Fatalf("short value %q registered for redaction", v)
		}
	}
}
