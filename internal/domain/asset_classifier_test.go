package domain

import (
	"testing"
)

func TestClassifyAsset(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantType  AssetType
		wantPriv  bool
	}{
		{"URL http", "http://example.com", AssetTypeURL, false},
		{"URL https", "https://example.com/path", AssetTypeURL, false},
		{"URL private IP", "https://192.168.1.1:8443", AssetTypeURL, true},
		{"CIDR private", "192.168.1.0/24", AssetTypeSubnet, true},
		{"CIDR public", "8.8.8.0/24", AssetTypeSubnet, false},
		{"private IP", "10.0.0.1", AssetTypeIP, true},
		{"public IP", "8.8.8.8", AssetTypeIP, false},
		{"domain", "example.com", AssetTypeDomain, false},
		{"subdomain", "sub.example.com", AssetTypeDomain, false},
		{"IP with port", "10.0.0.1:8080", AssetTypeIP, true},
		{"public IP with port", "8.8.8.8:443", AssetTypeIP, false},
		{"empty string", "", AssetTypeDomain, false},
		{"invalid fallback", "not-valid", AssetTypeDomain, false},
		{"localhost", "127.0.0.1", AssetTypeIP, true},
		{"172.16 private", "172.16.0.1", AssetTypeIP, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClassifyAsset(tt.input)
			if got.Type != tt.wantType {
				t.Errorf("ClassifyAsset(%q).Type = %q, want %q", tt.input, got.Type, tt.wantType)
			}
			if got.IsPrivate != tt.wantPriv {
				t.Errorf("ClassifyAsset(%q).IsPrivate = %v, want %v", tt.input, got.IsPrivate, tt.wantPriv)
			}
		})
	}
}

func TestClassifyAssets(t *testing.T) {
	inputs := []string{
		"http://example.com",
		"192.168.1.0/24",
		"example.com",
		"8.8.8.8",
		"https://test.org",
	}

	groups := ClassifyAssets(inputs)

	if len(groups[AssetTypeURL]) != 2 {
		t.Errorf("expected 2 URLs, got %d", len(groups[AssetTypeURL]))
	}
	if len(groups[AssetTypeSubnet]) != 1 {
		t.Errorf("expected 1 subnet, got %d", len(groups[AssetTypeSubnet]))
	}
	if len(groups[AssetTypeDomain]) != 1 {
		t.Errorf("expected 1 domain, got %d", len(groups[AssetTypeDomain]))
	}
	if len(groups[AssetTypeIP]) != 1 {
		t.Errorf("expected 1 IP, got %d", len(groups[AssetTypeIP]))
	}
}
